//! Navigation tools (`core-navigation` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/navigate.ts` and `tab.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml_engine, SnapshotOptions};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const LOAD_EVENT_CAP: Duration = Duration::from_secs(5);

pub static BROWSER_NAVIGATE: ToolDef = ToolDef {
    name: "browser_navigate",
    capability: "core-navigation",
    description: "Navigate to a URL",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "The URL to navigate to"
                }
            },
            "required": ["url"],
            "additionalProperties": false
        })
    },
    handler: handle_navigate,
};

pub static BROWSER_NAVIGATE_BACK: ToolDef = ToolDef {
    name: "browser_navigate_back",
    capability: "core-navigation",
    description: "Go back to the previous page in the history",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_navigate_back,
};

pub static BROWSER_NAVIGATE_FORWARD: ToolDef = ToolDef {
    name: "browser_navigate_forward",
    capability: "core-navigation",
    description: "Go forward to the next page in the history",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_navigate_forward,
};

pub static BROWSER_RELOAD: ToolDef = ToolDef {
    name: "browser_reload",
    capability: "core-navigation",
    description: "Reload the current page",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_reload,
};

/// Normalize a user-supplied URL matching Playwright MCP's `checkUrlAndNavigate`.
pub fn normalize_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("url must not be empty"));
    }

    let has_scheme = has_explicit_scheme(trimmed);
    if has_scheme {
        return Ok(trimmed.to_string());
    }

    let is_loopback = trimmed.starts_with("localhost")
        || trimmed.starts_with("127.0.0.1")
        || trimmed.starts_with("0.0.0.0")
        || trimmed.starts_with("[::1]");
    if is_loopback {
        Ok(format!("http://{trimmed}"))
    } else {
        Ok(format!("https://{trimmed}"))
    }
}

fn has_explicit_scheme(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("about:")
        || lower.starts_with("data:")
        || lower.starts_with("blob:")
        || lower.starts_with("javascript:")
    {
        return true;
    }
    if let Some((scheme, _)) = url.split_once("://") {
        let mut chars = scheme.chars();
        if let Some(first) = chars.next() {
            return first.is_ascii_alphabetic()
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        }
    }
    false
}

/// Shared navigation helper reused by `browser_navigate` and `browser_tabs(action="new", url=...)`.
pub async fn navigate_current_tab(
    raw_url: &str,
    ctx: &Arc<Mutex<BrowserContextManager>>,
) -> Result<Option<String>> {
    let url = normalize_url(raw_url)?;
    let (allow_file_urls, allowed_domains) = {
        let mgr = ctx.lock().await;
        (
            mgr.config.allow_file_urls,
            mgr.config.allowed_domains.clone(),
        )
    };
    if let Err(e) = crate::security::validate_navigation_url(&url, allow_file_urls) {
        return Ok(Some(e.to_string()));
    }
    if let Err(e) = crate::security::validate_domain_allowlist(&url, &allowed_domains) {
        return Ok(Some(e.to_string()));
    }

    let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
    let nav_timeout = cfg.navigation_timeout;
    let mut cdp_events = engine.as_cdp().map(|c| c.subscribe());
    BrowserContextManager::bump_nav_generation_shared(ctx).await;

    let nav_res = engine.navigate(&sid, &url, nav_timeout).await?;

    if let Some(err_text) = nav_res.error_text {
        return Ok(Some(format!("Navigation to {url} failed: {err_text}")));
    }

    if nav_res.is_document_load {
        if let Some(ref mut events) = cdp_events {
            wait_for_navigation_events(engine.as_ref(), events, &sid, nav_timeout).await;
        }
    }

    if let Some(redirect_err) = enforce_post_nav_domain_allowlist(engine.as_ref(), &sid, &cfg).await
    {
        return Ok(Some(redirect_err));
    }
    Ok(None)
}

/// Verify that a committed navigation (including HTTP 3xx / JS redirects and history back/forward)
/// stayed within `--allow-domains`. If it escaped, immediately quarantine the tab to `about:blank`.
async fn enforce_post_nav_domain_allowlist(
    engine: &dyn crate::engine::BrowserEngine,
    sid: &str,
    cfg: &crate::config::ResolvedConfig,
) -> Option<String> {
    if cfg.allowed_domains.is_empty() {
        return None;
    }
    let meta = engine
        .get_tab_metadata(sid, cfg.action_timeout)
        .await
        .ok()?;
    if meta.url.is_empty() {
        return None;
    }
    if let Err(e) = crate::security::validate_domain_allowlist(&meta.url, &cfg.allowed_domains) {
        let _ = engine
            .navigate(sid, "about:blank", cfg.navigation_timeout)
            .await;
        return Some(format!(
            "Navigation landed on '{}' which violates --allow-domains ({e}); tab reset to about:blank",
            meta.url
        ));
    }
    None
}

async fn wait_for_navigation_events(
    engine: &dyn crate::engine::BrowserEngine,
    events: &mut tokio::sync::broadcast::Receiver<crate::cdp::CdpEvent>,
    sid: &str,
    nav_timeout: Duration,
) {
    let mut saw_dom = false;
    let mut saw_load = false;
    let mut saw_dialog = false;

    // Wait up to 1.2s passively for CDP lifecycle events; if none arrive (e.g., missed race
    // on fast pages or MV3 extension `chrome.debugger.onEvent`), poll `document.readyState`
    // while continuing to listen so we never stall for the full 30s navigation timeout.
    let deadline = tokio::time::Instant::now() + nav_timeout;
    let initial_wait = Duration::from_millis(1200).min(nav_timeout);
    let _ = tokio::time::timeout(initial_wait, async {
        while let Ok(ev) = events.recv().await {
            if ev.session_id.as_deref() != Some(sid) {
                continue;
            }
            match ev.method.as_str() {
                "Page.domContentEventFired" => {
                    saw_dom = true;
                    break;
                }
                "Page.loadEventFired" => {
                    saw_dom = true;
                    saw_load = true;
                    break;
                }
                "Page.javascriptDialogOpening" => {
                    saw_dialog = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await;

    while !saw_dom && !saw_load && !saw_dialog && tokio::time::Instant::now() < deadline {
        if let Ok(out) = engine
            .evaluate(
                sid,
                "({ state: document.readyState, href: location.href })",
                false,
                Duration::from_secs(2),
            )
            .await
        {
            if let Some(val) = out.value {
                let state = val.get("state").and_then(Value::as_str).unwrap_or("");
                let href = val.get("href").and_then(Value::as_str).unwrap_or("");
                if !href.is_empty() && href != "about:blank" {
                    if state == "complete" {
                        saw_dom = true;
                        saw_load = true;
                        break;
                    }
                    if state == "interactive" {
                        saw_dom = true;
                        break;
                    }
                }
            }
        }
        let step = Duration::from_millis(250)
            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if step.is_zero() {
            break;
        }
        let _ = tokio::time::timeout(step, async {
            while let Ok(ev) = events.recv().await {
                if ev.session_id.as_deref() != Some(sid) {
                    continue;
                }
                match ev.method.as_str() {
                    "Page.domContentEventFired" => {
                        saw_dom = true;
                        break;
                    }
                    "Page.loadEventFired" => {
                        saw_dom = true;
                        saw_load = true;
                        break;
                    }
                    "Page.javascriptDialogOpening" => {
                        saw_dialog = true;
                        break;
                    }
                    _ => {}
                }
            }
        })
        .await;
    }

    if saw_dom && !saw_load && !saw_dialog {
        let cap =
            LOAD_EVENT_CAP.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        let _ = tokio::time::timeout(cap, async {
            while let Ok(ev) = events.recv().await {
                if ev.session_id.as_deref() != Some(sid) {
                    continue;
                }
                if matches!(
                    ev.method.as_str(),
                    "Page.loadEventFired" | "Page.javascriptDialogOpening"
                ) {
                    break;
                }
            }
        })
        .await;
    }
}

fn handle_navigate(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let raw_url = args
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: url"))?;

        if let Some(err_msg) = navigate_current_tab(raw_url, &ctx).await? {
            let mut resp = ToolResponse::new();
            resp.add_error(err_msg);
            return Ok(resp.to_mcp_result());
        }

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let (headers, modal) = {
            let mut mgr = ctx.lock().await;
            let has_dialog = {
                let st = mgr.shared_tabs.lock().await;
                st.current().is_some_and(|t| t.pending_dialog.is_some())
            };
            if !has_dialog {
                let _ = mgr.sync_active_tab_metadata().await;
            }
            let st = mgr.shared_tabs.lock().await;
            (
                st.headers(),
                st.current().and_then(|t| t.pending_dialog.clone()),
            )
        };

        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            cfg.action_timeout,
        )
        .await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_navigate_back(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let mut cdp_events = engine.as_cdp().map(|c| c.subscribe());
        BrowserContextManager::bump_nav_generation_shared(&ctx).await;
        if engine.navigate_back(&sid, cfg.navigation_timeout).await? {
            if let Some(ref mut events) = cdp_events {
                wait_for_navigation_events(engine.as_ref(), events, &sid, cfg.navigation_timeout)
                    .await;
            }
        }
        if let Some(err_msg) = enforce_post_nav_domain_allowlist(engine.as_ref(), &sid, &cfg).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(err_msg);
            return Ok(resp.to_mcp_result());
        }

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;
        let tabs_arc = { ctx.lock().await.shared_tabs.clone() };
        let (headers, modal) = {
            let st = tabs_arc.lock().await;
            (
                st.headers(),
                st.current().and_then(|t| t.pending_dialog.clone()),
            )
        };

        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            cfg.action_timeout,
        )
        .await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_navigate_forward(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let mut cdp_events = engine.as_cdp().map(|c| c.subscribe());
        BrowserContextManager::bump_nav_generation_shared(&ctx).await;
        if engine
            .navigate_forward(&sid, cfg.navigation_timeout)
            .await?
        {
            if let Some(ref mut events) = cdp_events {
                wait_for_navigation_events(engine.as_ref(), events, &sid, cfg.navigation_timeout)
                    .await;
            }
        }
        if let Some(err_msg) = enforce_post_nav_domain_allowlist(engine.as_ref(), &sid, &cfg).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(err_msg);
            return Ok(resp.to_mcp_result());
        }

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;
        let tabs_arc = { ctx.lock().await.shared_tabs.clone() };
        let (headers, modal) = {
            let st = tabs_arc.lock().await;
            (
                st.headers(),
                st.current().and_then(|t| t.pending_dialog.clone()),
            )
        };

        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            cfg.action_timeout,
        )
        .await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_reload(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let mut cdp_events = engine.as_cdp().map(|c| c.subscribe());
        BrowserContextManager::bump_nav_generation_shared(&ctx).await;
        engine.reload(&sid, cfg.navigation_timeout).await?;
        if let Some(ref mut events) = cdp_events {
            wait_for_navigation_events(engine.as_ref(), events, &sid, cfg.navigation_timeout).await;
        }
        if let Some(err_msg) = enforce_post_nav_domain_allowlist(engine.as_ref(), &sid, &cfg).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(err_msg);
            return Ok(resp.to_mcp_result());
        }

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;
        let tabs_arc = { ctx.lock().await.shared_tabs.clone() };
        let (headers, modal) = {
            let st = tabs_arc.lock().await;
            (
                st.headers(),
                st.current().and_then(|t| t.pending_dialog.clone()),
            )
        };

        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            cfg.action_timeout,
        )
        .await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_missing_schemes_for_navigation() {
        assert_eq!(
            normalize_url("localhost:8080/test").expect("localhost"),
            "http://localhost:8080/test"
        );
        assert_eq!(
            normalize_url("127.0.0.1:9000").expect("127.0.0.1"),
            "http://127.0.0.1:9000"
        );
        assert_eq!(
            normalize_url("example.com/admin").expect("domain"),
            "https://example.com/admin"
        );
        assert_eq!(
            normalize_url("http://app.local/").expect("explicit http"),
            "http://app.local/"
        );
        assert_eq!(normalize_url("about:blank").expect("about"), "about:blank");
        assert!(normalize_url("   ").is_err());
    }
}
