//! Wait tool (`core` capability): wait for text appearance, disappearance, or fixed duration.
//! Mirrors upstream `packages/playwright-core/src/tools/backend/wait.ts`.

use crate::context::BrowserContextManager;
use crate::engine::BrowserEngine;
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_yaml, capture_snapshot_yaml_engine, SnapshotOptions,
};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const MAX_WAIT_SECONDS: f64 = 30.0;

pub static BROWSER_WAIT_FOR: ToolDef = ToolDef {
    name: "browser_wait_for",
    capability: "core",
    description: "Wait for text to appear or disappear, or wait for a specified time (max 30s).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "time": {
                    "type": "number",
                    "description": "Time to wait in seconds (max 30). When combined with text/textGone, sets their timeout."
                },
                "text": {
                    "type": "string",
                    "description": "Text to wait to appear visibly on the page."
                },
                "textGone": {
                    "type": "string",
                    "description": "Text to wait to disappear from the page."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_wait_for,
};

pub(crate) async fn is_text_visible(
    engine: &dyn BrowserEngine,
    sid: &str,
    needle: &str,
    timeout: Duration,
) -> Result<bool> {
    let needle_lit = serde_json::to_string(needle)?;
    let expr = format!(
        "(() => {{ \
            const needle = {needle_lit}; \
            const checkRoot = (root) => {{ \
                if (!root) return false; \
                const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); \
                let n; \
                while ((n = walker.nextNode())) {{ \
                    if (!n.nodeValue || !n.nodeValue.includes(needle)) continue; \
                    const el = n.parentElement; \
                    if (!el) continue; \
                    const tag = el.tagName.toLowerCase(); \
                    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template') continue; \
                    const cs = getComputedStyle(el); \
                    if (cs.display === 'none' || cs.visibility === 'hidden') continue; \
                    const r = el.getBoundingClientRect(); \
                    if (r.width > 0 || r.height > 0) return true; \
                }} \
                for (const el of root.querySelectorAll('*')) {{ \
                    if (el.shadowRoot && checkRoot(el.shadowRoot)) return true; \
                }} \
                return false; \
            }}; \
            return checkRoot(document.body || document.documentElement); \
        }})()"
    );
    let res = engine
        .evaluate(sid, &expr, false, Duration::from_secs(5).min(timeout))
        .await?;
    Ok(res.value.and_then(|v| v.as_bool()) == Some(true))
}

fn handle_wait_for(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let req_time = args.get("time").and_then(Value::as_f64);
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let text_gone = args
            .get("textGone")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());

        if text.is_none() && text_gone.is_none() && req_time.is_none() {
            return Err(anyhow!("Either time, text or textGone must be provided"));
        }

        let capped_secs = req_time.map(|t| t.clamp(0.0, MAX_WAIT_SECONDS));
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let mut resp = ToolResponse::new();

        if text.is_some() || text_gone.is_some() {
            let timeout = capped_secs
                .map(Duration::from_secs_f64)
                .unwrap_or(cfg.action_timeout);
            let deadline = Instant::now() + timeout;

            let matched = loop {
                if let Some(needle) = text {
                    if is_text_visible(engine.as_ref(), &sid, needle, timeout).await? {
                        break Some(format!("Waited for {needle}"));
                    }
                }
                if let Some(needle) = text_gone {
                    if !is_text_visible(engine.as_ref(), &sid, needle, timeout).await? {
                        break Some(format!("Waited for {needle}"));
                    }
                }
                if Instant::now() >= deadline {
                    break None;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };

            match matched {
                Some(msg) => resp.add_result(msg),
                None => {
                    resp.add_error(format!(
                        "Timeout {}ms exceeded waiting for condition.",
                        timeout.as_millis()
                    ));
                    return Ok(resp.to_mcp_result());
                }
            }
        } else if let (Some(raw), Some(capped)) = (req_time, capped_secs) {
            tokio::time::sleep(Duration::from_secs_f64(capped)).await;
            if (capped - raw).abs() > f64::EPSILON {
                resp.add_result(format!(
                    "Waited for {capped} seconds (requested {raw}, maximum is {MAX_WAIT_SECONDS})"
                ));
            } else {
                resp.add_result(format!("Waited for {capped} seconds"));
            }
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else {
            let yaml_res = if let Some(cdp) = engine.as_cdp() {
                capture_snapshot_yaml(cdp, &sid, &SnapshotOptions::default(), cfg.action_timeout)
                    .await
            } else {
                capture_snapshot_yaml_engine(
                    engine.as_ref(),
                    &sid,
                    &SnapshotOptions::default(),
                    cfg.action_timeout,
                )
                .await
            };
            if let Ok(yaml) = yaml_res {
                resp.set_snapshot(yaml);
            }
        }
        Ok(resp.to_mcp_result())
    })
}
