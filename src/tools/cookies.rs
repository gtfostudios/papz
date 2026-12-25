//! Cookie storage tools (`storage` capability): list, get, set, delete, clear.
//! Mirrors upstream `packages/playwright-core/src/tools/backend/cookies.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdpCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    #[serde(default)]
    http_only: bool,
    #[serde(default)]
    secure: bool,
    same_site: Option<String>,
}

pub static BROWSER_COOKIE_LIST: ToolDef = ToolDef {
    name: "browser_cookie_list",
    capability: "storage",
    description: "List all cookies (optionally filtered by domain/path).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "domain": { "type": "string", "description": "Filter cookies by domain" },
                "path": { "type": "string", "description": "Filter cookies by path" }
            },
            "additionalProperties": false
        })
    },
    handler: handle_cookie_list,
};

pub static BROWSER_COOKIE_GET: ToolDef = ToolDef {
    name: "browser_cookie_get",
    capability: "storage",
    description: "Get a specific cookie by name.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "description": "Cookie name to get" }
            },
            "required": ["name"],
            "additionalProperties": false
        })
    },
    handler: handle_cookie_get,
};

pub static BROWSER_COOKIE_SET: ToolDef = ToolDef {
    name: "browser_cookie_set",
    capability: "storage",
    description:
        "Set a cookie with optional flags (domain, path, expires, httpOnly, secure, sameSite).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "description": "Cookie name" },
                "value": { "type": "string", "description": "Cookie value" },
                "domain": { "type": "string", "description": "Cookie domain (defaults to current page hostname)" },
                "path": { "type": "string", "description": "Cookie path (defaults to /)" },
                "expires": { "type": "number", "description": "Cookie expiration as Unix timestamp in seconds" },
                "httpOnly": { "type": "boolean", "description": "Whether the cookie is HttpOnly" },
                "secure": { "type": "boolean", "description": "Whether the cookie is Secure" },
                "sameSite": {
                    "type": "string",
                    "enum": ["Strict", "Lax", "None"],
                    "description": "Cookie SameSite attribute"
                }
            },
            "required": ["name", "value"],
            "additionalProperties": false
        })
    },
    handler: handle_cookie_set,
};

pub static BROWSER_COOKIE_DELETE: ToolDef = ToolDef {
    name: "browser_cookie_delete",
    capability: "storage",
    description: "Delete a specific cookie (optionally scoped to domain/path).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string", "description": "Cookie name to delete" },
                "domain": { "type": "string", "description": "Only delete the cookie on this domain" },
                "path": { "type": "string", "description": "Only delete the cookie on this path" }
            },
            "required": ["name"],
            "additionalProperties": false
        })
    },
    handler: handle_cookie_delete,
};

pub static BROWSER_COOKIE_CLEAR: ToolDef = ToolDef {
    name: "browser_cookie_clear",
    capability: "storage",
    description: "Clear all cookies in the browser context.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_cookie_clear,
};

fn normalize_domain(domain: &str) -> String {
    domain.trim_start_matches('.').to_ascii_lowercase()
}

fn domain_matches(cookie_domain: &str, filter_domain: &str) -> bool {
    let cd = normalize_domain(cookie_domain);
    let fd = normalize_domain(filter_domain);
    cd == fd || cd.ends_with(&format!(".{fd}"))
}

fn path_matches(cookie_path: &str, filter_path: &str) -> bool {
    if cookie_path == filter_path {
        return true;
    }
    let prefix = if filter_path.ends_with('/') {
        filter_path.to_string()
    } else {
        format!("{filter_path}/")
    };
    cookie_path.starts_with(&prefix)
}

/// Extract hostname from a URL string without pulling in an extra URL crate.
pub fn extract_url_host(url: &str) -> Option<String> {
    let (_, after_scheme) = url.split_once("://")?;
    let authority = after_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(host_port[..=end].to_string())
    } else {
        let host = host_port.split(':').next()?;
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    }
}

async fn fetch_all_cookies(
    engine: &dyn crate::engine::BrowserEngine,
    sid: &str,
    timeout: std::time::Duration,
) -> Result<Vec<CdpCookie>> {
    let raw = engine.get_cookies(sid, timeout).await?;
    Ok(serde_json::from_value(Value::Array(raw))?)
}

fn handle_cookie_list(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let domain_filter = args.get("domain").and_then(Value::as_str);
        let path_filter = args.get("path").and_then(Value::as_str);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let mut cookies = fetch_all_cookies(engine.as_ref(), &sid, cfg.action_timeout).await?;

        if let Some(d) = domain_filter {
            cookies.retain(|c| domain_matches(&c.domain, d));
        }
        if let Some(p) = path_filter {
            cookies.retain(|c| path_matches(&c.path, p));
        }

        let mut resp = ToolResponse::new();
        if cookies.is_empty() {
            resp.add_result("No cookies found");
        } else {
            let text = cookies
                .iter()
                .map(|c| {
                    format!(
                        "{}={} (domain: {}, path: {})",
                        c.name, c.value, c.domain, c.path
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            resp.add_result(text);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_cookie_get(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: name"))?;

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let cookies = fetch_all_cookies(engine.as_ref(), &sid, cfg.action_timeout).await?;

        let mut resp = ToolResponse::new();
        match cookies.iter().find(|c| c.name == name) {
            Some(c) => {
                let ss = c.same_site.as_deref().unwrap_or("Lax");
                resp.add_result(format!(
                    "{}={} (domain: {}, path: {}, httpOnly: {}, secure: {}, sameSite: {})",
                    c.name, c.value, c.domain, c.path, c.http_only, c.secure, ss
                ));
            }
            None => resp.add_result(format!("Cookie '{name}' not found")),
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_cookie_set(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: name"))?;
        let value = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: value"))?;

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;

        let inferred_domain = if let Some(d) = args.get("domain").and_then(Value::as_str) {
            d.to_string()
        } else {
            let current_url = {
                let tabs = { ctx.lock().await.shared_tabs.clone() };
                let st = tabs.lock().await;
                st.current().map(|t| t.url.clone()).unwrap_or_default()
            };
            extract_url_host(&current_url).ok_or_else(|| {
                anyhow!(
                    "Cannot infer the cookie domain from the page URL \"{current_url}\", specify \"domain\"."
                )
            })?
        };

        let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
        let mut params = json!({
            "name": name,
            "value": value,
            "domain": inferred_domain,
            "path": path,
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(exp) = args.get("expires").and_then(Value::as_f64) {
                obj.insert("expires".to_string(), json!(exp));
            }
            if let Some(ho) = args.get("httpOnly").and_then(Value::as_bool) {
                obj.insert("httpOnly".to_string(), json!(ho));
            }
            if let Some(sec) = args.get("secure").and_then(Value::as_bool) {
                obj.insert("secure".to_string(), json!(sec));
            }
            if let Some(ss) = args.get("sameSite").and_then(Value::as_str) {
                obj.insert("sameSite".to_string(), json!(ss));
            }
        }

        let ok = engine.set_cookie(&sid, params, cfg.action_timeout).await?;

        let mut resp = ToolResponse::new();
        if !ok {
            resp.add_error(format!(
                "Failed to set cookie '{name}' for domain '{inferred_domain}'"
            ));
        } else {
            resp.add_result(format!("Set cookie {name} on {inferred_domain}{path}"));
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_cookie_delete(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: name"))?;
        let domain_filter = args.get("domain").and_then(Value::as_str);
        let path_filter = args.get("path").and_then(Value::as_str);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let cookies = fetch_all_cookies(engine.as_ref(), &sid, cfg.action_timeout).await?;

        let mut deleted = 0usize;
        for c in cookies {
            if c.name != name {
                continue;
            }
            if let Some(d) = domain_filter {
                if !domain_matches(&c.domain, d) {
                    continue;
                }
            }
            if let Some(p) = path_filter {
                if !path_matches(&c.path, p) {
                    continue;
                }
            }
            let _ = engine
                .delete_cookies(
                    &sid,
                    &c.name,
                    Some(&c.domain),
                    Some(&c.path),
                    cfg.action_timeout,
                )
                .await;
            deleted += 1;
        }

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Deleted {deleted} cookie(s) matching '{name}'"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_cookie_clear(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        engine.clear_cookies(&sid, cfg.action_timeout).await?;

        let mut resp = ToolResponse::new();
        resp.add_result("Cleared all cookies");
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_host_and_matches_cookie_domain_and_path() {
        assert_eq!(
            extract_url_host("https://example.com/admin?x=1").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            extract_url_host("http://127.0.0.1:8080/login").as_deref(),
            Some("127.0.0.1")
        );
        assert!(extract_url_host("about:blank").is_none());

        assert!(domain_matches(".example.com", "example.com"));
        assert!(domain_matches("apps.example.com", "example.com"));
        assert!(!domain_matches("evilexample.com", "example.com"));

        assert!(path_matches("/admin/users", "/admin"));
        assert!(!path_matches("/administrator", "/admin"));
    }
}
