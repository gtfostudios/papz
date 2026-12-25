//! Network route mocking/aborting/header-modification tools (`network` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/route.ts`.

use crate::context::{BrowserContextManager, RouteRule};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_ROUTE: ToolDef = ToolDef {
    name: "browser_route",
    capability: "network",
    description:
        "Set up a route to mock, abort, or modify network requests matching a URL glob pattern.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "URL glob pattern (e.g. **/api/users, **/*.{png,jpg})." },
                "resourceType": {
                    "type": "string",
                    "enum": ["document", "stylesheet", "image", "media", "font", "script", "texttrack", "xhr", "fetch", "eventsource", "manifest", "beacon", "ping", "cspreport", "other"],
                    "description": "Only handle requests of this resource type."
                },
                "abort": {
                    "type": "string",
                    "enum": ["failed", "aborted", "accessdenied", "addressunreachable", "blockedbyclient", "blockedbyresponse", "connectionaborted", "connectionclosed", "connectionfailed", "connectionrefused", "connectionreset", "internetdisconnected", "namenotresolved", "timedout"],
                    "description": "Abort matching requests with this error reason."
                },
                "status": { "type": "integer", "description": "HTTP status code to return (default 200)." },
                "body": { "type": "string", "description": "Mocked response body string." },
                "bodyFile": { "type": "string", "description": "Path to file whose bytes are served as mocked response body." },
                "contentType": { "type": "string", "description": "Content-Type header for mocked response." },
                "headers": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Headers in \"Name: Value\" format (response headers when mocked, request headers otherwise)."
                },
                "removeHeaders": { "type": "string", "description": "Comma-separated request header names to strip." },
                "allowOrigin": { "type": "string", "description": "Access-Control-Allow-Origin header to attach to mocked responses." }
            },
            "required": ["pattern"],
            "additionalProperties": false
        })
    },
    handler: handle_route,
};

pub static BROWSER_ROUTE_LIST: ToolDef = ToolDef {
    name: "browser_route_list",
    capability: "network",
    description: "List all active network routes and hit counts.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_route_list,
};

pub static BROWSER_UNROUTE: ToolDef = ToolDef {
    name: "browser_unroute",
    capability: "network",
    description: "Remove active network routes matching a pattern (or all routes if omitted).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "URL pattern to remove (omit to clear all routes)." }
            },
            "additionalProperties": false
        })
    },
    handler: handle_unroute,
};

/// Convert Playwright-style URL glob (`**/api/*`, `**/*.{png,jpg}`, `?`) into an anchored Regex.
pub fn glob_to_regex(glob: &str) -> Result<Regex> {
    let mut re = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    // `**/` matches zero or more path segments; `**` matches anything.
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        re.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        re.push_str(".*");
                        i += 2;
                    }
                } else {
                    re.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                re.push('.');
                i += 1;
            }
            '{' => {
                if let Some(close_rel) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let inner: String = chars[i + 1..i + 1 + close_rel].iter().collect();
                    let alts: Vec<String> = inner.split(',').map(regex::escape).collect();
                    re.push_str("(?:");
                    re.push_str(&alts.join("|"));
                    re.push(')');
                    i += close_rel + 2;
                } else {
                    re.push_str("\\{");
                    i += 1;
                }
            }
            c => {
                let mut buf = [0u8; 4];
                re.push_str(&regex::escape(c.encode_utf8(&mut buf)));
                i += 1;
            }
        }
    }
    re.push('$');
    crate::security::bounded_regex(&re, false, false, false)
        .map_err(|e| anyhow!("Invalid route glob '{glob}': {e}"))
}

/// Map lowercase Playwright abort codes to CDP `Network.ErrorReason` PascalCase enum names.
pub fn map_abort_reason(code: &str) -> Result<&'static str> {
    match code.to_ascii_lowercase().as_str() {
        "failed" => Ok("Failed"),
        "aborted" => Ok("Aborted"),
        "accessdenied" => Ok("AccessDenied"),
        "addressunreachable" => Ok("AddressUnreachable"),
        "blockedbyclient" => Ok("BlockedByClient"),
        "blockedbyresponse" => Ok("BlockedByResponse"),
        "connectionaborted" => Ok("ConnectionAborted"),
        "connectionclosed" => Ok("ConnectionClosed"),
        "connectionfailed" => Ok("ConnectionFailed"),
        "connectionrefused" => Ok("ConnectionRefused"),
        "connectionreset" => Ok("ConnectionReset"),
        "internetdisconnected" => Ok("InternetDisconnected"),
        "namenotresolved" => Ok("NameNotResolved"),
        "timedout" => Ok("TimedOut"),
        other => Err(anyhow!("unsupported abort error code: {other}")),
    }
}

fn handle_route(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let pattern = args
            .get("pattern")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing required parameter: pattern"))?
            .to_string();

        let abort_raw = args.get("abort").and_then(Value::as_str);
        let body = args
            .get("body")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let body_file_raw = args.get("bodyFile").and_then(Value::as_str);

        let mut sources = Vec::new();
        if abort_raw.is_some() {
            sources.push("\"abort\"");
        }
        if body.is_some() {
            sources.push("\"body\"");
        }
        if body_file_raw.is_some() {
            sources.push("\"bodyFile\"");
        }
        if sources.len() > 1 {
            let mut resp = ToolResponse::new();
            resp.add_error(format!(
                "Options {} are mutually exclusive",
                sources.join(" and ")
            ));
            return Ok(resp.to_mcp_result());
        }

        let abort = match abort_raw {
            Some(c) => Some(map_abort_reason(c)?.to_string()),
            None => None,
        };

        let mut add_headers: Vec<(String, String)> = Vec::new();
        if let Some(arr) = args.get("headers").and_then(Value::as_array) {
            for h in arr.iter().filter_map(Value::as_str) {
                let Some((k, v)) = h.split_once(':') else {
                    let mut resp = ToolResponse::new();
                    resp.add_error(format!("Invalid header \"{h}\": expected \"Name: Value\""));
                    return Ok(resp.to_mcp_result());
                };
                let key = k.trim();
                if key.is_empty() {
                    let mut resp = ToolResponse::new();
                    resp.add_error(format!("Invalid header \"{h}\": expected \"Name: Value\""));
                    return Ok(resp.to_mcp_result());
                }
                add_headers.push((key.to_string(), v.trim().to_string()));
            }
        }

        let remove_headers: Vec<String> = args
            .get("removeHeaders")
            .and_then(Value::as_str)
            .map(|csv| {
                csv.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let matcher = glob_to_regex(&pattern)?;
        let (_, _, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let body_file = match body_file_raw {
            Some(raw) => {
                let safe = crate::security::resolve_safe_read_path(&cfg, raw)?;
                let meta = tokio::fs::metadata(&safe).await?;
                if meta.len() > crate::security::MAX_READ_FILE_BYTES {
                    return Err(anyhow!("route bodyFile exceeds 50 MiB limit"));
                }
                Some(safe)
            }
            None => None,
        };

        let rule = RouteRule {
            pattern: pattern.clone(),
            matcher,
            resource_type: args
                .get("resourceType")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            abort,
            status: args.get("status").and_then(Value::as_u64).map(|n| n as u16),
            body,
            body_file,
            content_type: args
                .get("contentType")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            add_headers,
            remove_headers,
            allow_origin: args
                .get("allowOrigin")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            hits: 0,
        };

        {
            let routes = { ctx.lock().await.routes.clone() };
            routes.lock().await.push(rule);
        }
        BrowserContextManager::sync_fetch_interception_shared(&ctx).await;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Route added for pattern: {pattern}"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_route_list(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let snapshot: Vec<RouteRule> = {
            let routes = { ctx.lock().await.routes.clone() };
            let out = routes.lock().await.clone();
            out
        };

        let mut resp = ToolResponse::new();
        if snapshot.is_empty() {
            resp.add_result("No active routes");
            return Ok(resp.to_mcp_result());
        }

        let mut lines = Vec::with_capacity(snapshot.len());
        for (i, r) in snapshot.iter().enumerate() {
            let mut details = Vec::new();
            if let Some(ref rt) = r.resource_type {
                details.push(format!("resourceType={rt}"));
            }
            if let Some(ref ab) = r.abort {
                details.push(format!("abort={ab}"));
            }
            if let Some(st) = r.status {
                details.push(format!("status={st}"));
            }
            if let Some(ref b) = r.body {
                let preview = if b.len() > 50 {
                    format!("{}...", &b[..50])
                } else {
                    b.clone()
                };
                details.push(format!("body={preview}"));
            }
            if let Some(ref bf) = r.body_file {
                details.push(format!("bodyFile={}", bf.display()));
            }
            if let Some(ref ct) = r.content_type {
                details.push(format!("contentType={ct}"));
            }
            if let Some(ref ao) = r.allow_origin {
                details.push(format!("allowOrigin={ao}"));
            }
            details.push(format!("hits={}", r.hits));
            lines.push(format!("{}. {} ({})", i + 1, r.pattern, details.join(", ")));
        }
        resp.add_result(lines.join("\n"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_unroute(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let pattern = args.get("pattern").and_then(Value::as_str);
        let removed = {
            let routes = { ctx.lock().await.routes.clone() };
            let mut guard = routes.lock().await;
            let before = guard.len();
            if let Some(pat) = pattern {
                guard.retain(|r| r.pattern != pat);
            } else {
                guard.clear();
            }
            before - guard.len()
        };
        BrowserContextManager::sync_fetch_interception_shared(&ctx).await;

        let mut resp = ToolResponse::new();
        if let Some(pat) = pattern {
            resp.add_result(format!("Removed {removed} route(s) for pattern: {pat}"));
        } else {
            resp.add_result(format!("Removed all {removed} route(s)"));
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_url_globs_to_regex() {
        let r1 = glob_to_regex("**/api/users").expect("glob1");
        assert!(r1.is_match("https://example.com/api/users"));
        assert!(r1.is_match("http://127.0.0.1:8080/v1/api/users"));
        assert!(!r1.is_match("https://example.com/api/users/123"));

        let r2 = glob_to_regex("**/*.{png,jpg}").expect("glob2");
        assert!(r2.is_match("https://example.com/a/b/logo.png"));
        assert!(r2.is_match("https://example.com/photo.jpg"));
        assert!(!r2.is_match("https://example.com/photo.webp"));

        assert_eq!(
            map_abort_reason("blockedbyclient").expect("abort"),
            "BlockedByClient"
        );
        assert!(map_abort_reason("nope").is_err());
    }
}
