//! Network request inspection tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/network.ts`.

use crate::context::{BrowserContextManager, NetworkEntry};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_NETWORK_REQUESTS: ToolDef = ToolDef {
    name: "browser_network_requests",
    capability: "core",
    description: "Returns a numbered list of recent network requests of the page since loading.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "static": {
                    "type": "boolean",
                    "description": "Include successful static resources (images, fonts, scripts, styles). Defaults to false."
                },
                "includeStatic": {
                    "type": "boolean",
                    "description": "Alias for static (backward compatibility)."
                },
                "filter": {
                    "type": "string",
                    "description": "Optional regex pattern to filter request URLs."
                },
                "all": {
                    "type": "boolean",
                    "description": "Include requests from earlier navigations instead of only the latest navigation."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the network requests log to."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_network_requests,
};

pub static BROWSER_NETWORK_REQUEST: ToolDef = ToolDef {
    name: "browser_network_request",
    capability: "core",
    description: "Returns full details (headers and body) of a single network request by 1-based index from browser_network_requests.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "index": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "1-based index of the request printed by browser_network_requests."
                },
                "part": {
                    "type": "string",
                    "enum": ["request-headers", "request-body", "response-headers", "response-body"],
                    "description": "Optional single section to return instead of the full summary."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the output to."
                }
            },
            "required": ["index"],
            "additionalProperties": false
        })
    },
    handler: handle_network_request_detail,
};

pub static BROWSER_NETWORK_CLEAR: ToolDef = ToolDef {
    name: "browser_network_clear",
    capability: "core",
    description: "Clear all captured network requests for the current tab.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_network_clear,
};

fn handle_network_clear(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let tabs = { ctx.lock().await.shared_tabs.clone() };
        let mut st = tabs.lock().await;
        if let Some(tab) = st.current_mut() {
            tab.network.clear();
            tab.next_request_index = 1;
        }
        let mut resp = ToolResponse::new();
        resp.add_result("Cleared network requests");
        Ok(resp.to_mcp_result())
    })
}

pub static BROWSER_NETWORK_STATE_SET: ToolDef = ToolDef {
    name: "browser_network_state_set",
    capability: "network",
    description: "Sets the browser network state to online or offline.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "state": {
                    "type": "string",
                    "enum": ["online", "offline"],
                    "description": "Set to offline to simulate offline mode, or online to restore connectivity."
                }
            },
            "required": ["state"],
            "additionalProperties": false
        })
    },
    handler: handle_network_state_set,
};

fn handle_network_state_set(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let state = args
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: state"))?;
        let offline = match state {
            "offline" => true,
            "online" => false,
            other => {
                return Err(anyhow!(
                    "invalid network state '{other}'; expected online or offline"
                ))
            }
        };
        BrowserContextManager::set_offline_shared(&ctx, offline).await?;
        let mut resp = ToolResponse::new();
        resp.add_result(format!("Network is now {state}"));
        Ok(resp.to_mcp_result())
    })
}

fn is_dynamic_resource(resource_type: &str) -> bool {
    matches!(
        resource_type.to_ascii_lowercase().as_str(),
        "document" | "xhr" | "fetch" | "eventsource" | "websocket"
    )
}

fn is_successful(entry: &NetworkEntry) -> bool {
    entry.failed_error.is_none() && entry.status.is_some_and(|code| code < 400)
}

fn render_request_line(e: &NetworkEntry) -> String {
    if let Some(ref err) = e.failed_error {
        format!("[{}] {} => [FAILED] {err}", e.method, e.url)
    } else if let Some(code) = e.status {
        let text = e.status_text.as_deref().unwrap_or("");
        if text.is_empty() {
            format!("[{}] {} => [{code}]", e.method, e.url)
        } else {
            format!("[{}] {} => [{code}] {text}", e.method, e.url)
        }
    } else {
        format!("[{}] {} => [pending]", e.method, e.url)
    }
}

fn handle_network_requests(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let include_static = args
            .get("static")
            .or_else(|| args.get("includeStatic"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let include_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
        let filename = args.get("filename").and_then(Value::as_str);
        let filter_re = match args.get("filter").and_then(Value::as_str) {
            Some(pat) if !pat.is_empty() => {
                Some(crate::security::bounded_regex(pat, false, false, false)?)
            }
            _ => None,
        };

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;

        let (cfg, entries) = {
            let mgr = ctx.lock().await;
            let cfg = mgr.config.clone();
            let tabs = mgr.shared_tabs.clone();
            drop(mgr);

            let st = tabs.lock().await;
            let entries: Vec<NetworkEntry> = match st.current() {
                Some(tab) => tab
                    .network
                    .iter()
                    .filter(|e| include_all || e.nav_generation == tab.nav_generation)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            (cfg, entries)
        };

        let mut lines: Vec<String> = Vec::new();
        let mut hidden_static = 0usize;
        for entry in &entries {
            if !include_static && !is_dynamic_resource(&entry.resource_type) && is_successful(entry)
            {
                hidden_static += 1;
                continue;
            }
            if let Some(ref re) = filter_re {
                if !re.is_match(&entry.url) {
                    continue;
                }
            }
            lines.push(format!("{}. {}", entry.index, render_request_line(entry)));
        }

        if hidden_static > 0 {
            let plural = if hidden_static == 1 { "" } else { "s" };
            let pronoun = if hidden_static == 1 { "it" } else { "them" };
            lines.push(format!(
                "\nNote: {hidden_static} static request{plural} not shown, run with \"static\" option to see {pronoun}."
            ));
        }

        let body = lines.join("\n");
        let mut resp = ToolResponse::new();
        if let Some(path_arg) = filename {
            let out_path =
                BrowserContextManager::resolve_output_path(&cfg, Some(path_arg), "network", "log")?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, body.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Network]({})", out_path.display()));
        } else {
            resp.add_result(body);
        }

        Ok(resp.to_mcp_result())
    })
}

fn format_headers_block(headers: &[(String, String)], indent: &str) -> Vec<String> {
    headers
        .iter()
        .map(|(k, v)| format!("{indent}{k}: {v}"))
        .collect()
}

fn handle_network_request_detail(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let index = args
            .get("index")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .filter(|&n| n >= 1)
            .ok_or_else(|| anyhow!("missing or invalid 1-based integer parameter: index"))?;
        let part = args.get("part").and_then(Value::as_str);
        let filename = args.get("filename").and_then(Value::as_str);

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let found = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let st = tabs.lock().await;
            st.current()
                .and_then(|t| t.network.iter().find(|n| n.index == index).cloned())
        };

        let Some(entry) = found else {
            let mut resp = ToolResponse::new();
            resp.add_error(format!(
                "Request #{index} not found. Use browser_network_requests to see available indexes."
            ));
            return Ok(resp.to_mcp_result());
        };

        let text = match part {
            Some("request-headers") => format_headers_block(&entry.request_headers, "").join("\n"),
            Some("request-body") => entry.post_data.clone().unwrap_or_default(),
            Some("response-headers") => {
                format_headers_block(&entry.response_headers, "").join("\n")
            }
            Some("response-body") => {
                let cdp = engine.as_cdp().ok_or_else(|| {
                    anyhow!(
                        "Reading raw network response bodies requires Chromium CDP (active engine: '{}')",
                        engine.kind()
                    )
                })?;
                let res = cdp
                    .call(
                        Some(&sid),
                        "Network.getResponseBody",
                        json!({ "requestId": entry.request_id }),
                        cfg.action_timeout,
                    )
                    .await?;
                let body = res.get("body").and_then(Value::as_str).unwrap_or("");
                if res.get("base64Encoded").and_then(Value::as_bool) == Some(true) {
                    format!("[base64 response body: {} chars]", body.len())
                } else {
                    body.to_string()
                }
            }
            None => {
                let mut lines = vec![
                    format!("#{} [{}] {}", entry.index, entry.method, entry.url),
                    String::new(),
                    "  General".to_string(),
                ];
                if let Some(code) = entry.status {
                    let st = entry.status_text.as_deref().unwrap_or("");
                    lines.push(format!("    status:    [{code}] {st}"));
                } else if let Some(ref err) = entry.failed_error {
                    lines.push(format!("    status:    [FAILED] {err}"));
                }
                lines.push(format!("    type:      {}", entry.resource_type));
                if let Some(ref mime) = entry.mime_type {
                    lines.push(format!("    mimeType:  {mime}"));
                }
                if !entry.request_headers.is_empty() {
                    lines.push(String::new());
                    lines.push("  Request headers".to_string());
                    lines.extend(format_headers_block(&entry.request_headers, "    "));
                }
                if !entry.response_headers.is_empty() {
                    lines.push(String::new());
                    lines.push("  Response headers".to_string());
                    lines.extend(format_headers_block(&entry.response_headers, "    "));
                }
                let mut hints = Vec::new();
                if entry.post_data.is_some() {
                    hints.push(
                        "Call browser_network_request with part=\"request-body\" to read the request body."
                            .to_string(),
                    );
                }
                if entry
                    .status
                    .is_some_and(|c| c != 204 && c != 304 && !(100..200).contains(&c))
                {
                    hints.push(
                        "Call browser_network_request with part=\"response-body\" to read the response body."
                            .to_string(),
                    );
                }
                if !hints.is_empty() {
                    lines.push(String::new());
                    lines.extend(hints);
                }
                lines.join("\n")
            }
            Some(other) => return Err(anyhow!("unsupported request part: {other}")),
        };

        let mut resp = ToolResponse::new();
        if let Some(path_arg) = filename {
            let out_path =
                BrowserContextManager::resolve_output_path(&cfg, Some(path_arg), "request", "txt")?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, text.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Request]({})", out_path.display()));
        } else {
            resp.add_result(text);
        }
        Ok(resp.to_mcp_result())
    })
}

pub static BROWSER_NETWORK_EXPORT_HAR: ToolDef = ToolDef {
    name: "browser_network_export_har",
    capability: "network",
    description: "Export captured network requests on the active tab to a standard W3C HAR 1.2 JSON file (drag-and-drop into Chrome DevTools Network tab).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Optional output .har path (defaults to outputDir/network-<ts>.har)."
                },
                "all": {
                    "type": "boolean",
                    "description": "Include requests from earlier navigations on this tab (default false)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_network_export_har,
};

/// Build a W3C HAR 1.2 JSON document from captured `NetworkEntry` records.
pub fn build_har_document(entries: &[NetworkEntry]) -> Value {
    let har_entries: Vec<Value> = entries
        .iter()
        .map(|e| {
            let req_headers: Vec<Value> = e
                .request_headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let resp_headers: Vec<Value> = e
                .response_headers
                .iter()
                .map(|(k, v)| json!({ "name": k, "value": v }))
                .collect();
            let mut req_obj = json!({
                "method": e.method,
                "url": e.url,
                "httpVersion": "HTTP/1.1",
                "cookies": [],
                "headers": req_headers,
                "queryString": [],
                "headersSize": -1,
                "bodySize": e.post_data.as_ref().map(|s| s.len() as i64).unwrap_or(0),
            });
            if let (Some(ref post), Some(map)) = (&e.post_data, req_obj.as_object_mut()) {
                map.insert(
                    "postData".to_string(),
                    json!({ "mimeType": "text/plain", "text": post }),
                );
            }
            json!({
                "startedDateTime": "1970-01-01T00:00:00.000Z",
                "time": 0,
                "request": req_obj,
                "response": {
                    "status": e.status.unwrap_or(0),
                    "statusText": e.status_text.as_deref().or(e.failed_error.as_deref()).unwrap_or(""),
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": resp_headers,
                    "content": {
                        "size": 0,
                        "mimeType": e.mime_type.as_deref().unwrap_or("application/octet-stream"),
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": -1,
                },
                "cache": {},
                "timings": { "send": 0, "wait": 0, "receive": 0 },
                "_resourceType": e.resource_type,
            })
        })
        .collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": {
                "name": "papz",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "pages": [],
            "entries": har_entries,
        }
    })
}

fn handle_network_export_har(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let include_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
        let filename = args.get("filename").and_then(Value::as_str);

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;

        let (cfg, entries) = {
            let mgr = ctx.lock().await;
            let cfg = mgr.config.clone();
            let tabs = mgr.shared_tabs.clone();
            drop(mgr);

            let st = tabs.lock().await;
            let list: Vec<NetworkEntry> = match st.current() {
                Some(tab) => tab
                    .network
                    .iter()
                    .filter(|e| include_all || e.nav_generation == tab.nav_generation)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            (cfg, list)
        };

        let out_path =
            BrowserContextManager::resolve_output_path(&cfg, filename, "network", "har")?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let har = build_har_document(&entries);
        let bytes = serde_json::to_vec_pretty(&har)?;
        tokio::fs::write(&out_path, &bytes)
            .await
            .with_context(|| format!("failed to write {}", out_path.display()))?;
        crate::security::set_private_file_permissions(&out_path);

        let errors = entries
            .iter()
            .filter(|e| e.failed_error.is_some() || e.status.is_some_and(|s| s >= 400))
            .count();

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Exported {} network entry(ies) ({errors} error(s), {:.1} KiB) as HAR 1.2.\n- [HAR Export]({})",
            entries.len(),
            bytes.len() as f64 / 1024.0,
            out_path.display()
        ));
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_successful_static_assets_but_keeps_errors_and_fetches() {
        let ok_img = NetworkEntry {
            index: 1,
            request_id: "1".into(),
            method: "GET".into(),
            url: "http://127.0.0.1/logo.png".into(),
            resource_type: "Image".into(),
            status: Some(200),
            status_text: Some("OK".into()),
            failed_error: None,
            mime_type: Some("image/png".into()),
            request_headers: Vec::new(),
            post_data: None,
            response_headers: Vec::new(),
            nav_generation: 1,
        };
        assert!(!is_dynamic_resource(&ok_img.resource_type) && is_successful(&ok_img));

        let err_img = NetworkEntry {
            status: Some(404),
            ..ok_img.clone()
        };
        assert!(!is_successful(&err_img));
        assert!(is_dynamic_resource("Fetch"));
        assert!(is_dynamic_resource("XHR"));

        let har = build_har_document(&[ok_img, err_img]);
        assert_eq!(
            har.pointer("/log/version").and_then(Value::as_str),
            Some("1.2")
        );
        assert_eq!(
            har.pointer("/log/entries")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(2)
        );
    }
}
