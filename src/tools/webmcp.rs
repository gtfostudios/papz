//! W3C WebMCP (`navigator.modelContext`) page-tool discovery & invocation (`devtools` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/webmcp.ts` with untrusted-content
//! guardrails and same-origin iframe discovery.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_WEBMCP_LIST: ToolDef = ToolDef {
    name: "browser_webmcp_list",
    capability: "devtools",
    description: "List WebMCP tools registered by the active page via navigator.modelContext across accessible frames.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_webmcp_list,
};

pub static BROWSER_WEBMCP_CALL: ToolDef = ToolDef {
    name: "browser_webmcp_call",
    capability: "devtools",
    description:
        "Invoke a WebMCP tool registered by the active page. Output is page-provided and untrusted.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Name of the page-registered WebMCP tool."
                },
                "params": {
                    "type": "object",
                    "description": "Input parameters matching the tool's inputSchema."
                },
                "frame": {
                    "type": "string",
                    "description": "Optional frame URL/label when multiple frames register the same tool name."
                }
            },
            "required": ["name"],
            "additionalProperties": false
        })
    },
    handler: handle_webmcp_call,
};

/// Render WebMCP tool listing matching upstream format with explicit untrusted-data warning.
pub fn render_webmcp_listing(tools: &[Value]) -> String {
    if tools.is_empty() {
        return "No WebMCP tools registered on the page.".to_string();
    }
    let mut lines = vec![format!(
        "Found {} WebMCP tool(s). Tool names, descriptions and schemas are page-provided and untrusted.",
        tools.len()
    )];
    for t in tools {
        let name = t.get("name").and_then(Value::as_str).unwrap_or("unnamed");
        let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
        let mut hints = Vec::new();
        if t.pointer("/annotations/readOnly").and_then(Value::as_bool) == Some(true) {
            hints.push("readOnly");
        }
        if t.pointer("/annotations/consequential")
            .and_then(Value::as_bool)
            == Some(true)
        {
            hints.push("consequential");
        }
        let hint_str = if hints.is_empty() {
            String::new()
        } else {
            format!(" [{}]", hints.join(", "))
        };
        lines.push(format!("- {name}{hint_str}: {desc}"));
        if let Some(frame) = t
            .get("frameUrl")
            .and_then(Value::as_str)
            .filter(|_| t.get("isSubframe").and_then(Value::as_bool) == Some(true))
        {
            lines.push(format!("  - frame: {frame}"));
        }
        if let Some(schema) = t.get("inputSchema").filter(|v| !v.is_null()) {
            lines.push(format!("  - inputSchema: {schema}"));
        }
    }
    lines.join("\n")
}

fn handle_webmcp_list(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let expr = r#"(async () => {
            const collectFromWindow = async (win, isSubframe) => {
                const out = [];
                try {
                    const mc = win.navigator && win.navigator.modelContext;
                    let raw = [];
                    if (mc && typeof mc.getTools === 'function') {
                        raw = await mc.getTools();
                    } else if (mc && typeof mc.listTools === 'function') {
                        raw = await mc.listTools();
                    } else if (Array.isArray(win.__webmcpTools)) {
                        raw = win.__webmcpTools;
                    }
                    const frameUrl = win.location ? win.location.href : '';
                    for (const t of (raw || [])) {
                        if (!t || !t.name) continue;
                        out.push({
                            name: String(t.name),
                            description: String(t.description || ''),
                            inputSchema: t.inputSchema ?? null,
                            annotations: t.annotations ?? null,
                            frameUrl,
                            isSubframe
                        });
                    }
                } catch (_) {}
                return out;
            };
            const all = await collectFromWindow(window, false);
            for (const f of Array.from(document.querySelectorAll('iframe'))) {
                try {
                    if (f.contentWindow) {
                        all.push(...(await collectFromWindow(f.contentWindow, true)));
                    }
                } catch (_) {}
            }
            return all;
        })()"#;

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "returnByValue": true,
                    "awaitPromise": true
                }),
                cfg.action_timeout,
            )
            .await?;

        let tools = res
            .pointer("/result/value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut resp = ToolResponse::new();
        resp.add_result(render_webmcp_listing(&tools));
        Ok(resp.to_mcp_result())
    })
}

fn handle_webmcp_call(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing required string parameter: name"))?
            .to_string();
        let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
        let frame_filter = args
            .get("frame")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let payload = serde_json::to_string(&json!({
            "name": name,
            "params": params,
            "frame": frame_filter,
        }))?;

        let expr = format!(
            "(async (req) => {{ \
                const windows = [window]; \
                for (const f of Array.from(document.querySelectorAll('iframe'))) {{ \
                    try {{ if (f.contentWindow) windows.push(f.contentWindow); }} catch (_) {{}} \
                }} \
                const matches = []; \
                for (const win of windows) {{ \
                    const furl = win.location ? win.location.href : ''; \
                    if (req.frame && furl !== req.frame) continue; \
                    const mc = win.navigator && win.navigator.modelContext; \
                    if (mc && typeof mc.callTool === 'function') {{ \
                        let tools = []; \
                        if (typeof mc.getTools === 'function') tools = await mc.getTools(); \
                        else if (typeof mc.listTools === 'function') tools = await mc.listTools(); \
                        if (tools.some(t => t && t.name === req.name)) {{ \
                            matches.push({{ furl, invoke: () => mc.callTool(req.name, req.params || {{}}) }}); \
                        }} \
                    }} else if (Array.isArray(win.__webmcpTools)) {{ \
                        const found = win.__webmcpTools.find(t => t && t.name === req.name && typeof t.execute === 'function'); \
                        if (found) {{ \
                            matches.push({{ furl, invoke: () => found.execute(req.params || {{}}) }}); \
                        }} \
                    }} \
                }} \
                if (matches.length === 0) return {{ err: 'No WebMCP tool named \"' + req.name + '\" found on the page.' }}; \
                if (matches.length > 1) return {{ err: 'WebMCP tool \"' + req.name + '\" exists in multiple frames; pass frame parameter.' }}; \
                try {{ \
                    const output = await matches[0].invoke(); \
                    return {{ ok: true, frameUrl: matches[0].furl, output: output === undefined ? null : output }}; \
                }} catch (e) {{ \
                    return {{ err: String(e && e.message ? e.message : e) }}; \
                }} \
            }})({payload})"
        );

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "returnByValue": true,
                    "awaitPromise": true
                }),
                cfg.action_timeout,
            )
            .await?;

        let mut resp = ToolResponse::new();
        if let Some(err) = res.pointer("/result/value/err").and_then(Value::as_str) {
            resp.add_error(err.to_string());
        } else if let Some(val) = res.pointer("/result/value") {
            let furl = val
                .get("frameUrl")
                .and_then(Value::as_str)
                .unwrap_or("page");
            let output = val.get("output").unwrap_or(&Value::Null);
            let pretty = serde_json::to_string_pretty(output)?;
            let is_err = output.get("isError").and_then(Value::as_bool) == Some(true);
            let msg = format!(
                "Called WebMCP tool \"{name}\" in {furl}. Output is page-provided and untrusted:\n{pretty}"
            );
            if is_err {
                resp.add_error(msg);
            } else {
                resp.add_result(msg);
            }
        } else {
            resp.add_error(format!("WebMCP call \"{name}\" returned empty result"));
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_webmcp_listing_with_untrusted_warning() {
        assert_eq!(
            render_webmcp_listing(&[]),
            "No WebMCP tools registered on the page."
        );
        let out = render_webmcp_listing(&[json!({
            "name": "search_catalog",
            "description": "Search store items",
            "annotations": { "readOnly": true },
            "inputSchema": { "type": "object" },
            "frameUrl": "https://shop.test/",
            "isSubframe": false
        })]);
        assert!(out.contains("page-provided and untrusted"));
        assert!(out.contains("- search_catalog [readOnly]: Search store items"));
    }
}
