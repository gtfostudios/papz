//! Line-delimited JSON-RPC 2.0 MCP server over stdio.
//! Invariant: stdout is strictly reserved for MCP JSON-RPC frames; all logs go to stderr.

use crate::context::BrowserContextManager;
use crate::tools::ToolRegistry;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

pub const SERVER_NAME: &str = "papz";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_RPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Run the stdio MCP loop until EOF or shutdown signal, with an idle browser watchdog.
pub async fn run_stdio_server(
    ctx: Arc<Mutex<BrowserContextManager>>,
    registry: Arc<ToolRegistry>,
) -> Result<()> {
    // 1. Spawn background idle watchdog to close headless Chromium when inactive.
    let watchdog_ctx = Arc::clone(&ctx);
    let watchdog = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            interval.tick().await;
            BrowserContextManager::close_if_idle_shared(&watchdog_ctx).await;
        }
    });

    // 2. Process line-delimited JSON-RPC frames over stdin/stdout with clean SIGINT/SIGTERM teardown.
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let read_res = tokio::select! {
            biased;
            _ = shutdown_signal() => break,
            res = reader.read_until(b'\n', &mut buf) => res?,
        };
        if read_res == 0 {
            break;
        }
        if buf.len() > MAX_RPC_FRAME_BYTES {
            let err =
                JsonRpcResponse::err(Value::Null, -32600, "Request frame exceeds 16 MiB limit");
            let mut serialized = serde_json::to_string(&err)?;
            serialized.push('\n');
            stdout.write_all(serialized.as_bytes()).await?;
            stdout.flush().await?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_raw_frame(trimmed, &ctx, &registry).await {
            let mut serialized = serde_json::to_string(&reply)?;
            serialized.push('\n');
            stdout.write_all(serialized.as_bytes()).await?;
            stdout.flush().await?;
        }
    }

    // 3. Clean teardown on EOF/signal: stop watchdog and close any open Chromium process.
    watchdog.abort();
    BrowserContextManager::close_browser_shared(&ctx).await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Parse and dispatch a single JSON-RPC request frame. Returns `None` for notifications.
pub async fn handle_raw_frame(
    raw: &str,
    ctx: &Arc<Mutex<BrowserContextManager>>,
    registry: &ToolRegistry,
) -> Option<Value> {
    let req: JsonRpcRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::to_value(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ))
            .ok();
        }
    };

    // JSON-RPC notifications omit `id` and must not receive a response.
    let id = req.id?;

    let resp = match req.method.as_str() {
        "initialize" => {
            let client_ver = req
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            )
        }
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => {
            let tools = registry.list_schemas();
            JsonRpcResponse::ok(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let cfg = { ctx.lock().await.config.clone() };
            if let Err(e) = crate::security::check_tool_policy(&cfg, name) {
                let mut resp = crate::response::ToolResponse::new();
                resp.add_error(e.to_string());
                JsonRpcResponse::ok(id, resp.to_mcp_result())
            } else {
                match registry.dispatch(name, args, ctx).await {
                    Ok(tool_result) => JsonRpcResponse::ok(id, tool_result),
                    Err(e) => JsonRpcResponse::err(id, -32602, e.to_string()),
                }
            }
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    };

    serde_json::to_value(resp).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ResolvedConfig;

    #[tokio::test]
    async fn handles_initialize_ping_and_tools_list() {
        let cfg = ResolvedConfig::default();
        let reg = ToolRegistry::for_config(&cfg);
        let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

        let init = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            &ctx,
            &reg,
        )
        .await
        .expect("init reply");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init["result"]["serverInfo"]["name"], "papz");

        // Notification must return None.
        let notif = handle_raw_frame(
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &ctx,
            &reg,
        )
        .await;
        assert!(notif.is_none());

        let ping = handle_raw_frame(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, &ctx, &reg)
            .await
            .expect("ping reply");
        assert_eq!(ping["result"], json!({}));

        let list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            &ctx,
            &reg,
        )
        .await
        .expect("tools/list reply");
        assert!(list["result"]["tools"].is_array());
    }
}
