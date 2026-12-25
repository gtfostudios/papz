//! Sandboxed QuickJS multi-step browser script tool (`script` capability).

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::script::{
    run_sandboxed_script, ScriptRunOptions, DEFAULT_SCRIPT_TIMEOUT_MS, MAX_SCRIPT_TIMEOUT_MS,
};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_RUN_CODE: ToolDef = ToolDef {
    name: "browser_run_code",
    capability: "script",
    description: "Run an ES2023 async JavaScript snippet inside a hard-bounded QuickJS sandbox (32 MiB heap, 512 KiB stack, timeout, zero host FS/network) with a persistent `state` object and protocol-agnostic `page.*` browser API (`goto`, `snapshot`, `title`, `url`, `text`, `eval`, `click`, `fill`, `scroll`, `wait`, `screenshot`, `cookies`). Enforces `--read-only` and `--allow-domains` on every browser call.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Async JavaScript body (can use `await page.*`, `console.log`, `state`, and `return <json>`)."
                },
                "timeoutMs": {
                    "type": "integer",
                    "description": "Execution timeout in milliseconds (default 15000, max 60000)."
                },
                "resetState": {
                    "type": "boolean",
                    "description": "Clear persistent host-side `state` object before running (default false)."
                }
            },
            "required": ["code"],
            "additionalProperties": false
        })
    },
    handler: handle_run_code,
};

fn handle_run_code(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let code = args
            .get("code")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: code"))?
            .to_string();
        let timeout_ms = args
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_MS)
            .clamp(100, MAX_SCRIPT_TIMEOUT_MS);
        let reset_state = args
            .get("resetState")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        match run_sandboxed_script(
            ctx,
            ScriptRunOptions {
                code,
                timeout_ms,
                reset_state,
            },
        )
        .await
        {
            Ok(outcome) => {
                let mut resp = ToolResponse::new();
                let payload = json!({
                    "result": outcome.value,
                    "logs": outcome.logs,
                    "stateKeys": outcome.state_keys,
                    "durationMs": outcome.duration_ms
                });
                resp.add_result(serde_json::to_string_pretty(&payload)?);
                Ok(resp.to_mcp_result())
            }
            Err(err) => {
                let mut resp = ToolResponse::new();
                resp.add_error(err.to_string());
                Ok(resp.to_mcp_result())
            }
        }
    })
}
