//! Tab management tool (`core-tabs` capability): list, new, close, select.
//! Mirrors upstream `packages/playwright-core/src/tools/backend/tabs.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml_engine, SnapshotOptions};
use crate::tools::navigate::navigate_current_tab;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_TABS: ToolDef = ToolDef {
    name: "browser_tabs",
    capability: "core-tabs",
    description: "List, create, close, or select a browser tab.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "new", "create", "close", "select"],
                    "description": "Operation to perform on tabs."
                },
                "index": {
                    "type": "integer",
                    "description": "0-based tab index for select/close (defaults to current tab for close)."
                },
                "url": {
                    "type": "string",
                    "description": "Optional URL to navigate to when action is new."
                },
                "isolatedContext": {
                    "type": "string",
                    "description": "Optional named isolated browser context for a new tab."
                }
            },
            "required": ["action"],
            "additionalProperties": false
        })
    },
    handler: handle_tabs,
};

fn handle_tabs(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: action"))?;
        let index = args
            .get("index")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let url = args.get("url").and_then(Value::as_str);
        let isolated = args.get("isolatedContext").and_then(Value::as_str);

        let mut include_snapshot = false;

        match action {
            "list" => {
                let mut mgr = ctx.lock().await;
                let _ = mgr.ensure_ready_engine().await?;
                let _ = mgr.sync_active_tab_metadata().await;
            }
            "new" | "create" => {
                {
                    let mut mgr = ctx.lock().await;
                    let _ = mgr.ensure_ready_engine().await?;
                    mgr.create_tab_in_context("about:blank", isolated).await?;
                }
                if let Some(raw_url) = url {
                    if let Some(err_msg) = navigate_current_tab(raw_url, &ctx).await? {
                        let mut resp = ToolResponse::new();
                        resp.add_error(err_msg);
                        return Ok(resp.to_mcp_result());
                    }
                    include_snapshot = true;
                }
            }
            "select" => {
                let idx = index.ok_or_else(|| anyhow!("Tab index is required for select"))?;
                let mut mgr = ctx.lock().await;
                mgr.select_tab(idx).await?;
                let _ = mgr.sync_active_tab_metadata().await;
                include_snapshot = true;
            }
            "close" => {
                let mut mgr = ctx.lock().await;
                mgr.close_tab(index).await?;
                let _ = mgr.sync_active_tab_metadata().await;
            }
            other => return Err(anyhow!("unsupported browser_tabs action: {other}")),
        }

        let headers = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let st = tabs.lock().await;
            st.headers()
        };

        let mut resp = ToolResponse::new();
        if headers.is_empty() {
            resp.add_result("No open tabs.");
        } else {
            let lines = headers
                .iter()
                .map(|t| {
                    let cur = if t.current { " (current)" } else { "" };
                    format!("- {}:{cur} [{}]({})", t.index, t.title, t.url)
                })
                .collect::<Vec<_>>()
                .join("\n");
            resp.add_result(lines);
        }
        resp.set_tabs(headers);

        if include_snapshot {
            if let Ok((engine, sid, cfg)) = BrowserContextManager::active_engine_shared(&ctx).await
            {
                if let Ok(yaml) = capture_snapshot_yaml_engine(
                    engine.as_ref(),
                    &sid,
                    &SnapshotOptions::default(),
                    cfg.action_timeout,
                )
                .await
                {
                    resp.set_snapshot(yaml);
                }
            }
        }

        Ok(resp.to_mcp_result())
    })
}
