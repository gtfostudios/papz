//! JavaScript modal dialog handler (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/dialogs.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml_engine, SnapshotOptions};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_HANDLE_DIALOG: ToolDef = ToolDef {
    name: "browser_handle_dialog",
    capability: "core",
    description: "Handle an open JavaScript alert, confirm, prompt, or beforeunload dialog.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "accept": {
                    "type": "boolean",
                    "description": "Whether to accept (true) or dismiss (false) the dialog."
                },
                "promptText": {
                    "type": "string",
                    "description": "Text to enter when accepting a prompt() dialog."
                }
            },
            "required": ["accept"],
            "additionalProperties": false
        })
    },
    handler: handle_dialog,
};

fn handle_dialog(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let accept = args
            .get("accept")
            .and_then(Value::as_bool)
            .ok_or_else(|| anyhow!("missing required boolean parameter: accept"))?;
        let prompt_text = args.get("promptText").and_then(Value::as_str);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;

        let has_dialog = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let st = tabs.lock().await;
            st.current().is_some_and(|t| t.pending_dialog.is_some())
        };
        if !has_dialog {
            let mut resp = ToolResponse::new();
            resp.add_error("No dialog visible");
            return Ok(resp.to_mcp_result());
        }

        engine
            .handle_dialog(&sid, accept, prompt_text, cfg.action_timeout)
            .await?;

        // Clear cached modal state immediately (Page.javascriptDialogClosed will also confirm).
        {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let mut st = tabs.lock().await;
            if let Some(tab) = st.current_mut() {
                tab.pending_dialog = None;
            }
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.add_result(if accept {
            "Dialog accepted"
        } else {
            "Dialog dismissed"
        });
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
