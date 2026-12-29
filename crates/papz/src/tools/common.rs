//! Core lifecycle and window management tools (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/common.ts`.

use crate::config::Viewport;
use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_CLOSE: ToolDef = ToolDef {
    name: "browser_close",
    capability: "core",
    description: "Close the browser and all open tabs.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_close,
};

pub static BROWSER_RESIZE: ToolDef = ToolDef {
    name: "browser_resize",
    capability: "core",
    description: "Resize the browser window",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "width": {
                    "type": "number",
                    "description": "Width of the browser window"
                },
                "height": {
                    "type": "number",
                    "description": "Height of the browser window"
                }
            },
            "required": ["width", "height"],
            "additionalProperties": false
        })
    },
    handler: handle_resize,
};

fn handle_close(_args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        BrowserContextManager::close_browser_shared(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.add_result("No open tabs.");
        Ok(resp.to_mcp_result())
    })
}

fn handle_resize(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let width = parse_positive_u32(&args, "width")?;
        let height = parse_positive_u32(&args, "height")?;

        {
            let mut mgr = ctx.lock().await;
            let device_scale_factor = mgr.config.viewport.device_scale_factor;
            mgr.config.viewport = Viewport {
                width,
                height,
                device_scale_factor,
            };
        }
        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        engine
            .set_viewport(&sid, width, height, cfg.action_timeout)
            .await?;

        let (headers, modal) = {
            let mgr = ctx.lock().await;
            let st = mgr.shared_tabs.lock().await;
            (
                st.headers(),
                st.current().and_then(|t| t.pending_dialog.clone()),
            )
        };

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Resized viewport to {width}x{height}"));
        resp.set_tabs(headers);
        resp.set_modal(modal);
        Ok(resp.to_mcp_result())
    })
}

fn parse_positive_u32(args: &Value, key: &str) -> Result<u32> {
    let raw = args
        .get(key)
        .and_then(Value::as_f64)
        .ok_or_else(|| anyhow!("missing or invalid numeric parameter: {key}"))?;
    if !(1.0..=16384.0).contains(&raw) {
        return Err(anyhow!("{key} must be between 1 and 16384"));
    }
    Ok(raw.round() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_viewport_dimensions() {
        assert_eq!(
            parse_positive_u32(&json!({"width": 390}), "width").unwrap(),
            390
        );
        assert_eq!(
            parse_positive_u32(&json!({"width": 1280.4}), "width").unwrap(),
            1280
        );
        assert!(parse_positive_u32(&json!({"width": 0}), "width").is_err());
        assert!(parse_positive_u32(&json!({"width": -10}), "width").is_err());
        assert!(parse_positive_u32(&json!({}), "width").is_err());
    }
}
