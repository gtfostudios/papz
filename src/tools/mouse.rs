//! Coordinate-based mouse interaction tools (`vision` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/mouse.ts`.

use crate::cdp::CdpClient;
use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml, SnapshotOptions};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_MOUSE_MOVE_XY: ToolDef = ToolDef {
    name: "browser_mouse_move_xy",
    capability: "vision",
    description: "Move mouse to a given viewport (x, y) position.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "x": { "type": "number", "description": "X coordinate." },
                "y": { "type": "number", "description": "Y coordinate." }
            },
            "required": ["x", "y"],
            "additionalProperties": false
        })
    },
    handler: handle_mouse_move_xy,
};

pub static BROWSER_MOUSE_CLICK_XY: ToolDef = ToolDef {
    name: "browser_mouse_click_xy",
    capability: "vision",
    description: "Click mouse button at a given viewport (x, y) position.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "x": { "type": "number", "description": "X coordinate." },
                "y": { "type": "number", "description": "Y coordinate." },
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "description": "Button to click, defaults to left."
                },
                "clickCount": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Number of clicks, defaults to 1."
                },
                "delay": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Time to wait between mouse down and mouse up in milliseconds, defaults to 0."
                }
            },
            "required": ["x", "y"],
            "additionalProperties": false
        })
    },
    handler: handle_mouse_click_xy,
};

pub static BROWSER_MOUSE_DOWN: ToolDef = ToolDef {
    name: "browser_mouse_down",
    capability: "vision",
    description: "Press mouse button down at the current mouse position.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "description": "Button to press, defaults to left."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_mouse_down,
};

pub static BROWSER_MOUSE_UP: ToolDef = ToolDef {
    name: "browser_mouse_up",
    capability: "vision",
    description: "Release mouse button at the current mouse position.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "description": "Button to release, defaults to left."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_mouse_up,
};

pub static BROWSER_MOUSE_DRAG_XY: ToolDef = ToolDef {
    name: "browser_mouse_drag_xy",
    capability: "vision",
    description: "Drag left mouse button from (startX, startY) to (endX, endY).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "startX": { "type": "number", "description": "Start X coordinate." },
                "startY": { "type": "number", "description": "Start Y coordinate." },
                "endX": { "type": "number", "description": "End X coordinate." },
                "endY": { "type": "number", "description": "End Y coordinate." }
            },
            "required": ["startX", "startY", "endX", "endY"],
            "additionalProperties": false
        })
    },
    handler: handle_mouse_drag_xy,
};

pub static BROWSER_MOUSE_WHEEL: ToolDef = ToolDef {
    name: "browser_mouse_wheel",
    capability: "vision",
    description: "Scroll mouse wheel at the current mouse position.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "deltaX": { "type": "number", "default": 0, "description": "Horizontal scroll delta." },
                "deltaY": { "type": "number", "default": 0, "description": "Vertical scroll delta." }
            },
            "additionalProperties": false
        })
    },
    handler: handle_mouse_wheel,
};

pub(crate) fn mouse_button_mask(button: &str) -> u32 {
    match button {
        "left" => 1,
        "right" => 2,
        "middle" => 4,
        _ => 1,
    }
}

fn require_coord(args: &Value, key: &str) -> Result<f64> {
    let val = args
        .get(key)
        .and_then(Value::as_f64)
        .ok_or_else(|| anyhow!("missing required numeric parameter: {key}"))?;
    if !val.is_finite() {
        return Err(anyhow!("coordinate {key} must be finite"));
    }
    Ok(val)
}

async fn release_mouse_dialog_safe(
    cdp: &CdpClient,
    sid: &str,
    x: f64,
    y: f64,
    button: &str,
    click_count: u32,
    timeout: Duration,
) -> Result<bool> {
    let mut events = cdp.subscribe();
    let release_fut = cdp.call(
        Some(sid),
        "Input.dispatchMouseEvent",
        json!({
            "type": "mouseReleased",
            "x": x,
            "y": y,
            "button": button,
            "buttons": 0,
            "clickCount": click_count
        }),
        timeout,
    );
    let dialog_fut = async {
        while let Ok(ev) = events.recv().await {
            if ev.session_id.as_deref() == Some(sid) && ev.method == "Page.javascriptDialogOpening"
            {
                break;
            }
        }
    };
    tokio::select! {
        res = release_fut => {
            res?;
            Ok(false)
        }
        _ = dialog_fut => Ok(true),
    }
}

fn handle_mouse_move_xy(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let x = require_coord(&args, "x")?;
        let y = require_coord(&args, "y")?;
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;

        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y }),
            cfg.action_timeout,
        )
        .await?;
        BrowserContextManager::set_mouse_pos_shared(&ctx, x, y).await;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Moved mouse to ({x}, {y})"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_mouse_click_xy(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let x = require_coord(&args, "x")?;
        let y = require_coord(&args, "y")?;
        let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
        let click_count = args
            .get("clickCount")
            .and_then(Value::as_u64)
            .map(|c| c.clamp(1, 10) as u32)
            .unwrap_or(1);
        let delay_ms = args
            .get("delay")
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map(|d| d.min(10_000.0))
            .unwrap_or(0.0);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let timeout = cfg.action_timeout;
        let buttons = mouse_button_mask(button);

        // 1. Move cursor to target coordinates and record position.
        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": x, "y": y }),
            timeout,
        )
        .await?;
        BrowserContextManager::set_mouse_pos_shared(&ctx, x, y).await;

        // 2. Dispatch press/delay/release for each click, stopping early on JS dialog.
        for count in 1..=click_count {
            cdp.call(
                Some(&sid),
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mousePressed",
                    "x": x,
                    "y": y,
                    "button": button,
                    "buttons": buttons,
                    "clickCount": count
                }),
                timeout,
            )
            .await?;

            if delay_ms > 0.0 {
                tokio::time::sleep(Duration::from_secs_f64(delay_ms / 1000.0)).await;
            }

            if release_mouse_dialog_safe(&cdp, &sid, x, y, button, count, timeout).await? {
                break;
            }
        }

        // 3. Settle DOM handlers and capture post-action snapshot.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (headers, modal) = sync_tab_state(&ctx).await;
        let file_chooser = {
            let tabs = { ctx.lock().await.shared_tabs.clone() };
            let st = tabs.lock().await;
            st.current().and_then(|t| t.pending_file_chooser.clone())
        };
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        resp.set_file_chooser(file_chooser.clone());
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if file_chooser.is_none() {
            if let Ok(yaml) =
                capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), timeout).await
            {
                resp.set_snapshot(yaml);
            }
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_mouse_down(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let (x, y) = BrowserContextManager::mouse_pos_shared(&ctx).await;

        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": button,
                "buttons": mouse_button_mask(button),
                "clickCount": 1
            }),
            cfg.action_timeout,
        )
        .await?;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Pressed {button} mouse button at ({x}, {y})"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_mouse_up(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let (x, y) = BrowserContextManager::mouse_pos_shared(&ctx).await;

        let _ = release_mouse_dialog_safe(&cdp, &sid, x, y, button, 1, cfg.action_timeout).await?;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Released {button} mouse button at ({x}, {y})"));
        Ok(resp.to_mcp_result())
    })
}

fn handle_mouse_drag_xy(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let sx = require_coord(&args, "startX")?;
        let sy = require_coord(&args, "startY")?;
        let ex = require_coord(&args, "endX")?;
        let ey = require_coord(&args, "endY")?;

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseMoved", "x": sx, "y": sy }),
            timeout,
        )
        .await?;
        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": sx,
                "y": sy,
                "button": "left",
                "buttons": 1,
                "clickCount": 1
            }),
            timeout,
        )
        .await?;
        for step in 1..=5 {
            let f = f64::from(step) / 5.0;
            let mx = sx + (ex - sx) * f;
            let my = sy + (ey - sy) * f;
            cdp.call(
                Some(&sid),
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseMoved",
                    "x": mx,
                    "y": my,
                    "button": "left",
                    "buttons": 1
                }),
                timeout,
            )
            .await?;
        }
        let _ = release_mouse_dialog_safe(&cdp, &sid, ex, ey, "left", 1, timeout).await?;
        BrowserContextManager::set_mouse_pos_shared(&ctx, ex, ey).await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) =
            capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), timeout).await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_mouse_wheel(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let delta_x = args
            .get("deltaX")
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite())
            .unwrap_or(0.0);
        let delta_y = args
            .get("deltaY")
            .and_then(Value::as_f64)
            .filter(|d| d.is_finite())
            .unwrap_or(0.0);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let (x, y) = BrowserContextManager::mouse_pos_shared(&ctx).await;

        cdp.call(
            Some(&sid),
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseWheel",
                "x": x,
                "y": y,
                "deltaX": delta_x,
                "deltaY": delta_y
            }),
            cfg.action_timeout,
        )
        .await?;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut resp = ToolResponse::new();
        resp.add_result(format!("Scrolled mouse wheel by ({delta_x}, {delta_y})"));
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_mouse_button_masks_and_validates_coords() {
        assert_eq!(mouse_button_mask("left"), 1);
        assert_eq!(mouse_button_mask("right"), 2);
        assert_eq!(mouse_button_mask("middle"), 4);
        assert_eq!(mouse_button_mask("unknown"), 1);

        assert_eq!(require_coord(&json!({ "x": 12.5 }), "x").unwrap(), 12.5);
        assert!(require_coord(&json!({}), "x").is_err());
        assert!(require_coord(&json!({ "x": "10" }), "x").is_err());
    }
}
