//! Accessibility snapshot and ref-based interaction tools (`core` capability).
//! Implements the MCP accessibility snapshot and element interaction tool contract.

use crate::context::BrowserContextManager;
use crate::engine::{BrowserEngine, MouseEvent, MouseEventType};
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_with_oopifs, capture_snapshot_yaml, capture_snapshot_yaml_engine,
    diff_snapshot_yaml, extract_target_arg, resolve_actionable_box, resolve_actionable_box_engine,
    truncate_snapshot_budget, SnapshotOptions,
};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_SNAPSHOT: ToolDef = ToolDef {
    name: "browser_snapshot",
    capability: "core",
    description: "Capture accessibility snapshot of the current page with element refs (preferred over screenshots for actions).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "ref": {
                    "type": "string",
                    "description": "Optional element ref to scope the snapshot subtree."
                },
                "target": {
                    "type": "string",
                    "description": "Optional element ref or CSS selector to scope the snapshot subtree."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save the snapshot YAML instead of returning it inline."
                },
                "depth": {
                    "type": "integer",
                    "description": "Optional maximum tree depth to render."
                },
                "boxes": {
                    "type": "boolean",
                    "description": "Include viewport bounding boxes as [box=x,y,width,height]."
                },
                "diff": {
                    "type": "boolean",
                    "description": "Return only changed lines (+ ancestor paths) compared to the previous snapshot on this tab (saves 60-90% tokens)."
                },
                "maxChars": {
                    "type": "integer",
                    "minimum": 200,
                    "description": "Optional character budget cap; cleanly truncates on a line boundary."
                },
                "includeHidden": {
                    "type": "boolean",
                    "description": "Include visually camouflaged or zero-opacity nodes normally stripped by the prompt-injection filter (QA debugging)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_snapshot,
};

pub static BROWSER_CLICK: ToolDef = ToolDef {
    name: "browser_click",
    capability: "core",
    description: "Perform click on a web page element by snapshot ref or selector.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable element description."
                },
                "ref": {
                    "type": "string",
                    "description": "Exact target element reference from browser_snapshot (e.g. e5)."
                },
                "target": {
                    "type": "string",
                    "description": "Exact target element reference from browser_snapshot or unique CSS selector."
                },
                "doubleClick": {
                    "type": "boolean",
                    "description": "Perform a double click instead of a single click."
                },
                "button": {
                    "type": "string",
                    "enum": ["left", "right", "middle"],
                    "description": "Mouse button to click (defaults to left)."
                },
                "modifiers": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": ["Alt", "Control", "ControlOrMeta", "Meta", "Shift"]
                    },
                    "description": "Modifier keys held during click."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_click,
};

pub static BROWSER_DRAG: ToolDef = ToolDef {
    name: "browser_drag",
    capability: "core",
    description: "Perform drag and drop between two elements on the page.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "startElement": { "type": "string", "description": "Human-readable source element description." },
                "startRef": { "type": "string", "description": "Source element ref from browser_snapshot." },
                "startTarget": { "type": "string", "description": "Source element ref or unique CSS selector." },
                "endElement": { "type": "string", "description": "Human-readable destination element description." },
                "endRef": { "type": "string", "description": "Destination element ref from browser_snapshot." },
                "endTarget": { "type": "string", "description": "Destination element ref or unique CSS selector." }
            },
            "additionalProperties": false
        })
    },
    handler: handle_drag,
};

pub static BROWSER_HOVER: ToolDef = ToolDef {
    name: "browser_hover",
    capability: "core",
    description: "Hover mouse over an element on the page by snapshot ref or selector.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." }
            },
            "additionalProperties": false
        })
    },
    handler: handle_hover,
};

pub static BROWSER_SELECT_OPTION: ToolDef = ToolDef {
    name: "browser_select_option",
    capability: "core",
    description: "Select one or more options in a dropdown (<select>) by value or visible label.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." },
                "values": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Option values or visible labels to select."
                }
            },
            "required": ["values"],
            "additionalProperties": false
        })
    },
    handler: handle_select_option,
};

pub static BROWSER_CHECK: ToolDef = ToolDef {
    name: "browser_check",
    capability: "core-input",
    description: "Check a checkbox or radio button by snapshot ref or selector.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." }
            },
            "additionalProperties": false
        })
    },
    handler: |args, ctx| Box::pin(handle_set_checked(args, ctx, true)),
};

pub static BROWSER_UNCHECK: ToolDef = ToolDef {
    name: "browser_uncheck",
    capability: "core-input",
    description: "Uncheck a checkbox by snapshot ref or selector.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." }
            },
            "additionalProperties": false
        })
    },
    handler: |args, ctx| Box::pin(handle_set_checked(args, ctx, false)),
};

pub static BROWSER_GENERATE_LOCATOR: ToolDef = ToolDef {
    name: "browser_generate_locator",
    capability: "testing",
    description:
        "Generate a clean locator expression (getByRole/getByLabel/getByTestId/locator) for the given element to use in tests.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": { "type": "string", "description": "Human-readable element description." },
                "ref": { "type": "string", "description": "Exact target element reference from browser_snapshot." },
                "target": { "type": "string", "description": "Exact target element reference or unique CSS selector." }
            },
            "additionalProperties": false
        })
    },
    handler: handle_generate_locator,
};

/// Convert Playwright modifier names to CDP `Input.dispatchMouseEvent` bitmask
/// (Alt=1, Control=2, Meta=4, Shift=8).
pub fn modifiers_bitmask(args: &Value) -> u32 {
    let Some(arr) = args.get("modifiers").and_then(Value::as_array) else {
        return 0;
    };
    let mut mask = 0u32;
    for m in arr.iter().filter_map(Value::as_str) {
        match m {
            "Alt" => mask |= 1,
            "Control" | "ControlOrMeta" => mask |= 2,
            "Meta" => mask |= 4,
            "Shift" => mask |= 8,
            _ => {}
        }
    }
    mask
}

fn button_bitmask(button: &str) -> u32 {
    match button {
        "left" => 1,
        "right" => 2,
        "middle" => 4,
        _ => 1,
    }
}

fn handle_snapshot(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let opts = SnapshotOptions {
            target: extract_target_arg(&args).map(ToOwned::to_owned),
            max_depth: args
                .get("depth")
                .and_then(Value::as_u64)
                .map(|d| d as usize),
            boxes: args.get("boxes").and_then(Value::as_bool).unwrap_or(false),
            preserve_refs: false,
            include_hidden: args
                .get("includeHidden")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let filename = args.get("filename").and_then(Value::as_str);
        let diff_mode = args.get("diff").and_then(Value::as_bool).unwrap_or(false);
        let max_chars = args
            .get("maxChars")
            .and_then(Value::as_u64)
            .map(|n| n.max(200) as usize);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let child_sessions = BrowserContextManager::child_sessions_shared(&ctx).await;
        let full_yaml_res = if let Some(cdp) = engine.as_cdp() {
            capture_snapshot_with_oopifs(cdp, &sid, &child_sessions, &opts, cfg.action_timeout)
                .await
        } else {
            capture_snapshot_yaml_engine(engine.as_ref(), &sid, &opts, cfg.action_timeout).await
        };
        let full_yaml = match full_yaml_res {
            Ok(y) => y,
            Err(e) => {
                let mut resp = ToolResponse::new();
                resp.add_error(e.to_string());
                return Ok(resp.to_mcp_result());
            }
        };

        let prev_yaml =
            BrowserContextManager::swap_last_snapshot_shared(&ctx, full_yaml.clone()).await;
        let mut yaml = if diff_mode {
            match prev_yaml {
                Some(ref prev) => diff_snapshot_yaml(prev, &full_yaml),
                None => full_yaml,
            }
        } else {
            full_yaml
        };
        if let Some(budget) = max_chars {
            yaml = truncate_snapshot_budget(&yaml, budget);
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        resp.set_modal(modal);

        if let Some(path_arg) = filename {
            let out_path = BrowserContextManager::resolve_output_path(
                &cfg,
                Some(path_arg),
                "snapshot",
                "yml",
            )?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, yaml.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Snapshot]({})", out_path.display()));
        } else {
            resp.set_snapshot(yaml);
        }

        Ok(resp.to_mcp_result())
    })
}

fn handle_click(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let double_click = args
            .get("doubleClick")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
        let modifiers = modifiers_bitmask(&args);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        // 1. Wait until target element is connected, visible, enabled, and scrolled into view.
        let elem_box_res = if let Some(cdp) = engine.as_cdp() {
            resolve_actionable_box(cdp, &sid, &target, true, timeout).await
        } else {
            resolve_actionable_box_engine(engine.as_ref(), &sid, &target, true, timeout).await
        };
        let elem_box = match elem_box_res {
            Ok(b) => b,
            Err(e) => {
                let mut resp = ToolResponse::new();
                resp.add_error(e.to_string());
                return Ok(resp.to_mcp_result());
            }
        };
        let (x, y) = elem_box.center();

        // 2. Dispatch mouse click sequence through CDP (dialog-race safe) or protocol-agnostic BrowserEngine.
        if let Some(cdp) = engine.as_cdp() {
            dispatch_mouse_click(cdp, &sid, x, y, button, modifiers, double_click, timeout).await?;
        } else {
            let clicks = if double_click { 2 } else { 1 };
            for click_count in 1..=clicks {
                engine
                    .dispatch_mouse(
                        &sid,
                        MouseEvent {
                            kind: MouseEventType::Moved,
                            x,
                            y,
                            button: None,
                            buttons: None,
                            click_count: None,
                            modifiers,
                            delta_x: None,
                            delta_y: None,
                        },
                        timeout,
                    )
                    .await?;
                engine
                    .dispatch_mouse(
                        &sid,
                        MouseEvent {
                            kind: MouseEventType::Pressed,
                            x,
                            y,
                            button: Some(button.to_string()),
                            buttons: Some(1),
                            click_count: Some(click_count),
                            modifiers,
                            delta_x: None,
                            delta_y: None,
                        },
                        timeout,
                    )
                    .await?;
                engine
                    .dispatch_mouse(
                        &sid,
                        MouseEvent {
                            kind: MouseEventType::Released,
                            x,
                            y,
                            button: Some(button.to_string()),
                            buttons: Some(0),
                            click_count: Some(click_count),
                            modifiers,
                            delta_x: None,
                            delta_y: None,
                        },
                        timeout,
                    )
                    .await?;
            }
        }
        BrowserContextManager::set_mouse_pos_shared(&ctx, x, y).await;

        // 3. Give synchronous DOM handlers / microtasks a brief beat to settle before snapshot.
        if engine.as_cdp().is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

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
            let yaml_res = if let Some(cdp) = engine.as_cdp() {
                capture_snapshot_yaml(cdp, &sid, &SnapshotOptions::default(), timeout).await
            } else {
                capture_snapshot_yaml_engine(
                    engine.as_ref(),
                    &sid,
                    &SnapshotOptions::default(),
                    timeout,
                )
                .await
            };
            if let Ok(yaml) = yaml_res {
                resp.set_snapshot(yaml);
            }
        }

        Ok(resp.to_mcp_result())
    })
}

fn handle_drag(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let start_target = args
            .get("startRef")
            .or_else(|| args.get("startTarget"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing required parameter: startRef (or startTarget)"))?
            .to_string();
        let end_target = args
            .get("endRef")
            .or_else(|| args.get("endTarget"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("missing required parameter: endRef (or endTarget)"))?
            .to_string();

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        let start_box = match resolve_actionable_box_engine(
            engine.as_ref(),
            &sid,
            &start_target,
            false,
            timeout,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                let mut resp = ToolResponse::new();
                resp.add_error(e.to_string());
                return Ok(resp.to_mcp_result());
            }
        };
        let end_box =
            match resolve_actionable_box_engine(engine.as_ref(), &sid, &end_target, false, timeout)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    let mut resp = ToolResponse::new();
                    resp.add_error(e.to_string());
                    return Ok(resp.to_mcp_result());
                }
            };

        let (sx, sy) = start_box.center();
        let (ex, ey) = end_box.center();

        engine
            .dispatch_mouse(
                &sid,
                MouseEvent {
                    kind: MouseEventType::Moved,
                    x: sx,
                    y: sy,
                    button: None,
                    buttons: None,
                    click_count: None,
                    modifiers: 0,
                    delta_x: None,
                    delta_y: None,
                },
                timeout,
            )
            .await?;
        engine
            .dispatch_mouse(
                &sid,
                MouseEvent {
                    kind: MouseEventType::Pressed,
                    x: sx,
                    y: sy,
                    button: Some("left".into()),
                    buttons: Some(1),
                    click_count: Some(1),
                    modifiers: 0,
                    delta_x: None,
                    delta_y: None,
                },
                timeout,
            )
            .await?;
        for step in 1..=5 {
            let f = f64::from(step) / 5.0;
            let mx = sx + (ex - sx) * f;
            let my = sy + (ey - sy) * f;
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Moved,
                        x: mx,
                        y: my,
                        button: Some("left".into()),
                        buttons: Some(1),
                        click_count: None,
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    timeout,
                )
                .await?;
        }
        engine
            .dispatch_mouse(
                &sid,
                MouseEvent {
                    kind: MouseEventType::Released,
                    x: ex,
                    y: ey,
                    button: Some("left".into()),
                    buttons: Some(0),
                    click_count: Some(1),
                    modifiers: 0,
                    delta_x: None,
                    delta_y: None,
                },
                timeout,
            )
            .await?;
        BrowserContextManager::set_mouse_pos_shared(&ctx, ex, ey).await;

        if engine.as_cdp().is_some() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else if let Ok(yaml) = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            timeout,
        )
        .await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_mouse_click(
    cdp: &crate::cdp::CdpClient,
    sid: &str,
    x: f64,
    y: f64,
    button: &str,
    modifiers: u32,
    double_click: bool,
    timeout: Duration,
) -> Result<()> {
    let buttons = button_bitmask(button);

    cdp.call(
        Some(sid),
        "Input.dispatchMouseEvent",
        json!({
            "type": "mouseMoved",
            "x": x,
            "y": y,
            "modifiers": modifiers
        }),
        timeout,
    )
    .await?;

    let clicks = if double_click { 2 } else { 1 };
    let mut events = cdp.subscribe();
    for click_count in 1..=clicks {
        cdp.call(
            Some(sid),
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": button,
                "buttons": buttons,
                "clickCount": click_count,
                "modifiers": modifiers
            }),
            timeout,
        )
        .await?;

        // Race `mouseReleased` against `Page.javascriptDialogOpening` because synchronous
        // alert()/confirm()/prompt() handlers pause Chromium's input ACK until handled.
        let release_fut = cdp.call(
            Some(sid),
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": x,
                "y": y,
                "button": button,
                "buttons": 0,
                "clickCount": click_count,
                "modifiers": modifiers
            }),
            timeout,
        );
        let dialog_fut = async {
            while let Ok(ev) = events.recv().await {
                if ev.session_id.as_deref() == Some(sid)
                    && ev.method == "Page.javascriptDialogOpening"
                {
                    break;
                }
            }
        };
        tokio::select! {
            res = release_fut => { res?; }
            _ = dialog_fut => { break; }
        }
    }
    Ok(())
}

/// Select matching `<option>`s by value or trimmed label text and dispatch `input` + `change`.
pub async fn select_element_options(
    engine: &dyn BrowserEngine,
    sid: &str,
    target: &str,
    values: &[String],
    timeout: Duration,
) -> Result<()> {
    let target_lit = serde_json::to_string(target)?;
    let vals_lit = serde_json::to_string(values)?;
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const wanted = new Set({vals_lit}); \
            const refs = window.__cdpMcpRefs; \
            const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
            if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
            if (el.tagName.toLowerCase() !== 'select') return {{ err: 'Element is not a <select>: ' + el.tagName }}; \
            let matched = 0; \
            for (const opt of Array.from(el.options)) {{ \
                const hit = wanted.has(opt.value) || wanted.has((opt.textContent || '').trim()); \
                if (el.multiple) {{ \
                    opt.selected = hit; \
                    if (hit) matched++; \
                }} else if (hit && matched === 0) {{ \
                    opt.selected = true; \
                    matched++; \
                }} \
            }} \
            if (matched === 0) return {{ err: 'No matching option found for values: ' + Array.from(wanted).join(', ') }}; \
            el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
            el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
            return {{ ok: true }}; \
        }})()"
    );

    let res = engine.evaluate(sid, &expr, false, timeout).await?;
    if let Some(err) = res
        .value
        .as_ref()
        .and_then(|v| v.get("err"))
        .and_then(Value::as_str)
    {
        return Err(anyhow!("{err}"));
    }
    Ok(())
}

fn handle_hover(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        let box_res = if let Some(cdp) = engine.as_cdp() {
            resolve_actionable_box(cdp, &sid, &target, false, timeout).await
        } else {
            resolve_actionable_box_engine(engine.as_ref(), &sid, &target, false, timeout).await
        };
        let elem_box = match box_res {
            Ok(b) => b,
            Err(e) => {
                let mut resp = ToolResponse::new();
                resp.add_error(e.to_string());
                return Ok(resp.to_mcp_result());
            }
        };
        let (x, y) = elem_box.center();

        engine
            .dispatch_mouse(
                &sid,
                MouseEvent {
                    kind: MouseEventType::Moved,
                    x,
                    y,
                    button: None,
                    buttons: None,
                    click_count: None,
                    modifiers: 0,
                    delta_x: None,
                    delta_y: None,
                },
                timeout,
            )
            .await?;
        BrowserContextManager::set_mouse_pos_shared(&ctx, x, y).await;

        if engine.as_cdp().is_some() {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else {
            let yaml_res = if let Some(cdp) = engine.as_cdp() {
                capture_snapshot_yaml(cdp, &sid, &SnapshotOptions::default(), timeout).await
            } else {
                capture_snapshot_yaml_engine(
                    engine.as_ref(),
                    &sid,
                    &SnapshotOptions::default(),
                    timeout,
                )
                .await
            };
            if let Ok(yaml) = yaml_res {
                resp.set_snapshot(yaml);
            }
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_select_option(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let values: Vec<String> = args
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing required array parameter: values"))?
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect();
        if values.is_empty() {
            return Err(anyhow!("values array must not be empty"));
        }

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        let box_res = if let Some(cdp) = engine.as_cdp() {
            resolve_actionable_box(cdp, &sid, &target, true, timeout).await
        } else {
            resolve_actionable_box_engine(engine.as_ref(), &sid, &target, true, timeout).await
        };
        if let Err(e) = box_res {
            let mut resp = ToolResponse::new();
            resp.add_error(e.to_string());
            return Ok(resp.to_mcp_result());
        }
        if let Err(e) =
            select_element_options(engine.as_ref(), &sid, &target, &values, timeout).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(e.to_string());
            return Ok(resp.to_mcp_result());
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        if let Some(dlg) = modal {
            resp.set_modal(Some(dlg));
        } else {
            let yaml_res = if let Some(cdp) = engine.as_cdp() {
                capture_snapshot_yaml(cdp, &sid, &SnapshotOptions::default(), timeout).await
            } else {
                capture_snapshot_yaml_engine(
                    engine.as_ref(),
                    &sid,
                    &SnapshotOptions::default(),
                    timeout,
                )
                .await
            };
            if let Ok(yaml) = yaml_res {
                resp.set_snapshot(yaml);
            }
        }
        Ok(resp.to_mcp_result())
    })
}

async fn handle_set_checked(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
    desired: bool,
) -> Result<Value> {
    let target = extract_target_arg(&args)
        .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
        .to_string();

    let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
    let timeout = cfg.action_timeout;

    let box_res = if let Some(cdp) = engine.as_cdp() {
        resolve_actionable_box(cdp, &sid, &target, true, timeout).await
    } else {
        resolve_actionable_box_engine(engine.as_ref(), &sid, &target, true, timeout).await
    };
    if let Err(e) = box_res {
        let mut resp = ToolResponse::new();
        resp.add_error(e.to_string());
        return Ok(resp.to_mcp_result());
    }

    let target_lit = serde_json::to_string(&target)?;
    let want = if desired { "true" } else { "false" };
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const refs = window.__cdpMcpRefs; \
            const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
            if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
            if (Boolean(el.checked) !== {want}) {{ \
                el.checked = {want}; \
                el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
            }} \
            return {{ ok: true }}; \
        }})()"
    );
    let res = engine.evaluate(&sid, &expr, false, timeout).await?;

    let mut resp = ToolResponse::new();
    if let Some(err) = res
        .value
        .as_ref()
        .and_then(|v| v.get("err"))
        .and_then(Value::as_str)
    {
        resp.add_error(err.to_string());
    } else {
        resp.add_result(if desired {
            format!("Checked {target}")
        } else {
            format!("Unchecked {target}")
        });
    }
    Ok(resp.to_mcp_result())
}

fn js_single_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("'{escaped}'")
}

/// Format an extracted DOM element descriptor into a clean locator expression
/// (compatible with `getByTestId` / `getByRole` / `getByLabel` / `locator` test syntax).
pub fn format_locator_expr(info: &Value) -> String {
    if let Some(tid) = info
        .get("testId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByTestId({})", js_single_quote(tid));
    }
    if let (Some(role), Some(name)) = (
        info.get("role")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty()),
        info.get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty()),
    ) {
        return format!(
            "getByRole({}, {{ name: {} }})",
            js_single_quote(role),
            js_single_quote(name)
        );
    }
    if let Some(lbl) = info
        .get("label")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByLabel({})", js_single_quote(lbl));
    }
    if let Some(ph) = info
        .get("placeholder")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByPlaceholder({})", js_single_quote(ph));
    }
    if let Some(alt) = info
        .get("alt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByAltText({})", js_single_quote(alt));
    }
    if let Some(title) = info
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByTitle({})", js_single_quote(title));
    }
    if let Some(id) = info
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("locator({})", js_single_quote(&format!("#{id}")));
    }
    if let Some(text) = info
        .get("text")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return format!("getByText({})", js_single_quote(text));
    }
    let css = info.get("css").and_then(Value::as_str).unwrap_or("*");
    format!("locator({})", js_single_quote(css))
}

fn handle_generate_locator(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let target_lit = serde_json::to_string(&target)?;
        let expr = format!(
            "(() => {{ \
                const t = {target_lit}; \
                const refs = window.__cdpMcpRefs; \
                const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
                if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
                const norm = (s) => (s || '').replace(/\\s+/g, ' ').trim(); \
                const tag = el.tagName.toLowerCase(); \
                const explicitRole = (el.getAttribute('role') || '').trim().split(/\\s+/)[0].toLowerCase(); \
                let role = explicitRole; \
                if (!role) {{ \
                    if (tag === 'a' && el.hasAttribute('href')) role = 'link'; \
                    else if (tag === 'button' || tag === 'summary') role = 'button'; \
                    else if (/^h[1-6]$/.test(tag)) role = 'heading'; \
                    else if (tag === 'textarea') role = 'textbox'; \
                    else if (tag === 'select') role = el.multiple ? 'listbox' : 'combobox'; \
                    else if (tag === 'input') {{ \
                        const it = (el.getAttribute('type') || 'text').toLowerCase(); \
                        if (it === 'checkbox') role = 'checkbox'; \
                        else if (it === 'radio') role = 'radio'; \
                        else if (it === 'submit' || it === 'button' || it === 'reset') role = 'button'; \
                        else if (it === 'search') role = 'searchbox'; \
                        else if (it === 'range') role = 'slider'; \
                        else if (it === 'number') role = 'spinbutton'; \
                        else if (it !== 'hidden') role = 'textbox'; \
                    }} \
                    else if (tag === 'img' && el.getAttribute('alt')) role = 'img'; \
                    else if (tag === 'ul' || tag === 'ol') role = 'list'; \
                    else if (tag === 'li') role = 'listitem'; \
                    else if (tag === 'nav') role = 'navigation'; \
                    else if (tag === 'main') role = 'main'; \
                }} \
                let label = ''; \
                if (el.id) {{ \
                    const l = document.querySelector('label[for=\"' + CSS.escape(el.id) + '\"]'); \
                    if (l) label = norm(l.innerText || l.textContent); \
                }} \
                if (!label) {{ \
                    const p = el.closest('label'); \
                    if (p) {{ \
                        const c = p.cloneNode(true); \
                        c.querySelectorAll('input,textarea,select').forEach(n => n.remove()); \
                        label = norm(c.textContent); \
                    }} \
                }} \
                let name = norm(el.getAttribute('aria-label')) || label; \
                if (!name && (role === 'button' || role === 'link' || role === 'heading' || role === 'tab' || role === 'menuitem')) {{ \
                    name = norm(el.innerText || el.textContent).slice(0, 120); \
                }} \
                if (!name && tag === 'input' && (role === 'button')) name = norm(el.value); \
                if (!name && tag === 'img') name = norm(el.getAttribute('alt')); \
                const testId = norm(el.getAttribute('data-testid')); \
                const cssPath = (() => {{ \
                    if (el.id) return '#' + CSS.escape(el.id); \
                    const parts = []; \
                    let cur = el; \
                    while (cur && cur.nodeType === 1 && cur !== document.body && parts.length < 5) {{ \
                        let seg = cur.tagName.toLowerCase(); \
                        if (cur.id) {{ parts.unshift('#' + CSS.escape(cur.id)); break; }} \
                        const parent = cur.parentElement; \
                        if (parent) {{ \
                            const siblings = Array.from(parent.children).filter(s => s.tagName === cur.tagName); \
                            if (siblings.length > 1) seg += ':nth-of-type(' + (siblings.indexOf(cur) + 1) + ')'; \
                        }} \
                        parts.unshift(seg); \
                        cur = parent; \
                    }} \
                    return parts.join(' > ') || tag; \
                }})(); \
                const rawText = norm(el.innerText || el.textContent); \
                return {{ \
                    testId, \
                    role, \
                    name, \
                    label, \
                    placeholder: norm(el.getAttribute('placeholder')), \
                    alt: norm(el.getAttribute('alt')), \
                    title: norm(el.getAttribute('title')), \
                    id: el.id || '', \
                    text: rawText.length > 0 && rawText.length <= 80 ? rawText : '', \
                    css: cssPath \
                }}; \
            }})()"
        );

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                cfg.action_timeout,
            )
            .await?;

        let mut resp = ToolResponse::new();
        if let Some(err) = res.pointer("/result/value/err").and_then(Value::as_str) {
            resp.add_error(err.to_string());
        } else if let Some(info) = res.pointer("/result/value") {
            resp.add_result(format_locator_expr(info));
        } else {
            resp.add_error(format!("Failed to generate locator for {target}"));
        }
        Ok(resp.to_mcp_result())
    })
}

pub(crate) async fn sync_tab_state(
    ctx: &Arc<Mutex<BrowserContextManager>>,
) -> (
    Vec<crate::context::TabHeader>,
    Option<crate::context::PendingDialog>,
) {
    let mut mgr = ctx.lock().await;
    let has_dialog = {
        let st = mgr.shared_tabs.lock().await;
        st.current().is_some_and(|t| t.pending_dialog.is_some())
    };
    if !has_dialog {
        let _ = mgr.sync_active_tab_metadata().await;
    }
    let st = mgr.shared_tabs.lock().await;
    (
        st.headers(),
        st.current().and_then(|t| t.pending_dialog.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_modifier_bitmask_per_cdp_spec() {
        assert_eq!(modifiers_bitmask(&json!({})), 0);
        assert_eq!(
            modifiers_bitmask(&json!({ "modifiers": ["Shift", "Control"] })),
            8 | 2
        );
        assert_eq!(
            modifiers_bitmask(&json!({ "modifiers": ["Alt", "Meta"] })),
            1 | 4
        );
    }

    #[test]
    fn formats_locators_by_priority() {
        assert_eq!(
            format_locator_expr(&json!({ "testId": "save-btn", "role": "button", "name": "Save" })),
            "getByTestId('save-btn')"
        );
        assert_eq!(
            format_locator_expr(&json!({ "role": "button", "name": "Save's Now" })),
            "getByRole('button', { name: 'Save\\'s Now' })"
        );
        assert_eq!(
            format_locator_expr(&json!({ "label": "Email Address" })),
            "getByLabel('Email Address')"
        );
        assert_eq!(
            format_locator_expr(&json!({ "id": "hero-card", "css": "#hero-card" })),
            "locator('#hero-card')"
        );
    }
}
