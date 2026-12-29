//! Keyboard input and typing tools (`core-input` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/keyboard.ts`.

use crate::cdp::CdpClient;
use crate::context::BrowserContextManager;
use crate::engine::{BrowserEngine, KeyEvent, KeyEventType};
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_yaml, capture_snapshot_yaml_engine, extract_target_arg,
    resolve_actionable_box, resolve_actionable_box_engine, SnapshotOptions,
};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_PRESS_KEY: ToolDef = ToolDef {
    name: "browser_press_key",
    capability: "core-input",
    description:
        "Press a key or chord on the keyboard (e.g. Enter, Escape, Tab, ArrowDown, Control+a).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "key": {
                    "type": "string",
                    "description": "Name of the key to press or character/chord to generate (e.g. Enter, ArrowLeft, Control+a, a)."
                }
            },
            "required": ["key"],
            "additionalProperties": false
        })
    },
    handler: handle_press_key,
};

pub static BROWSER_TYPE: ToolDef = ToolDef {
    name: "browser_type",
    capability: "core-input",
    description: "Type or fill text into an editable element by snapshot ref or selector.",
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
                    "description": "Exact target element reference from browser_snapshot."
                },
                "target": {
                    "type": "string",
                    "description": "Exact target element reference from browser_snapshot or unique CSS selector."
                },
                "text": {
                    "type": "string",
                    "description": "Text to type into the element."
                },
                "submit": {
                    "type": "boolean",
                    "description": "Whether to press Enter after typing."
                },
                "slowly": {
                    "type": "boolean",
                    "description": "Type one character at a time via key events instead of filling at once."
                }
            },
            "required": ["text"],
            "additionalProperties": false
        })
    },
    handler: handle_type,
};

pub static BROWSER_KEYDOWN: ToolDef = ToolDef {
    name: "browser_keydown",
    capability: "core-input",
    description: "Press and hold a key down on the keyboard.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "key": { "type": "string", "description": "Name of the key to press down." }
            },
            "required": ["key"],
            "additionalProperties": false
        })
    },
    handler: |args, ctx| Box::pin(handle_key_edge(args, ctx, true)),
};

pub static BROWSER_KEYUP: ToolDef = ToolDef {
    name: "browser_keyup",
    capability: "core-input",
    description: "Release a held key on the keyboard.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "key": { "type": "string", "description": "Name of the key to release." }
            },
            "required": ["key"],
            "additionalProperties": false
        })
    },
    handler: |args, ctx| Box::pin(handle_key_edge(args, ctx, false)),
};

pub static BROWSER_PRESS_SEQUENTIALLY: ToolDef = ToolDef {
    name: "browser_press_sequentially",
    capability: "core-input",
    description: "Type text key by key into the currently focused element.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "text": { "type": "string", "description": "Text to type key by key." },
                "submit": { "type": "boolean", "description": "Press Enter after typing." }
            },
            "required": ["text"],
            "additionalProperties": false
        })
    },
    handler: handle_press_sequentially,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySpec {
    pub key: String,
    pub code: String,
    pub windows_vk: u32,
    pub text: Option<String>,
    pub modifiers: u32,
}

/// Parse a Playwright key name or chord (e.g. `"Enter"`, `"Shift+Tab"`, `"Control+a"`, `"a"`).
pub fn parse_key_chord(raw: &str) -> Result<KeySpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("key must not be empty"));
    }

    let parts: Vec<&str> = if trimmed == "+" {
        vec!["+"]
    } else {
        trimmed.split('+').collect()
    };

    let mut modifiers = 0u32;
    for mod_part in &parts[..parts.len().saturating_sub(1)] {
        match *mod_part {
            "Alt" => modifiers |= 1,
            "Control" | "ControlOrMeta" => modifiers |= 2,
            "Meta" => modifiers |= 4,
            "Shift" => modifiers |= 8,
            other => return Err(anyhow!("unknown modifier in key chord '{raw}': {other}")),
        }
    }

    let base = parts.last().copied().unwrap_or(trimmed);
    let (key, code, vk, mut text) = match base {
        "Enter" => ("Enter".into(), "Enter".into(), 13, Some("\r".into())),
        "Tab" => ("Tab".into(), "Tab".into(), 9, None),
        "Escape" | "Esc" => ("Escape".into(), "Escape".into(), 27, None),
        "Backspace" => ("Backspace".into(), "Backspace".into(), 8, None),
        "Delete" => ("Delete".into(), "Delete".into(), 46, None),
        "Space" | " " => (" ".into(), "Space".into(), 32, Some(" ".into())),
        "ArrowLeft" => ("ArrowLeft".into(), "ArrowLeft".into(), 37, None),
        "ArrowUp" => ("ArrowUp".into(), "ArrowUp".into(), 38, None),
        "ArrowRight" => ("ArrowRight".into(), "ArrowRight".into(), 39, None),
        "ArrowDown" => ("ArrowDown".into(), "ArrowDown".into(), 40, None),
        "Home" => ("Home".into(), "Home".into(), 36, None),
        "End" => ("End".into(), "End".into(), 35, None),
        "PageUp" => ("PageUp".into(), "PageUp".into(), 33, None),
        "PageDown" => ("PageDown".into(), "PageDown".into(), 34, None),
        "Insert" => ("Insert".into(), "Insert".into(), 45, None),
        "F1" => ("F1".into(), "F1".into(), 112, None),
        "F2" => ("F2".into(), "F2".into(), 113, None),
        "F3" => ("F3".into(), "F3".into(), 114, None),
        "F4" => ("F4".into(), "F4".into(), 115, None),
        "F5" => ("F5".into(), "F5".into(), 116, None),
        "F6" => ("F6".into(), "F6".into(), 117, None),
        "F7" => ("F7".into(), "F7".into(), 118, None),
        "F8" => ("F8".into(), "F8".into(), 119, None),
        "F9" => ("F9".into(), "F9".into(), 120, None),
        "F10" => ("F10".into(), "F10".into(), 121, None),
        "F11" => ("F11".into(), "F11".into(), 122, None),
        "F12" => ("F12".into(), "F12".into(), 123, None),
        single if single.chars().count() == 1 => {
            let ch = single.chars().next().unwrap_or(' ');
            let (code, vk) = if ch.is_ascii_alphabetic() {
                let up = ch.to_ascii_uppercase();
                (format!("Key{up}"), up as u32)
            } else if ch.is_ascii_digit() {
                (format!("Digit{ch}"), ch as u32)
            } else {
                (String::new(), ch as u32)
            };
            (single.to_string(), code, vk, Some(single.to_string()))
        }
        other => (other.to_string(), other.to_string(), 0, None),
    };

    // Suppress character insertion when Control/Alt/Meta shortcut modifiers are active.
    if (modifiers & (1 | 2 | 4)) != 0 {
        text = None;
    }

    Ok(KeySpec {
        key,
        code,
        windows_vk: vk,
        text,
        modifiers,
    })
}

/// Dispatch a full key press (`keyDown`/`rawKeyDown` -> `keyUp`) over CDP.
pub async fn dispatch_key_press(
    cdp: &CdpClient,
    sid: &str,
    key_name: &str,
    timeout: Duration,
) -> Result<()> {
    let spec = parse_key_chord(key_name)?;
    let down_type = if spec.text.is_some() {
        "keyDown"
    } else {
        "rawKeyDown"
    };

    let mut down = json!({
        "type": down_type,
        "key": spec.key,
        "code": spec.code,
        "windowsVirtualKeyCode": spec.windows_vk,
        "nativeVirtualKeyCode": spec.windows_vk,
        "modifiers": spec.modifiers,
    });
    if let Some(ref txt) = spec.text {
        if let Some(obj) = down.as_object_mut() {
            obj.insert("text".to_string(), json!(txt));
            obj.insert("unmodifiedText".to_string(), json!(txt));
        }
    }

    cdp.call(Some(sid), "Input.dispatchKeyEvent", down, timeout)
        .await?;
    cdp.call(
        Some(sid),
        "Input.dispatchKeyEvent",
        json!({
            "type": "keyUp",
            "key": spec.key,
            "code": spec.code,
            "windowsVirtualKeyCode": spec.windows_vk,
            "nativeVirtualKeyCode": spec.windows_vk,
            "modifiers": spec.modifiers,
        }),
        timeout,
    )
    .await?;
    Ok(())
}

/// Fill an editable element (`<input>`, `<textarea>`, or `contenteditable`) instantaneously,
/// firing native `input` and `change` events so vanilla and framework listeners react.
pub async fn fill_element_value(
    engine: &dyn BrowserEngine,
    sid: &str,
    target: &str,
    value: &str,
    timeout: Duration,
) -> Result<()> {
    let target_lit = serde_json::to_string(target)?;
    let value_lit = serde_json::to_string(value)?;
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const v = {value_lit}; \
            const refs = window.__cdpMcpRefs; \
            const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
            if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
            el.focus(); \
            const tag = el.tagName.toLowerCase(); \
            if (tag === 'input' || tag === 'textarea') {{ \
                const proto = tag === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; \
                const setter = proto ? Object.getOwnPropertyDescriptor(proto, 'value')?.set : null; \
                if (setter) setter.call(el, v); else el.value = v; \
                el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
                return {{ ok: true }}; \
            }} \
            if (el.isContentEditable) {{ \
                el.textContent = v; \
                el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                return {{ ok: true }}; \
            }} \
            return {{ err: 'Element is not editable: ' + tag }}; \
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

async fn focus_element(
    engine: &dyn BrowserEngine,
    sid: &str,
    target: &str,
    timeout: Duration,
) -> Result<()> {
    let target_lit = serde_json::to_string(target)?;
    let expr = format!(
        "(() => {{ \
            const t = {target_lit}; \
            const refs = window.__cdpMcpRefs; \
            const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
            if (!el || !el.isConnected) return false; \
            el.focus(); \
            return true; \
        }})()"
    );
    let res = engine.evaluate(sid, &expr, false, timeout).await?;
    if res.value.and_then(|v| v.as_bool()) != Some(true) {
        return Err(anyhow!("failed to focus element '{target}'"));
    }
    Ok(())
}

async fn dispatch_key_press_engine(
    engine: &dyn BrowserEngine,
    sid: &str,
    key_name: &str,
    timeout: Duration,
) -> Result<()> {
    if let Some(cdp) = engine.as_cdp() {
        return dispatch_key_press(cdp, sid, key_name, timeout).await;
    }
    let spec = parse_key_chord(key_name)?;
    let down_kind = if spec.text.is_some() {
        KeyEventType::KeyDown
    } else {
        KeyEventType::RawKeyDown
    };
    engine
        .dispatch_key(
            sid,
            KeyEvent {
                kind: down_kind,
                key: spec.key.clone(),
                code: spec.code.clone(),
                text: spec.text.clone(),
                modifiers: spec.modifiers,
                windows_vk: spec.windows_vk,
            },
            timeout,
        )
        .await?;
    engine
        .dispatch_key(
            sid,
            KeyEvent {
                kind: KeyEventType::KeyUp,
                key: spec.key,
                code: spec.code,
                text: None,
                modifiers: spec.modifiers,
                windows_vk: spec.windows_vk,
            },
            timeout,
        )
        .await?;
    Ok(())
}

fn handle_press_key(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let key = args
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: key"))?
            .to_string();

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        if let Err(e) = dispatch_key_press_engine(engine.as_ref(), &sid, &key, timeout).await {
            let mut resp = ToolResponse::new();
            resp.add_error(e.to_string());
            return Ok(resp.to_mcp_result());
        }

        let mut resp = ToolResponse::new();
        if key == "Enter" {
            if engine.as_cdp().is_some() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let (headers, modal) = sync_tab_state(&ctx).await;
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
        } else {
            resp.add_result(format!("Pressed key {key}"));
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_type(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: text"))?
            .to_string();
        let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
        let slowly = args.get("slowly").and_then(Value::as_bool).unwrap_or(false);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        // 1. Wait until target is connected, visible, enabled, and scrolled into view.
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

        // 2. Type slowly character-by-character OR fill value immediately.
        if slowly {
            if let Err(e) = focus_element(engine.as_ref(), &sid, &target, timeout).await {
                let mut resp = ToolResponse::new();
                resp.add_error(e.to_string());
                return Ok(resp.to_mcp_result());
            }
            for ch in text.chars() {
                let mut buf = [0u8; 4];
                let s = ch.encode_utf8(&mut buf);
                dispatch_key_press_engine(engine.as_ref(), &sid, s, timeout).await?;
            }
        } else if let Err(e) =
            fill_element_value(engine.as_ref(), &sid, &target, &text, timeout).await
        {
            let mut resp = ToolResponse::new();
            resp.add_error(e.to_string());
            return Ok(resp.to_mcp_result());
        }

        // 3. Optionally press Enter to submit.
        if submit {
            dispatch_key_press_engine(engine.as_ref(), &sid, "Enter", timeout).await?;
            if engine.as_cdp().is_some() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        let mut resp = ToolResponse::new();
        if submit || slowly {
            let (headers, modal) = sync_tab_state(&ctx).await;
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
        } else {
            resp.add_result(format!("Typed text into {target}"));
        }

        Ok(resp.to_mcp_result())
    })
}

async fn handle_key_edge(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
    is_down: bool,
) -> Result<Value> {
    let key_name = args
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required parameter: key"))?;
    let spec = parse_key_chord(key_name)?;
    let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;

    let kind = if is_down {
        if spec.text.is_some() {
            KeyEventType::KeyDown
        } else {
            KeyEventType::RawKeyDown
        }
    } else {
        KeyEventType::KeyUp
    };
    engine
        .dispatch_key(
            &sid,
            KeyEvent {
                kind,
                key: spec.key,
                code: spec.code,
                text: if is_down { spec.text } else { None },
                modifiers: spec.modifiers,
                windows_vk: spec.windows_vk,
            },
            cfg.action_timeout,
        )
        .await?;

    let mut resp = ToolResponse::new();
    resp.add_result(format!(
        "{} {key_name}",
        if is_down { "Key down" } else { "Key up" }
    ));
    Ok(resp.to_mcp_result())
}

fn handle_press_sequentially(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: text"))?
            .to_string();
        let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        for ch in text.chars() {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            dispatch_key_press_engine(engine.as_ref(), &sid, s, timeout).await?;
        }

        let mut resp = ToolResponse::new();
        if submit {
            dispatch_key_press_engine(engine.as_ref(), &sid, "Enter", timeout).await?;
            if engine.as_cdp().is_some() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let (headers, modal) = sync_tab_state(&ctx).await;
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
        } else {
            resp.add_result(format!("Typed {} character(s)", text.chars().count()));
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_keys_and_modifier_chords() {
        let enter = parse_key_chord("Enter").expect("Enter");
        assert_eq!(enter.windows_vk, 13);
        assert_eq!(enter.text.as_deref(), Some("\r"));

        let chord = parse_key_chord("Control+a").expect("Control+a");
        assert_eq!(chord.modifiers, 2);
        assert_eq!(chord.code, "KeyA");
        assert!(chord.text.is_none());

        let shift_tab = parse_key_chord("Shift+Tab").expect("Shift+Tab");
        assert_eq!(shift_tab.modifiers, 8);
        assert_eq!(shift_tab.windows_vk, 9);

        assert!(parse_key_chord("BogusMod+a").is_err());
    }
}
