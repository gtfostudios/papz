//! Verification assertion tools (`testing` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/verify.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_tree_engine, capture_snapshot_yaml_engine, extract_target_arg, RawAriaNode,
    RawChild, SnapshotOptions,
};
use crate::tools::wait::is_text_visible;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_VERIFY_ELEMENT_VISIBLE: ToolDef = ToolDef {
    name: "browser_verify_element_visible",
    capability: "testing",
    description: "Verify that an element with the given ARIA role and accessible name is visible on the page.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "description": "ARIA role of the element (e.g. button, heading, link)."
                },
                "accessibleName": {
                    "type": "string",
                    "description": "Accessible name of the element as shown in the snapshot."
                }
            },
            "required": ["role", "accessibleName"],
            "additionalProperties": false
        })
    },
    handler: handle_verify_element_visible,
};

pub static BROWSER_VERIFY_TEXT_VISIBLE: ToolDef = ToolDef {
    name: "browser_verify_text_visible",
    capability: "testing",
    description: "Verify that text is visible on the page.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Visible text to verify on the page."
                }
            },
            "required": ["text"],
            "additionalProperties": false
        })
    },
    handler: handle_verify_text_visible,
};

pub static BROWSER_VERIFY_LIST_VISIBLE: ToolDef = ToolDef {
    name: "browser_verify_list_visible",
    capability: "testing",
    description:
        "Verify that a list element is visible on the page and contains all specified items.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable list description."
                },
                "ref": {
                    "type": "string",
                    "description": "Exact target element reference pointing to the list."
                },
                "target": {
                    "type": "string",
                    "description": "Exact target element reference or unique CSS selector pointing to the list."
                },
                "items": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Item text strings expected to be visible inside the list."
                }
            },
            "required": ["items"],
            "additionalProperties": false
        })
    },
    handler: handle_verify_list_visible,
};

pub static BROWSER_VERIFY_VALUE: ToolDef = ToolDef {
    name: "browser_verify_value",
    capability: "testing",
    description: "Verify an input/control element's value or checked state.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "type": {
                    "type": "string",
                    "enum": ["textbox", "checkbox", "radio", "combobox", "slider"],
                    "description": "Type of the control."
                },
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
                    "description": "Exact target element reference or unique CSS selector."
                },
                "value": {
                    "type": "string",
                    "description": "Expected value. For checkbox/radio, use \"true\" or \"false\"."
                }
            },
            "required": ["type", "value"],
            "additionalProperties": false
        })
    },
    handler: handle_verify_value,
};

/// Normalize internal whitespace and lowercase for Playwright-compatible name matching.
fn normalize_name(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Search a distilled ARIA tree for any visible node matching `role` and `accessible_name`.
pub fn tree_has_role_and_name(node: &RawAriaNode, role: &str, accessible_name: &str) -> bool {
    let want_role = role.trim().to_ascii_lowercase();
    let want_name = normalize_name(accessible_name);

    if node.role.to_ascii_lowercase() == want_role {
        if want_name.is_empty() {
            return true;
        }
        let node_name = normalize_name(&node.name);
        if node_name.contains(&want_name) {
            return true;
        }
        // Some landmark/heading/listitem nodes carry their visible label in a direct text child.
        let inline_text: String = node
            .children
            .iter()
            .filter_map(|c| match c {
                RawChild::Text(t) => Some(t.as_str()),
                RawChild::Node(_) => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        if !inline_text.is_empty() && normalize_name(&inline_text).contains(&want_name) {
            return true;
        }
    }

    for child in &node.children {
        if let RawChild::Node(sub) = child {
            if tree_has_role_and_name(sub, role, accessible_name) {
                return true;
            }
        }
    }
    false
}

fn handle_verify_element_visible(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let role = args
            .get("role")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required string parameter: role"))?;
        let accessible_name = args
            .get("accessibleName")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required string parameter: accessibleName"))?;

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let opts = SnapshotOptions {
            preserve_refs: true,
            ..SnapshotOptions::default()
        };
        let found = if engine
            .native_snapshot_yaml(&sid, None, None, false, true, false)
            .is_some()
        {
            let yaml =
                capture_snapshot_yaml_engine(engine.as_ref(), &sid, &opts, cfg.action_timeout)
                    .await?;
            let escaped = accessible_name.replace('\\', "\\\\").replace('"', "\\\"");
            let prefix = format!("- {role} \"{escaped}\"");
            yaml.lines().any(|l| l.trim_start().starts_with(&prefix))
        } else {
            let tree =
                capture_snapshot_tree_engine(engine.as_ref(), &sid, &opts, cfg.action_timeout)
                    .await?;
            tree_has_role_and_name(&tree, role, accessible_name)
        };

        let mut resp = ToolResponse::new();
        if found {
            resp.add_result("Done");
        } else {
            resp.add_error(format!(
                "Element with role \"{role}\" and accessible name \"{accessible_name}\" not found"
            ));
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_verify_text_visible(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let text = args
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required string parameter: text"))?;

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let found = is_text_visible(engine.as_ref(), &sid, text, cfg.action_timeout).await?;

        let mut resp = ToolResponse::new();
        if found {
            resp.add_result("Done");
        } else {
            resp.add_error("Text not found");
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_verify_list_visible(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let items: Vec<String> = args
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing required array parameter: items"))?
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect();

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let target_lit = serde_json::to_string(&target)?;
        let items_lit = serde_json::to_string(&items)?;

        let expr = format!(
            "(() => {{ \
                const t = {target_lit}; \
                const wanted = {items_lit}; \
                const refs = window.__cdpMcpRefs; \
                const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
                if (!el || !el.isConnected) return {{ err: 'List element not found: ' + t }}; \
                const cs = getComputedStyle(el); \
                const r = el.getBoundingClientRect(); \
                if (cs.display === 'none' || cs.visibility === 'hidden' || (r.width === 0 && r.height === 0)) {{ \
                    return {{ err: 'List element is not visible: ' + t }}; \
                }} \
                const hasVisibleText = (root, needle) => {{ \
                    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); \
                    let n; \
                    while ((n = walker.nextNode())) {{ \
                        if (!n.nodeValue || !n.nodeValue.includes(needle)) continue; \
                        const p = n.parentElement; \
                        if (!p) continue; \
                        const pcs = getComputedStyle(p); \
                        if (pcs.display === 'none' || pcs.visibility === 'hidden') continue; \
                        const pr = p.getBoundingClientRect(); \
                        if (pr.width > 0 || pr.height > 0) return true; \
                    }} \
                    for (const sub of root.querySelectorAll('*')) {{ \
                        if (sub.shadowRoot && hasVisibleText(sub.shadowRoot, needle)) return true; \
                    }} \
                    return false; \
                }}; \
                for (const item of wanted) {{ \
                    if (!hasVisibleText(el, item)) {{ \
                        return {{ err: 'Item \"' + item + '\" not found' }}; \
                    }} \
                }} \
                return {{ ok: true }}; \
            }})()"
        );

        let out = engine
            .evaluate(&sid, &expr, false, cfg.action_timeout)
            .await?;

        let mut resp = ToolResponse::new();
        if let Some(err) = out
            .value
            .as_ref()
            .and_then(|v| v.get("err"))
            .and_then(Value::as_str)
        {
            resp.add_error(err.to_string());
        } else {
            resp.add_result("Done");
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_verify_value(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let kind = args
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required string parameter: type"))?;
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let expected = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required string parameter: value"))?;

        if !matches!(
            kind,
            "textbox" | "checkbox" | "radio" | "combobox" | "slider"
        ) {
            return Err(anyhow!("unsupported verify_value type: {kind}"));
        }

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let target_lit = serde_json::to_string(&target)?;
        let kind_lit = serde_json::to_string(kind)?;

        let expr = format!(
            "(() => {{ \
                const t = {target_lit}; \
                const kind = {kind_lit}; \
                const refs = window.__cdpMcpRefs; \
                const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
                if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
                if (kind === 'checkbox' || kind === 'radio') {{ \
                    const ac = el.getAttribute('aria-checked'); \
                    const checked = ac !== null ? (ac === 'true') : Boolean(el.checked); \
                    return {{ actual: checked ? 'true' : 'false' }}; \
                }} \
                if ('value' in el && el.value !== undefined) {{ \
                    return {{ actual: String(el.value) }}; \
                }} \
                if (el.isContentEditable) {{ \
                    return {{ actual: String(el.innerText || '') }}; \
                }} \
                return {{ actual: String(el.getAttribute('aria-valuenow') || el.textContent || '') }}; \
            }})()"
        );

        let out = engine
            .evaluate(&sid, &expr, false, cfg.action_timeout)
            .await?;

        let mut resp = ToolResponse::new();
        if let Some(err) = out
            .value
            .as_ref()
            .and_then(|v| v.get("err"))
            .and_then(Value::as_str)
        {
            resp.add_error(err.to_string());
            return Ok(resp.to_mcp_result());
        }
        let actual = out
            .value
            .as_ref()
            .and_then(|v| v.get("actual"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let matched = match kind {
            "checkbox" | "radio" => (actual == "true") == (expected == "true"),
            _ => actual == expected,
        };
        if matched {
            resp.add_result("Done");
        } else {
            resp.add_error(format!(
                "Expected value \"{expected}\", but got \"{actual}\""
            ));
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(role: &str, name: &str, children: Vec<RawChild>) -> RawAriaNode {
        RawAriaNode {
            role: role.to_string(),
            name: name.to_string(),
            r#ref: None,
            level: None,
            checked: None,
            disabled: false,
            expanded: None,
            selected: false,
            active: false,
            pointer: false,
            url: None,
            value: None,
            placeholder: None,
            r#box: None,
            children,
        }
    }

    #[test]
    fn matches_role_and_accessible_name_case_insensitively() {
        let tree = node(
            "fragment",
            "",
            vec![RawChild::Node(Box::new(node(
                "main",
                "",
                vec![
                    RawChild::Node(Box::new(node("heading", "Welcome Home", vec![]))),
                    RawChild::Node(Box::new(node("button", "Save Changes", vec![]))),
                    RawChild::Node(Box::new(node(
                        "listitem",
                        "",
                        vec![RawChild::Text("First Item".to_string())],
                    ))),
                ],
            )))],
        );

        assert!(tree_has_role_and_name(&tree, "button", "Save Changes"));
        assert!(tree_has_role_and_name(&tree, "Button", "save"));
        assert!(tree_has_role_and_name(&tree, "listitem", "First Item"));
        assert!(!tree_has_role_and_name(&tree, "button", "Delete"));
        assert!(!tree_has_role_and_name(&tree, "link", "Save Changes"));
    }
}
