//! Multi-field form fill tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/form.ts`.

use crate::context::BrowserContextManager;
use crate::engine::BrowserEngine;
use crate::response::ToolResponse;
use crate::snapshot_engine::{
    capture_snapshot_yaml, capture_snapshot_yaml_engine, extract_target_arg,
    resolve_actionable_box, resolve_actionable_box_engine, SnapshotOptions,
};
use crate::tools::keyboard::fill_element_value;
use crate::tools::snapshot::{select_element_options, sync_tab_state};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

pub static BROWSER_FILL_FORM: ToolDef = ToolDef {
    name: "browser_fill_form",
    capability: "core",
    description: "Fill multiple form fields (textbox, checkbox, radio, combobox, slider).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "fields": {
                    "type": "array",
                    "description": "Fields to fill in",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string", "description": "Human-readable field name" },
                            "type": {
                                "type": "string",
                                "enum": ["textbox", "checkbox", "radio", "combobox", "slider"],
                                "description": "Type of the field"
                            },
                            "ref": { "type": "string", "description": "Element ref from browser_snapshot" },
                            "target": { "type": "string", "description": "Element ref or unique selector" },
                            "value": { "type": "string", "description": "Value to fill (true/false for checkbox/radio, option value or label for combobox)" }
                        },
                        "required": ["name", "type", "value"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["fields"],
            "additionalProperties": false
        })
    },
    handler: handle_fill_form,
};

async fn set_checked_state(
    engine: &dyn BrowserEngine,
    sid: &str,
    target: &str,
    desired: bool,
    timeout: Duration,
) -> Result<()> {
    let target_lit = serde_json::to_string(target)?;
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

fn handle_fill_form(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let fields = args
            .get("fields")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("missing required array parameter: fields"))?
            .clone();

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let timeout = cfg.action_timeout;

        for field in &fields {
            let field_name = field.get("name").and_then(Value::as_str).unwrap_or("field");
            let field_type = field
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("field '{field_name}' missing type"))?;
            let value = field
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("field '{field_name}' missing value"))?;
            let target = extract_target_arg(field)
                .ok_or_else(|| anyhow!("field '{field_name}' missing ref/target"))?;

            let box_res = if let Some(cdp) = engine.as_cdp() {
                resolve_actionable_box(cdp, &sid, target, true, timeout).await
            } else {
                resolve_actionable_box_engine(engine.as_ref(), &sid, target, true, timeout).await
            };
            if let Err(e) = box_res {
                let mut resp = ToolResponse::new();
                resp.add_error(format!("Field '{field_name}': {e}"));
                return Ok(resp.to_mcp_result());
            }

            let step_res = match field_type {
                "textbox" | "slider" => {
                    fill_element_value(engine.as_ref(), &sid, target, value, timeout).await
                }
                "checkbox" | "radio" => {
                    let checked = value.eq_ignore_ascii_case("true");
                    set_checked_state(engine.as_ref(), &sid, target, checked, timeout).await
                }
                "combobox" => {
                    select_element_options(
                        engine.as_ref(),
                        &sid,
                        target,
                        &[value.to_string()],
                        timeout,
                    )
                    .await
                }
                other => Err(anyhow!("unsupported field type: {other}")),
            };

            if let Err(e) = step_res {
                let mut resp = ToolResponse::new();
                resp.add_error(format!("Field '{field_name}': {e}"));
                return Ok(resp.to_mcp_result());
            }
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.add_result(format!("Filled {} form field(s)", fields.len()));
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
