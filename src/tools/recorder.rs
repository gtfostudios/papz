//! Action recorder tools (`devtools` capability): records live DOM interactions into clean
//! replayable TypeScript locator steps or structured JSON.
//! Independent Rust implementation studied from upstream Playwright MCP (`recorder.ts`) for protocol compatibility.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml, SnapshotOptions};
use crate::tools::snapshot::{format_locator_expr, sync_tab_state};
use crate::tools::{ToolDef, ToolFuture};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_START_RECORDING: ToolDef = ToolDef {
    name: "browser_start_recording",
    capability: "devtools",
    description: "Start recording user or agent interactions on the active page as replayable TypeScript locator code (or structured JSON).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "format": {
                    "type": "string",
                    "enum": ["typescript", "json"],
                    "description": "Output format returned on browser_stop_recording (defaults to typescript)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_start_recording,
};

pub static BROWSER_STOP_RECORDING: ToolDef = ToolDef {
    name: "browser_stop_recording",
    capability: "devtools",
    description:
        "Stop recording and return the captured interactions as clean TypeScript locator code or JSON.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_stop_recording,
};

fn escape_js_str(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("'{escaped}'")
}

/// Convert raw recorded DOM events into idiomatic TypeScript locator code lines.
pub fn format_recorded_actions(events: &[Value]) -> Vec<String> {
    let mut lines = Vec::new();
    for ev in events {
        let kind = ev.get("kind").and_then(Value::as_str).unwrap_or("");
        let loc = ev
            .get("locatorInfo")
            .map(format_locator_expr)
            .unwrap_or_else(|| "locator('body')".to_string());

        match kind {
            "click" => {
                lines.push(format!("await page.{loc}.click();"));
            }
            "check" => {
                lines.push(format!("await page.{loc}.check();"));
            }
            "uncheck" => {
                lines.push(format!("await page.{loc}.uncheck();"));
            }
            "fill" => {
                let val = ev.get("value").and_then(Value::as_str).unwrap_or("");
                lines.push(format!("await page.{loc}.fill({});", escape_js_str(val)));
            }
            "select" => {
                let val = ev.get("value").and_then(Value::as_str).unwrap_or("");
                lines.push(format!(
                    "await page.{loc}.selectOption({});",
                    escape_js_str(val)
                ));
            }
            "press" => {
                let key = ev.get("key").and_then(Value::as_str).unwrap_or("Enter");
                lines.push(format!("await page.{loc}.press({});", escape_js_str(key)));
            }
            _ => {}
        }
    }
    lines
}

fn handle_start_recording(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let format = args
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("typescript")
            .to_string();

        let (cdp, sid, cfg) = {
            let mut mgr = ctx.lock().await;
            let cfg = mgr.config.clone();
            let (cdp, sid) = mgr.active_session().await?;
            mgr.recording_active = true;
            mgr.recording_format = format.clone();
            (cdp, sid, cfg)
        };

        let install_expr = r#"(() => {
            if (window.__cdpMcpRecorder && window.__cdpMcpRecorder.teardown) {
                window.__cdpMcpRecorder.teardown();
            }
            const events = [];
            const norm = (s) => (s || '').replace(/\s+/g, ' ').trim();
            const describe = (el) => {
                if (!el || el.nodeType !== 1) return {};
                const tag = el.tagName.toLowerCase();
                let role = (el.getAttribute('role') || '').trim().split(/\s+/)[0].toLowerCase();
                if (!role) {
                    if (tag === 'a' && el.hasAttribute('href')) role = 'link';
                    else if (tag === 'button') role = 'button';
                    else if (tag === 'textarea') role = 'textbox';
                    else if (tag === 'select') role = 'combobox';
                    else if (tag === 'input') {
                        const it = (el.getAttribute('type') || 'text').toLowerCase();
                        role = it === 'checkbox' ? 'checkbox' : it === 'radio' ? 'radio' : (it === 'submit' || it === 'button' ? 'button' : 'textbox');
                    }
                }
                let label = '';
                if (el.id) {
                    const l = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
                    if (l) label = norm(l.innerText || l.textContent);
                }
                if (!label) {
                    const p = el.closest('label');
                    if (p) {
                        const c = p.cloneNode(true);
                        c.querySelectorAll('input,textarea,select').forEach(n => n.remove());
                        label = norm(c.textContent);
                    }
                }
                let name = norm(el.getAttribute('aria-label')) || label;
                if (!name && (role === 'button' || role === 'link')) name = norm(el.innerText || el.textContent).slice(0, 100);
                return {
                    testId: norm(el.getAttribute('data-testid')),
                    role,
                    name,
                    label,
                    placeholder: norm(el.getAttribute('placeholder')),
                    id: el.id || '',
                    css: el.id ? ('#' + CSS.escape(el.id)) : tag
                };
            };
            const onClick = (e) => {
                const el = e.target && e.target.closest ? (e.target.closest('button,a,input,select,textarea,[role=button],[role=link]') || e.target) : e.target;
                if (!el || el.nodeType !== 1) return;
                const tag = el.tagName.toLowerCase();
                if (tag === 'input' && (el.type === 'checkbox' || el.type === 'radio')) return;
                events.push({ kind: 'click', locatorInfo: describe(el) });
            };
            const onChange = (e) => {
                const el = e.target;
                if (!el || el.nodeType !== 1) return;
                const tag = el.tagName.toLowerCase();
                if (tag === 'input' && (el.type === 'checkbox' || el.type === 'radio')) {
                    events.push({ kind: el.checked ? 'check' : 'uncheck', locatorInfo: describe(el) });
                } else if (tag === 'select') {
                    events.push({ kind: 'select', value: String(el.value || ''), locatorInfo: describe(el) });
                } else if (tag === 'input' || tag === 'textarea') {
                    events.push({ kind: 'fill', value: String(el.value || ''), locatorInfo: describe(el) });
                }
            };
            const onKey = (e) => {
                if (e.key === 'Enter' || e.key === 'Escape' || e.key === 'Tab') {
                    events.push({ kind: 'press', key: e.key, locatorInfo: describe(e.target) });
                }
            };
            window.addEventListener('click', onClick, true);
            window.addEventListener('change', onChange, true);
            window.addEventListener('keydown', onKey, true);
            window.__cdpMcpRecorder = {
                events,
                teardown: () => {
                    window.removeEventListener('click', onClick, true);
                    window.removeEventListener('change', onChange, true);
                    window.removeEventListener('keydown', onKey, true);
                }
            };
            return true;
        })()"#;

        cdp.call(
            Some(&sid),
            "Runtime.evaluate",
            json!({ "expression": install_expr, "returnByValue": true }),
            cfg.action_timeout,
        )
        .await?;

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Recording started (format: {format}). Call browser_stop_recording to retrieve the recorded actions."
        ));
        Ok(resp.to_mcp_result())
    })
}

fn handle_stop_recording(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, sid, cfg, format) = {
            let mut mgr = ctx.lock().await;
            if !mgr.recording_active {
                let mut resp = ToolResponse::new();
                resp.add_error(
                    "No recording in progress, use browser_start_recording to start one.",
                );
                return Ok(resp.to_mcp_result());
            }
            mgr.recording_active = false;
            let format = mgr.recording_format.clone();
            let cfg = mgr.config.clone();
            let (cdp, sid) = mgr.active_session().await?;
            (cdp, sid, cfg, format)
        };

        let drain_expr = r#"(() => {
            const rec = window.__cdpMcpRecorder;
            if (!rec) return [];
            const out = rec.events.slice();
            rec.teardown();
            delete window.__cdpMcpRecorder;
            return out;
        })()"#;

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": drain_expr, "returnByValue": true }),
                cfg.action_timeout,
            )
            .await?;

        let raw_events = res
            .pointer("/result/value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        resp.set_modal(modal);

        if raw_events.is_empty() {
            resp.add_result("Recording stopped. No actions were recorded.");
        } else if format == "json" {
            let pretty = serde_json::to_string_pretty(&raw_events)?;
            resp.add_result(format!(
                "Recording stopped. Recorded {} action(s):\n\n```json\n{pretty}\n```",
                raw_events.len()
            ));
        } else {
            let lines = format_recorded_actions(&raw_events);
            resp.add_result(format!(
                "Recording stopped. Recorded {} action(s):\n\n```ts\n{}\n```",
                lines.len(),
                lines.join("\n")
            ));
        }

        if let Ok(yaml) =
            capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), cfg.action_timeout).await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_recorded_dom_events_into_ts_code() {
        let events = vec![
            json!({ "kind": "fill", "value": "alice@example.test", "locatorInfo": { "label": "Email" } }),
            json!({ "kind": "check", "locatorInfo": { "role": "checkbox", "name": "Remember me" } }),
            json!({ "kind": "click", "locatorInfo": { "testId": "submit-btn" } }),
        ];
        let lines = format_recorded_actions(&events);
        assert_eq!(
            lines[0],
            "await page.getByLabel('Email').fill('alice@example.test');"
        );
        assert_eq!(
            lines[1],
            "await page.getByRole('checkbox', { name: 'Remember me' }).check();"
        );
        assert_eq!(lines[2], "await page.getByTestId('submit-btn').click();");
    }
}
