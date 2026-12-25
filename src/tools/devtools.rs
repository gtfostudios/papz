//! DevTools persistent element highlight overlays (`devtools` capability).
//! Improved over upstream `devtools.ts`: supports multiple simultaneous labelled overlays
//! that track scroll/resize and render cleanly in headless screenshots.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml, extract_target_arg, SnapshotOptions};
use crate::tools::snapshot::sync_tab_state;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_HIGHLIGHT: ToolDef = ToolDef {
    name: "browser_highlight",
    capability: "devtools",
    description: "Show a persistent highlight overlay (with optional callout label and custom CSS) around an element on the page.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable element description (also used as default badge label)."
                },
                "ref": {
                    "type": "string",
                    "description": "Exact target element reference from browser_snapshot."
                },
                "target": {
                    "type": "string",
                    "description": "Exact target element reference or unique CSS selector."
                },
                "style": {
                    "type": "string",
                    "description": "Additional inline CSS applied to the highlight box (e.g. 'outline: 2px dashed red')."
                },
                "label": {
                    "type": "string",
                    "description": "Optional callout badge text rendered above the highlight box."
                },
                "color": {
                    "type": "string",
                    "description": "Optional CSS accent color (defaults to #ef4444)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_highlight,
};

pub static BROWSER_HIDE_HIGHLIGHT: ToolDef = ToolDef {
    name: "browser_hide_highlight",
    capability: "devtools",
    description: "Remove a highlight overlay previously added for an element, or remove all highlights when no target is given.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "element": {
                    "type": "string",
                    "description": "Human-readable element description used when adding the highlight."
                },
                "ref": {
                    "type": "string",
                    "description": "Optional target element reference to clear a single highlight."
                },
                "target": {
                    "type": "string",
                    "description": "Optional target element reference or CSS selector to clear a single highlight."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_hide_highlight,
};

pub static BROWSER_ANNOTATE: ToolDef = ToolDef {
    name: "browser_annotate",
    capability: "devtools",
    description: "Headless Set-of-Mark (SoM) visual annotator: draws numbered badges over interactive elements (or custom boxes), captures an annotated PNG screenshot + coordinate index + ARIA snapshot.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "annotations": {
                    "type": "array",
                    "description": "Optional custom annotations. When omitted, auto-annotates all visible interactive elements with numbered Set-of-Mark badges.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "ref": { "type": "string" },
                            "target": { "type": "string" },
                            "x": { "type": "number" },
                            "y": { "type": "number" },
                            "width": { "type": "number" },
                            "height": { "type": "number" },
                            "text": { "type": "string" },
                            "color": { "type": "string" }
                        },
                        "additionalProperties": false
                    }
                },
                "maxMarks": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Maximum number of auto-generated Set-of-Mark badges (defaults to 50)."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional PNG path to save the annotated screenshot."
                },
                "keepOverlays": {
                    "type": "boolean",
                    "description": "Keep the annotation overlays visible in the DOM after capture (default false)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_annotate,
};

pub static BROWSER_RESUME: ToolDef = ToolDef {
    name: "browser_resume",
    capability: "devtools",
    description: "Resume paused JavaScript debugger execution, step over one statement, or run to a <url>:<line> breakpoint via CDP Debugger.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "step": {
                    "type": "boolean",
                    "description": "When true, execute CDP Debugger.stepOver instead of resuming freely."
                },
                "location": {
                    "type": "string",
                    "description": "Optional <url-or-file>:<line> breakpoint to set before resuming (e.g. 'app.js:42')."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_resume,
};

/// Sanitize user-supplied accent color to avoid breaking out of CSS property context.
pub fn sanitize_css_color(raw: Option<&str>) -> String {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "#ef4444".to_string();
    };
    if val.len() <= 40
        && val.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '#' | '(' | ')' | ',' | '.' | '%' | ' ' | '-')
        })
    {
        val.to_string()
    } else {
        "#ef4444".to_string()
    }
}

fn handle_highlight(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args)
            .ok_or_else(|| anyhow!("missing required parameter: ref (or target)"))?
            .to_string();
        let style = args
            .get("style")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let label = args
            .get("label")
            .or_else(|| args.get("element"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let color = sanitize_css_color(args.get("color").and_then(Value::as_str));

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let payload = serde_json::to_string(&json!({
            "target": target,
            "style": style,
            "label": label,
            "color": color,
        }))?;

        let expr = format!(
            "((opts) => {{ \
                const refs = window.__cdpMcpRefs; \
                const el = (refs && refs.get(opts.target)) || (() => {{ try {{ return document.querySelector(opts.target); }} catch (_) {{ return null; }} }})(); \
                if (!el || !el.isConnected) return {{ err: 'Element not found: ' + opts.target }}; \
                el.scrollIntoView({{ block: 'nearest', inline: 'nearest' }}); \
                let state = window.__cdpMcpHighlights; \
                if (!state) {{ \
                    const layer = document.createElement('div'); \
                    layer.id = '__cdpMcpHighlightLayer'; \
                    layer.setAttribute('aria-hidden', 'true'); \
                    layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;overflow:hidden;'; \
                    (document.body || document.documentElement).appendChild(layer); \
                    const entries = new Map(); \
                    const sync = () => {{ \
                        for (const [k, item] of entries.entries()) {{ \
                            if (!item.el.isConnected) {{ item.box.remove(); entries.delete(k); continue; }} \
                            const r = item.el.getBoundingClientRect(); \
                            item.box.style.left = r.left + 'px'; \
                            item.box.style.top = r.top + 'px'; \
                            item.box.style.width = Math.max(r.width, 2) + 'px'; \
                            item.box.style.height = Math.max(r.height, 2) + 'px'; \
                        }} \
                    }}; \
                    window.addEventListener('scroll', sync, true); \
                    window.addEventListener('resize', sync); \
                    state = {{ layer, entries, sync }}; \
                    window.__cdpMcpHighlights = state; \
                }} \
                if (state.entries.has(opts.target)) {{ \
                    state.entries.get(opts.target).box.remove(); \
                    state.entries.delete(opts.target); \
                }} \
                const box = document.createElement('div'); \
                box.dataset.cdpHighlightKey = opts.target; \
                box.style.cssText = 'position:fixed;box-sizing:border-box;pointer-events:none;' \
                    + 'border:2px solid ' + opts.color + ';' \
                    + 'background:color-mix(in srgb, ' + opts.color + ' 14%, transparent);' \
                    + 'border-radius:4px;' + (opts.style ? ';' + opts.style : ''); \
                if (opts.label) {{ \
                    const badge = document.createElement('span'); \
                    badge.textContent = opts.label; \
                    badge.style.cssText = 'position:absolute;left:-2px;top:-22px;padding:1px 6px;' \
                        + 'font:600 11px/16px ui-monospace,SFMono-Regular,monospace;color:#fff;' \
                        + 'background:' + opts.color + ';border-radius:4px;white-space:nowrap;'; \
                    box.appendChild(badge); \
                }} \
                state.layer.appendChild(box); \
                state.entries.set(opts.target, {{ el, box }}); \
                state.sync(); \
                const r = el.getBoundingClientRect(); \
                return {{ ok: true, count: state.entries.size, rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)] }}; \
            }})({payload})"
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
        } else {
            let count = res
                .pointer("/result/value/count")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            resp.add_result(format!(
                "Highlighted {target} ({count} active highlight(s))"
            ));
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_hide_highlight(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let target = extract_target_arg(&args).map(ToOwned::to_owned);
        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let target_lit = serde_json::to_string(&target)?;

        let expr = format!(
            "((key) => {{ \
                const state = window.__cdpMcpHighlights; \
                if (!state) return {{ removed: 0, remaining: 0 }}; \
                if (key) {{ \
                    let removed = 0; \
                    if (state.entries.has(key)) {{ \
                        state.entries.get(key).box.remove(); \
                        state.entries.delete(key); \
                        removed = 1; \
                    }} \
                    if (state.entries.size === 0) {{ \
                        window.removeEventListener('scroll', state.sync, true); \
                        window.removeEventListener('resize', state.sync); \
                        state.layer.remove(); \
                        delete window.__cdpMcpHighlights; \
                    }} \
                    return {{ removed, remaining: state.entries.size }}; \
                }} \
                const removed = state.entries.size; \
                window.removeEventListener('scroll', state.sync, true); \
                window.removeEventListener('resize', state.sync); \
                state.layer.remove(); \
                delete window.__cdpMcpHighlights; \
                return {{ removed, remaining: 0 }}; \
            }})({target_lit})"
        );

        let res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true }),
                cfg.action_timeout,
            )
            .await?;

        let removed = res
            .pointer("/result/value/removed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let remaining = res
            .pointer("/result/value/remaining")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let mut resp = ToolResponse::new();
        if let Some(t) = target {
            resp.add_result(format!(
                "Hid highlight for {t} (removed {removed}, {remaining} remaining)"
            ));
        } else {
            resp.add_result(format!("Hid all page highlights (removed {removed})"));
        }
        Ok(resp.to_mcp_result())
    })
}

/// Parse `<file>:<line>` location strings (Windows drive-letter safe, matching upstream `devtools.ts`).
pub fn parse_breakpoint_location(raw: &str) -> anyhow::Result<(String, Option<u64>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("location must not be empty"));
    }
    if let Some(idx) = trimmed.rfind(':') {
        if idx > 1 {
            let file = &trimmed[..idx];
            let line_str = &trimmed[idx + 1..];
            if !line_str.is_empty() {
                let line: u64 = line_str.parse().map_err(|_| {
                    anyhow!(
                        "Invalid location \"{raw}\", expected <file>:<line>, e.g. \"app.js:42\""
                    )
                })?;
                return Ok((file.to_string(), Some(line)));
            }
        }
    }
    Ok((trimmed.to_string(), None))
}

fn handle_annotate(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let custom = args.get("annotations").and_then(Value::as_array).cloned();
        let max_marks = args
            .get("maxMarks")
            .and_then(Value::as_u64)
            .map(|m| m.clamp(1, 200))
            .unwrap_or(50);
        let keep_overlays = args
            .get("keepOverlays")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let filename = args.get("filename").and_then(Value::as_str);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let payload = serde_json::to_string(&json!({
            "custom": custom,
            "maxMarks": max_marks,
        }))?;

        // 1. Render Set-of-Mark numbered overlay boxes onto the page.
        let draw_expr = format!(
            "((opts) => {{ \
                const old = document.getElementById('__cdpMcpAnnotateLayer'); \
                if (old) old.remove(); \
                const layer = document.createElement('div'); \
                layer.id = '__cdpMcpAnnotateLayer'; \
                layer.setAttribute('aria-hidden', 'true'); \
                layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;overflow:hidden;'; \
                const palette = ['#ef4444','#2563eb','#16a34a','#d97706','#9333ea','#0891b2']; \
                const marks = []; \
                const addBox = (x, y, w, h, label, color, idx) => {{ \
                    const c = color || palette[(idx - 1) % palette.length]; \
                    const box = document.createElement('div'); \
                    box.style.cssText = 'position:fixed;box-sizing:border-box;left:' + x + 'px;top:' + y + 'px;width:' + Math.max(w, 4) + 'px;height:' + Math.max(h, 4) + 'px;border:2px solid ' + c + ';background:color-mix(in srgb, ' + c + ' 12%, transparent);border-radius:3px;'; \
                    const tag = document.createElement('span'); \
                    tag.textContent = label ? ('[' + idx + '] ' + label) : ('[' + idx + ']'); \
                    tag.style.cssText = 'position:absolute;left:-2px;top:-19px;padding:1px 5px;font:700 11px/15px ui-monospace,SFMono-Regular,monospace;color:#fff;background:' + c + ';border-radius:3px;white-space:nowrap;'; \
                    box.appendChild(tag); \
                    layer.appendChild(box); \
                    marks.push({{ index: idx, x: Math.round(x), y: Math.round(y), width: Math.round(w), height: Math.round(h), text: label || '' }}); \
                }}; \
                if (Array.isArray(opts.custom) && opts.custom.length > 0) {{ \
                    const refs = window.__cdpMcpRefs; \
                    opts.custom.forEach((a, i) => {{ \
                        const idx = i + 1; \
                        const key = a.target || a.ref; \
                        if (key) {{ \
                            const el = (refs && refs.get(key)) || (() => {{ try {{ return document.querySelector(key); }} catch (_) {{ return null; }} }})(); \
                            if (el && el.isConnected) {{ \
                                const r = el.getBoundingClientRect(); \
                                addBox(r.left, r.top, r.width, r.height, a.text || key, a.color, idx); \
                            }} \
                        }} else if (typeof a.x === 'number' && typeof a.y === 'number') {{ \
                            addBox(a.x, a.y, a.width || 40, a.height || 24, a.text || '', a.color, idx); \
                        }} \
                    }}); \
                }} else {{ \
                    const sel = 'a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[role=checkbox],[role=radio]'; \
                    const els = Array.from(document.querySelectorAll(sel)); \
                    let idx = 1; \
                    for (const el of els) {{ \
                        if (idx > opts.maxMarks) break; \
                        const cs = getComputedStyle(el); \
                        if (cs.display === 'none' || cs.visibility === 'hidden') continue; \
                        const r = el.getBoundingClientRect(); \
                        if (r.width < 2 || r.height < 2) continue; \
                        if (r.bottom < 0 || r.top > window.innerHeight || r.right < 0 || r.left > window.innerWidth) continue; \
                        const txt = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('placeholder') || el.tagName.toLowerCase()).replace(/\\s+/g, ' ').trim().slice(0, 32); \
                        addBox(r.left, r.top, r.width, r.height, txt, null, idx); \
                        idx++; \
                    }} \
                }} \
                (document.body || document.documentElement).appendChild(layer); \
                return {{ marks, vw: window.innerWidth, vh: window.innerHeight }}; \
            }})({payload})"
        );

        let draw_res = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": draw_expr, "returnByValue": true }),
                cfg.action_timeout,
            )
            .await?;

        // 2. Capture annotated PNG screenshot.
        let shot = cdp
            .call(
                Some(&sid),
                "Page.captureScreenshot",
                json!({ "format": "png" }),
                cfg.action_timeout,
            )
            .await?;
        let b64 = shot
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Page.captureScreenshot returned no data"))?;

        // 3. Clean up temporary annotation layer unless `keepOverlays: true`.
        if !keep_overlays {
            let _ = cdp
                .call(
                    Some(&sid),
                    "Runtime.evaluate",
                    json!({
                        "expression": "(() => { const l = document.getElementById('__cdpMcpAnnotateLayer'); if (l) l.remove(); })()",
                        "returnByValue": true
                    }),
                    cfg.action_timeout,
                )
                .await;
        }

        // 4. Persist annotated PNG and compose result (marks + image + snapshot).
        let out_path =
            BrowserContextManager::resolve_output_path(&cfg, filename, "annotations", "png")?;
        if let Some(parent) = out_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let png_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .context("invalid base64 screenshot")?;
        tokio::fs::write(&out_path, &png_bytes)
            .await
            .with_context(|| format!("failed to write {}", out_path.display()))?;

        let marks = draw_res
            .pointer("/result/value/marks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let vw = draw_res
            .pointer("/result/value/vw")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let vh = draw_res
            .pointer("/result/value/vh")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let mut summary = format!(
            "Annotated {} element(s) ({vw}x{vh}).\n- [Annotated screenshot]({})",
            marks.len(),
            out_path.display()
        );
        for m in &marks {
            let idx = m.get("index").and_then(Value::as_u64).unwrap_or(0);
            let x = m.get("x").and_then(Value::as_i64).unwrap_or(0);
            let y = m.get("y").and_then(Value::as_i64).unwrap_or(0);
            let w = m.get("width").and_then(Value::as_i64).unwrap_or(0);
            let h = m.get("height").and_then(Value::as_i64).unwrap_or(0);
            let text = m.get("text").and_then(Value::as_str).unwrap_or("");
            summary.push_str(&format!(
                "\n  [{idx}] {{ x: {x}, y: {y}, width: {w}, height: {h} }}: {text}"
            ));
        }

        let (headers, modal) = sync_tab_state(&ctx).await;
        let mut resp = ToolResponse::new();
        resp.set_tabs(headers);
        resp.set_modal(modal);
        resp.add_result(summary);
        resp.add_image(png_bytes, "image/png");
        if let Ok(yaml) =
            capture_snapshot_yaml(&cdp, &sid, &SnapshotOptions::default(), cfg.action_timeout).await
        {
            resp.set_snapshot(yaml);
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_resume(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let step = args.get("step").and_then(Value::as_bool).unwrap_or(false);
        let location = args.get("location").and_then(Value::as_str);

        let (cdp, sid, cfg) = BrowserContextManager::active_session_shared(&ctx).await?;
        let _ = cdp
            .call(Some(&sid), "Debugger.enable", json!({}), cfg.action_timeout)
            .await;

        let mut notes = Vec::new();
        if let Some(loc_raw) = location {
            let (file, line) = parse_breakpoint_location(loc_raw)?;
            let mut bp_params = json!({
                "urlRegex": regex::escape(&file),
                "lineNumber": line.unwrap_or(1).saturating_sub(1),
            });
            if let Some(obj) = bp_params.as_object_mut() {
                obj.insert("columnNumber".to_string(), json!(0));
            }
            let _ = cdp
                .call(
                    Some(&sid),
                    "Debugger.setBreakpointByUrl",
                    bp_params,
                    cfg.action_timeout,
                )
                .await;
            notes.push(format!("Breakpoint set at {loc_raw}"));
        }

        let method = if step {
            "Debugger.stepOver"
        } else {
            "Debugger.resume"
        };
        let res = cdp
            .call(Some(&sid), method, json!({}), cfg.action_timeout)
            .await;

        let mut resp = ToolResponse::new();
        match res {
            Ok(_) => {
                notes.push(if step {
                    "Stepped over paused frame.".to_string()
                } else {
                    "Resumed JavaScript debugger execution.".to_string()
                });
                resp.add_result(notes.join("; "));
            }
            Err(e) => {
                // Gracefully report when the page is not currently paused at a debugger statement.
                let msg = e.to_string();
                if msg.contains("Can only perform operation while paused")
                    || msg.contains("not paused")
                {
                    notes.push("Debugger is not currently paused.".to_string());
                    resp.add_result(notes.join("; "));
                } else {
                    resp.add_error(msg);
                }
            }
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_breakpoint_locations_safely() {
        assert_eq!(
            parse_breakpoint_location("app.js:42").unwrap(),
            ("app.js".to_string(), Some(42))
        );
        assert_eq!(
            parse_breakpoint_location("C:\\tests\\demo.spec.ts:12").unwrap(),
            ("C:\\tests\\demo.spec.ts".to_string(), Some(12))
        );
        assert_eq!(
            parse_breakpoint_location("bundle.js").unwrap(),
            ("bundle.js".to_string(), None)
        );
        assert!(parse_breakpoint_location("app.js:abc").is_err());
    }

    #[test]
    fn sanitizes_highlight_colors() {
        assert_eq!(sanitize_css_color(None), "#ef4444");
        assert_eq!(sanitize_css_color(Some("#22c55e")), "#22c55e");
        assert_eq!(
            sanitize_css_color(Some("rgb(10, 20, 30)")),
            "rgb(10, 20, 30)"
        );
        assert_eq!(
            sanitize_css_color(Some("red; background:url(javascript:alert(1))")),
            "#ef4444"
        );
    }
}
