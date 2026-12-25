//! Built-in native WCAG 2.1 AA accessibility & responsive layout audit MCP tools (`testing` capability).
//! Superpower beyond Microsoft `@playwright/mcp`: zero-dependency in-page WCAG contrast,
//! ARIA structure, overflow, broken-image, and tap-target audits directly callable by AI agents.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_AUDIT_A11Y: ToolDef = ToolDef {
    name: "browser_audit_a11y",
    capability: "testing",
    description: "Run a built-in zero-dependency WCAG 2.1 AA accessibility & contrast audit on the active page (accessible names, form labels, ARIA tablists, img alt, heading hierarchy, landmarks, and computed sRGB contrast ratios).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "contrast": {
                    "type": "boolean",
                    "description": "Include computed WCAG AA text contrast ratio audit (default true)."
                },
                "maxIssues": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "description": "Maximum issues to return (default 30)."
                },
                "json": {
                    "type": "boolean",
                    "description": "Return raw structured JSON instead of a Markdown summary (default false)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_audit_a11y,
};

pub static BROWSER_AUDIT_LAYOUT: ToolDef = ToolDef {
    name: "browser_audit_layout",
    capability: "testing",
    description: "Run a built-in responsive layout health audit on the active page (viewport horizontal overflow, clipped toolbars, inner table h-scroll, broken images, wrapped toolbar buttons, and small touch targets).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "minTapPx": {
                    "type": "integer",
                    "minimum": 16,
                    "maximum": 64,
                    "description": "Minimum touch/tap target size in px (defaults to 44 on mobile <=480px, else 32)."
                },
                "json": {
                    "type": "boolean",
                    "description": "Return raw structured JSON instead of a Markdown summary (default false)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_audit_layout,
};

/// Format an a11y audit JSON payload into a concise Markdown report for LLMs.
pub fn format_a11y_report(val: &Value) -> String {
    let issues = val
        .get("issues")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let total = val
        .get("totalIssues")
        .and_then(Value::as_u64)
        .unwrap_or(issues.len() as u64);
    if total == 0 {
        return "PASS: 0 WCAG 2.1 AA accessibility or contrast issues detected.".to_string();
    }
    let mut out = format!(
        "Found {total} accessibility issue(s) (showing {}):",
        issues.len()
    );
    for issue in issues {
        let kind = issue.get("type").and_then(Value::as_str).unwrap_or("ISSUE");
        let msg = issue.get("message").and_then(Value::as_str).unwrap_or("");
        let elem = issue.get("element").and_then(Value::as_str).unwrap_or("");
        if elem.is_empty() {
            out.push_str(&format!("\n- [{kind}] {msg}"));
        } else {
            out.push_str(&format!("\n- [{kind}] {msg} `{elem}`"));
        }
    }
    out
}

/// Format a layout audit JSON payload into a concise Markdown report for LLMs.
pub fn format_layout_report(val: &Value) -> String {
    let vw = val.get("vw").and_then(Value::as_u64).unwrap_or(0);
    let vh = val.get("vh").and_then(Value::as_u64).unwrap_or(0);
    let overflow = val.get("overflowPx").and_then(Value::as_u64).unwrap_or(0);
    let broken_imgs = val
        .get("brokenImages")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let clipped = val
        .get("clippedToolbars")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let tables = val
        .get("tableOverflows")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let wrapped = val
        .get("wrappedButtons")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let small = val
        .get("smallTargets")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    let mut findings = Vec::new();
    if overflow > 1 {
        findings.push(format!(
            "- [OVERFLOW] Horizontal overflow +{overflow}px at {vw}x{vh}"
        ));
    }
    for img in broken_imgs {
        if let Some(s) = img.as_str() {
            findings.push(format!("- [BROKEN_IMAGE] {s}"));
        }
    }
    for c in clipped {
        if let Some(s) = c.as_str() {
            findings.push(format!("- [CLIPPED_TOOLBAR] {s}"));
        }
    }
    for t in tables {
        if let Some(s) = t.as_str() {
            findings.push(format!("- [TABLE_HSCROLL] {s}"));
        }
    }
    for w in wrapped {
        if let Some(s) = w.as_str() {
            findings.push(format!("- [WRAPPED_BUTTON] {s}"));
        }
    }
    if !small.is_empty() {
        let sample: Vec<&str> = small.iter().filter_map(Value::as_str).take(5).collect();
        findings.push(format!(
            "- [SMALL_TAP_TARGETS] {} small target(s): {}",
            small.len(),
            sample.join(", ")
        ));
    }

    if findings.is_empty() {
        format!(
            "PASS: Clean layout at {vw}x{vh} (0 overflow, 0 broken images, 0 clipped toolbars)."
        )
    } else {
        format!(
            "Layout audit at {vw}x{vh} found {} finding(s):\n{}",
            findings.len(),
            findings.join("\n")
        )
    }
}

fn handle_audit_a11y(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let check_contrast = args
            .get("contrast")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let max_issues = args
            .get("maxIssues")
            .and_then(Value::as_u64)
            .map(|n| n.clamp(1, 200))
            .unwrap_or(30);
        let as_json = args.get("json").and_then(Value::as_bool).unwrap_or(false);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let opts_json = serde_json::to_string(&json!({
            "contrast": check_contrast,
            "maxIssues": max_issues,
        }))?;

        let expr = format!(
            "((opts) => {{ \
                const issues = []; \
                const isVis = (el) => {{ \
                    const r = el.getBoundingClientRect(); \
                    if (r.width === 0 || r.height === 0) return false; \
                    const cs = getComputedStyle(el); \
                    return cs.display !== 'none' && cs.visibility !== 'hidden' && parseFloat(cs.opacity || '1') > 0.05; \
                }}; \
                document.querySelectorAll('button:not([aria-hidden=\"true\"])').forEach((btn, idx) => {{ \
                    if (!isVis(btn)) return; \
                    const name = (btn.textContent || '').trim() || btn.getAttribute('aria-label') || btn.getAttribute('aria-labelledby') || btn.getAttribute('title'); \
                    if (!name) issues.push({{ type: 'BUTTON_NO_NAME', element: '<button id=\"' + (btn.id || '') + '\">', message: 'Button #' + idx + ' has no accessible name.' }}); \
                }}); \
                document.querySelectorAll('a[href]:not([aria-hidden=\"true\"])').forEach((a, idx) => {{ \
                    if (!isVis(a)) return; \
                    const imgAlt = a.querySelector('img[alt]')?.getAttribute('alt') || ''; \
                    const name = (a.textContent || '').trim() || a.getAttribute('aria-label') || a.getAttribute('title') || imgAlt.trim(); \
                    if (!name) issues.push({{ type: 'LINK_NO_NAME', element: '<a href=\"' + (a.getAttribute('href') || '').slice(0, 40) + '\">', message: 'Link #' + idx + ' has no accessible name.' }}); \
                }}); \
                document.querySelectorAll('input:not([type=\"hidden\"]):not([aria-hidden=\"true\"]), textarea:not([aria-hidden=\"true\"]), select:not([aria-hidden=\"true\"])').forEach((inp, idx) => {{ \
                    if (!isVis(inp)) return; \
                    const hasLbl = inp.id ? !!document.querySelector('label[for=\"' + CSS.escape(inp.id) + '\"]') : false; \
                    const ok = hasLbl || !!inp.closest('label') || !!inp.getAttribute('aria-label') || !!inp.getAttribute('aria-labelledby') || !!inp.getAttribute('placeholder') || !!inp.getAttribute('title'); \
                    if (!ok) issues.push({{ type: 'INPUT_NO_LABEL', element: '<' + inp.tagName.toLowerCase() + ' id=\"' + (inp.id || '') + '\">', message: 'Input #' + idx + ' has no associated label or aria-label.' }}); \
                }}); \
                document.querySelectorAll('[role=\"tab\"]').forEach((t, idx) => {{ \
                    if (!t.closest('[role=\"tablist\"]')) issues.push({{ type: 'ORPHAN_TAB', element: '<' + t.tagName.toLowerCase() + ' role=\"tab\">', message: 'Tab #' + idx + ' is outside [role=\"tablist\"].' }}); \
                }}); \
                document.querySelectorAll('img').forEach((img, idx) => {{ \
                    if (!img.hasAttribute('alt')) issues.push({{ type: 'IMG_NO_ALT', element: '<img src=\"' + (img.getAttribute('src') || '').slice(0, 40) + '\">', message: 'Image #' + idx + ' is missing alt attribute.' }}); \
                }}); \
                let prevLevel = 0; \
                document.querySelectorAll('h1,h2,h3,h4,h5,h6').forEach((h) => {{ \
                    if (!isVis(h)) return; \
                    const lvl = Number(h.tagName[1]); \
                    if (prevLevel > 0 && lvl > prevLevel + 1) {{ \
                        issues.push({{ type: 'HEADING_SKIP', element: '<' + h.tagName.toLowerCase() + '>', message: 'Heading jumps from h' + prevLevel + ' to h' + lvl + ' (\"' + (h.textContent || '').trim().slice(0, 40) + '\").' }}); \
                    }} \
                    prevLevel = lvl; \
                }}); \
                if (opts.contrast) {{ \
                    const parseRgb = (s) => {{ \
                        const m = (s || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/); \
                        if (!m) return null; \
                        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] !== undefined ? Number(m[4]) : 1]; \
                    }}; \
                    const lum = ([r, g, b]) => {{ \
                        const ch = [r, g, b].map(v => {{ const x = v / 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }}); \
                        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]; \
                    }}; \
                    const effBg = (el) => {{ \
                        let cur = el; \
                        while (cur && cur.nodeType === 1) {{ \
                            const c = parseRgb(getComputedStyle(cur).backgroundColor); \
                            if (c && c[3] > 0.1) return c; \
                            cur = cur.parentElement; \
                        }} \
                        return [255, 255, 255, 1]; \
                    }}; \
                    const seen = new Set(); \
                    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT); \
                    let tn; \
                    while ((tn = walker.nextNode())) {{ \
                        const txt = (tn.nodeValue || '').trim(); \
                        if (txt.length < 2) continue; \
                        const el = tn.parentElement; \
                        if (!el || seen.has(el) || !isVis(el)) continue; \
                        const tag = el.tagName.toLowerCase(); \
                        if (tag === 'script' || tag === 'style' || tag === 'noscript') continue; \
                        seen.add(el); \
                        const cs = getComputedStyle(el); \
                        const fg = parseRgb(cs.color); \
                        if (!fg || fg[3] < 0.1) continue; \
                        const bg = effBg(el); \
                        const l1 = lum(fg), l2 = lum(bg); \
                        const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); \
                        const fs = parseFloat(cs.fontSize) || 16; \
                        const fw = parseInt(cs.fontWeight, 10) || 400; \
                        const isLarge = fs >= 24 || (fs >= 18.66 && fw >= 700); \
                        const minRatio = isLarge ? 3.0 : 4.5; \
                        if (ratio < minRatio) {{ \
                            issues.push({{ \
                                type: 'LOW_CONTRAST', \
                                element: '<' + tag + (el.id ? ' id=\"' + el.id + '\"' : '') + '>', \
                                message: 'Contrast ' + ratio.toFixed(2) + ':1 < ' + minRatio.toFixed(1) + ':1 on \"' + txt.slice(0, 32) + '\" (fg=' + cs.color + ', bg=rgb(' + bg[0] + ',' + bg[1] + ',' + bg[2] + '))' \
                            }}); \
                        }} \
                    }} \
                }} \
                return {{ totalIssues: issues.length, issues: issues.slice(0, opts.maxIssues) }}; \
            }})({opts_json})"
        );

        let out = engine
            .evaluate(&sid, &expr, false, cfg.action_timeout)
            .await?;

        let val = out
            .value
            .unwrap_or_else(|| json!({ "totalIssues": 0, "issues": [] }));
        let mut resp = ToolResponse::new();
        if as_json {
            resp.add_result(serde_json::to_string_pretty(&val)?);
        } else {
            resp.add_result(format_a11y_report(&val));
        }
        Ok(resp.to_mcp_result())
    })
}

fn handle_audit_layout(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let min_tap_override = args.get("minTapPx").and_then(Value::as_u64);
        let as_json = args.get("json").and_then(Value::as_bool).unwrap_or(false);

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let opts_json = serde_json::to_string(&json!({ "minTap": min_tap_override }))?;

        let expr = format!(
            "((opts) => {{ \
                const vw = window.innerWidth; \
                const vh = window.innerHeight; \
                const minTap = opts.minTap || (vw <= 480 ? 44 : 32); \
                const overflowPx = Math.max(0, document.documentElement.scrollWidth - vw); \
                const isVis = (el) => {{ \
                    const r = el.getBoundingClientRect(); \
                    if (r.width === 0 || r.height === 0) return false; \
                    const cs = getComputedStyle(el); \
                    return cs.display !== 'none' && cs.visibility !== 'hidden' && parseFloat(cs.opacity || '1') > 0.05; \
                }}; \
                const lbl = (el) => (el.getAttribute('aria-label') || el.getAttribute('title') || el.textContent || el.tagName).replace(/\\s+/g, ' ').trim().slice(0, 30); \
                const brokenImages = []; \
                document.querySelectorAll('img').forEach((img) => {{ \
                    if (img.complete && img.naturalWidth === 0 && (img.getAttribute('src') || '').trim()) {{ \
                        brokenImages.push(img.getAttribute('src').slice(0, 80)); \
                    }} \
                }}); \
                const clippedToolbars = []; \
                document.querySelectorAll('.ui-button-group,[data-button-group],[role=\"toolbar\"],[data-module-header],header').forEach((g) => {{ \
                    if (!isVis(g)) return; \
                    const r = g.getBoundingClientRect(); \
                    const inScroller = !!g.closest('.overflow-x-auto,.overflow-auto'); \
                    if (g.scrollWidth > g.clientWidth + 2 || (!inScroller && r.right > vw + 1)) {{ \
                        clippedToolbars.push(lbl(g) + ' (scrollW ' + g.scrollWidth + '>' + g.clientWidth + ', right ' + Math.round(r.right) + '/' + vw + ')'); \
                    }} \
                }}); \
                const tableOverflows = []; \
                document.querySelectorAll('.overflow-x-auto,.overflow-auto').forEach((sc) => {{ \
                    if (!isVis(sc) || !sc.querySelector('table')) return; \
                    const diff = Math.round(sc.scrollWidth - sc.clientWidth); \
                    if (diff > 2) tableOverflows.push((sc.getAttribute('aria-label') || 'table') + ' +' + diff + 'px'); \
                }}); \
                const wrappedButtons = []; \
                document.querySelectorAll('header button, [role=\"toolbar\"] button, .ui-button-group button').forEach((b) => {{ \
                    if (!isVis(b) || !(b.textContent || '').trim()) return; \
                    const w = document.createTreeWalker(b, NodeFilter.SHOW_TEXT); \
                    let n; const tops = new Set(); \
                    while ((n = w.nextNode())) {{ \
                        if (!n.nodeValue || !n.nodeValue.trim()) continue; \
                        const rng = document.createRange(); rng.selectNodeContents(n); \
                        for (const rc of rng.getClientRects()) if (rc.width > 1 && rc.height > 1) tops.add(Math.round(rc.top / 4)); \
                    }} \
                    if (tops.size > 1) wrappedButtons.push(lbl(b) + ' (' + tops.size + ' lines)'); \
                }}); \
                const smallTargets = []; \
                document.querySelectorAll('button,a[href],input:not([type=\"hidden\"]),select').forEach((el) => {{ \
                    if (!isVis(el)) return; \
                    const r = el.getBoundingClientRect(); \
                    if (r.width < minTap && r.height < minTap) smallTargets.push(lbl(el) + ' (' + Math.round(r.width) + 'x' + Math.round(r.height) + ')'); \
                }}); \
                return {{ vw, vh, overflowPx, brokenImages, clippedToolbars, tableOverflows, wrappedButtons, smallTargets }}; \
            }})({opts_json})"
        );

        let out = engine
            .evaluate(&sid, &expr, false, cfg.action_timeout)
            .await?;

        let val = out
            .value
            .unwrap_or_else(|| json!({ "vw": 0, "vh": 0, "overflowPx": 0 }));
        let mut resp = ToolResponse::new();
        if as_json {
            resp.add_result(serde_json::to_string_pretty(&val)?);
        } else {
            resp.add_result(format_layout_report(&val));
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_a11y_and_layout_reports() {
        assert!(
            format_a11y_report(&json!({ "totalIssues": 0, "issues": [] })).starts_with("PASS:")
        );
        let a11y_out = format_a11y_report(&json!({
            "totalIssues": 1,
            "issues": [{ "type": "LOW_CONTRAST", "element": "<p>", "message": "Contrast 2.1:1 < 4.5:1" }]
        }));
        assert!(a11y_out.contains("[LOW_CONTRAST]"));

        assert!(
            format_layout_report(&json!({ "vw": 1280, "vh": 900, "overflowPx": 0 }))
                .starts_with("PASS:")
        );
        let lay_out = format_layout_report(&json!({
            "vw": 390,
            "vh": 844,
            "overflowPx": 48,
            "brokenImages": ["/img/missing.png"]
        }));
        assert!(lay_out.contains("[OVERFLOW]"));
        assert!(lay_out.contains("[BROKEN_IMAGE]"));
    }
}
