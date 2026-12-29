//! Code Mode MCP meta-tools (`browser_api_search` + `browser_run_code`, `script` capability).
//!
//! In `--mode code`, `papz` hides its 85 direct tool schemas and exposes only these two tools
//! (~450 to 500 tokens total vs. 4.5k to 10.5k tokens), with bounded JSON output + spillback
//! and MAESTRO untrusted-page exception framing.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::script::{
    run_sandboxed_script, ScriptRunOptions, DEFAULT_SCRIPT_TIMEOUT_MS, MAX_SCRIPT_TIMEOUT_MS,
};
use crate::security::wrap_untrusted_page_error;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::anyhow;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub const DEFAULT_SCRIPT_MAX_BYTES: usize = 8192;
pub const MIN_SCRIPT_MAX_BYTES: usize = 512;
pub const MAX_SCRIPT_MAX_BYTES: usize = 65_536;

struct ApiEntry {
    name: &'static str,
    category: &'static str,
    signature: &'static str,
    read_only: bool,
    summary: &'static str,
    example: &'static str,
}

const PAGE_API_CATALOG: &[ApiEntry] = &[
    ApiEntry {
        name: "page.goto",
        category: "navigation",
        signature: "await page.goto(url: string) -> { url, title }",
        read_only: true,
        summary: "Navigate current tab (enforces --allow-domains and URL scheme checks).",
        example: "await page.goto('http://127.0.0.1:8080/dashboard');",
    },
    ApiEntry {
        name: "page.title",
        category: "inspect",
        signature: "await page.title() -> string",
        read_only: true,
        summary: "Return current page title.",
        example: "const t = await page.title();",
    },
    ApiEntry {
        name: "page.url",
        category: "inspect",
        signature: "await page.url() -> string",
        read_only: true,
        summary: "Return current page URL.",
        example: "const u = await page.url();",
    },
    ApiEntry {
        name: "page.text",
        category: "inspect",
        signature: "await page.text(selector?: string) -> string",
        read_only: true,
        summary: "Extract visible innerText of document.body or a CSS selector.",
        example: "const h1 = await page.text('h1');",
    },
    ApiEntry {
        name: "page.snapshot",
        category: "inspect",
        signature: "await page.snapshot({ maxDepth?, maxLines? }?) -> string",
        read_only: true,
        summary: "Capture ARIA YAML snapshot with [ref=eN] handles and save baseline for snapshotDiff().",
        example: "const snap = await page.snapshot({ maxLines: 120 });",
    },
    ApiEntry {
        name: "page.snapshotDiff",
        category: "inspect",
        signature: "await page.snapshotDiff({ maxDepth?, maxLines? }?) -> string",
        read_only: true,
        summary: "Return only added/changed/removed ARIA lines since the previous snapshot/snapshotDiff call.",
        example: "const delta = await page.snapshotDiff();",
    },
    ApiEntry {
        name: "page.eval",
        category: "inspect",
        signature: "await page.eval(exprOrFn: string | Function) -> any",
        read_only: false,
        summary: "Evaluate JS expression/function in page context (blocked in --read-only unless --read-only-allow-eval).",
        example: "const n = await page.eval(() => document.querySelectorAll('a').length);",
    },
    ApiEntry {
        name: "page.click",
        category: "input",
        signature: "await page.click(ref: string) -> { clicked, x, y }",
        read_only: false,
        summary: "Click an element by ARIA ref (e.g. 'e3') or CSS selector.",
        example: "await page.click('e5');",
    },
    ApiEntry {
        name: "page.fill",
        category: "input",
        signature: "await page.fill(ref: string, value: string) -> { filled }",
        read_only: false,
        summary: "Focus, select-all, and replace text in an input/textarea by ARIA ref.",
        example: "await page.fill('e2', 'hello@example.com');",
    },
    ApiEntry {
        name: "page.pressKey",
        category: "input",
        signature: "await page.pressKey(key: string) -> { key }",
        read_only: false,
        summary: "Press a key or chord (e.g. 'Enter', 'Escape', 'Control+k', 'Tab').",
        example: "await page.pressKey('Enter');",
    },
    ApiEntry {
        name: "page.selectOption",
        category: "input",
        signature: "await page.selectOption(ref: string, values: string | string[]) -> { selected }",
        read_only: false,
        summary: "Select option(s) on a <select> by value or visible label and fire input/change.",
        example: "await page.selectOption('e4', ['monthly']);",
    },
    ApiEntry {
        name: "page.scroll",
        category: "input",
        signature: "await page.scroll(deltaX: number, deltaY: number) -> { deltaX, deltaY }",
        read_only: true,
        summary: "Scroll page with mouse wheel deltas.",
        example: "await page.scroll(0, 600);",
    },
    ApiEntry {
        name: "page.wait",
        category: "navigation",
        signature: "await page.wait(ms: number) -> { waitedMs }",
        read_only: true,
        summary: "Sleep up to 10000 ms inside the script.",
        example: "await page.wait(250);",
    },
    ApiEntry {
        name: "page.waitFor",
        category: "navigation",
        signature: "await page.waitFor({ text?, textGone?, timeoutMs? }) -> { matched, elapsedMs }",
        read_only: true,
        summary: "Poll until visible text appears or disappears (shadow-DOM aware, max 30s).",
        example: "await page.waitFor({ text: 'Saved', timeoutMs: 5000 });",
    },
    ApiEntry {
        name: "page.resize",
        category: "audit",
        signature: "await page.resize(width: number, height: number) -> { width, height }",
        read_only: true,
        summary: "Resize browser viewport (e.g. 390x844 mobile vs 1440x900 desktop).",
        example: "await page.resize(390, 844);",
    },
    ApiEntry {
        name: "page.auditA11y",
        category: "audit",
        signature: "await page.auditA11y({ contrast?, maxIssues? }?) -> { totalIssues, issues[] }",
        read_only: true,
        summary: "Run WCAG 2.1 AA contrast, ARIA name, form label, alt, and heading-order audit.",
        example: "const a11y = await page.auditA11y({ contrast: true, maxIssues: 20 });",
    },
    ApiEntry {
        name: "page.auditLayout",
        category: "audit",
        signature: "await page.auditLayout({ minTapPx? }?) -> { vw, vh, overflowPx, brokenImages, clippedToolbars, ... }",
        read_only: true,
        summary: "Check horizontal overflow, broken images, clipped toolbars, wrapped buttons, and tap targets.",
        example: "const lay = await page.auditLayout({ minTapPx: 44 });",
    },
    ApiEntry {
        name: "page.screenshot",
        category: "audit",
        signature: "await page.screenshot({ fullPage? }?) -> { path, bytes }",
        read_only: true,
        summary: "Save PNG screenshot to outputDir and return its path and byte count.",
        example: "const shot = await page.screenshot({ fullPage: true });",
    },
    ApiEntry {
        name: "page.annotate",
        category: "audit",
        signature: "await page.annotate({ maxMarks?, keepOverlays?, filename?, annotations? }?) -> { path, vw, vh, marksCount, marks[] }",
        read_only: true,
        summary: "Render numbered Set-of-Mark overlays, save annotated PNG, and return element coordinates.",
        example: "const som = await page.annotate({ maxMarks: 30 });",
    },
    ApiEntry {
        name: "page.tabs",
        category: "tabs",
        signature: "await page.tabs(action: 'list'|'new'|'select'|'close', opts?: { index?, url?, isolatedContext? }) -> Tab[]",
        read_only: true,
        summary: "List, open, switch, or close browser tabs.",
        example: "const tabs = await page.tabs('list');",
    },
    ApiEntry {
        name: "page.consoleMessages",
        category: "network",
        signature: "await page.consoleMessages({ level?, all? }?) -> { total, errors, warnings, messages[] }",
        read_only: true,
        summary: "Inspect captured page console messages (level: 'error'|'warning'|'info'|'debug').",
        example: "const errs = await page.consoleMessages({ level: 'error' });",
    },
    ApiEntry {
        name: "page.networkRequests",
        category: "network",
        signature: "await page.networkRequests({ static?, all?, failedOnly?, filter? }?) -> { total, hiddenStatic, requests[] }",
        read_only: true,
        summary: "Inspect captured page network requests (filterable by regex or failedOnly).",
        example: "const net = await page.networkRequests({ failedOnly: true });",
    },
    ApiEntry {
        name: "page.cookies",
        category: "network",
        signature: "await page.cookies(domain?: string) -> Cookie[]",
        read_only: true,
        summary: "Read browser cookies optionally filtered by domain suffix.",
        example: "const cookies = await page.cookies('example.com');",
    },
    ApiEntry {
        name: "page.close",
        category: "tabs",
        signature: "await page.close() -> { closed: true }",
        read_only: true,
        summary: "Close the browser and all open tabs.",
        example: "await page.close();",
    },
];

pub static BROWSER_API_SEARCH: ToolDef = ToolDef {
    name: "browser_api_search",
    capability: "script",
    description: "Search papz's sandboxed `page.*` JavaScript API (24 methods across navigation, inspect, input, audit, tabs, network) for use inside `browser_run_code`. Zero browser side effects.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Optional keyword filter (supports space or `|` terms, e.g. `a11y|layout` or `snapshot`). Omit to list all."
                },
                "category": {
                    "type": "string",
                    "enum": ["navigation", "inspect", "input", "audit", "tabs", "network"],
                    "description": "Optional category filter."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_api_search,
};

pub static BROWSER_RUN_CODE: ToolDef = ToolDef {
    name: "browser_run_code",
    capability: "script",
    description: "Run an async ES2023 script inside QuickJS-ng (32 MiB heap, timeout, zero host FS/net) with persistent `state` and `page.*` browser API (discover methods via `browser_api_search`). Enforces `--read-only` and `--allow-domains` on every call; output defaults to 8 KB cap with file spillback.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Async JS body using `await page.*`, `console.log`, `state`, and `return <json>`."
                },
                "timeoutMs": {
                    "type": "integer",
                    "description": "Timeout in ms (default 15000, max 60000)."
                },
                "maxBytes": {
                    "type": "integer",
                    "description": "Max returned JSON bytes before spilling full output to file (default 8192, max 65536)."
                },
                "resetState": {
                    "type": "boolean",
                    "description": "Clear persistent `state` before running (default false)."
                }
            },
            "required": ["code"],
            "additionalProperties": false
        })
    },
    handler: handle_run_code,
};

pub(crate) fn search_api_catalog(
    query: Option<&str>,
    category: Option<&str>,
    read_only_active: bool,
) -> String {
    let cat_low = category.map(|c| c.trim().to_ascii_lowercase());
    let terms: Vec<String> = query
        .map(|q| {
            q.split(|c: char| c == '|' || c.is_whitespace())
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut hits: Vec<&ApiEntry> = Vec::new();
    for entry in PAGE_API_CATALOG {
        if let Some(ref c) = cat_low {
            if !c.is_empty() && entry.category != c {
                continue;
            }
        }
        if !terms.is_empty() {
            let hay = format!(
                "{} {} {} {}",
                entry.name, entry.category, entry.signature, entry.summary
            )
            .to_ascii_lowercase();
            if !terms.iter().any(|t| hay.contains(t)) {
                continue;
            }
        }
        hits.push(entry);
    }

    let mut out = String::new();
    let mode_note = if read_only_active {
        " (--read-only active: mutating methods marked [mutating] are blocked)"
    } else {
        ""
    };
    out.push_str(&format!(
        "papz `page.*` API ({}/{} methods){mode_note}:\n",
        hits.len(),
        PAGE_API_CATALOG.len()
    ));
    out.push_str("Sandbox globals: `page.*`, persistent `state` object, `console.log(...)`, `return <json>`.\n");

    if hits.is_empty() {
        out.push_str(
            "No methods matched. Categories: navigation, inspect, input, audit, tabs, network.\n",
        );
        return out;
    }

    for e in hits {
        let tag = if e.read_only { "ro" } else { "mutating" };
        out.push_str(&format!(
            "- `{}` [{} | {}]: {}\n  ex: `{}`\n",
            e.signature, e.category, tag, e.summary, e.example
        ));
    }
    out
}

fn handle_api_search(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let query = args.get("query").and_then(Value::as_str);
        let category = args.get("category").and_then(Value::as_str);
        let read_only = { ctx.lock().await.config.read_only };
        let body = search_api_catalog(query, category, read_only);
        let mut resp = ToolResponse::new();
        resp.add_result(body);
        Ok(resp.to_mcp_result())
    })
}

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

fn handle_run_code(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let code = args
            .get("code")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required parameter: code"))?
            .to_string();
        let timeout_ms = args
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_MS)
            .clamp(100, MAX_SCRIPT_TIMEOUT_MS);
        let max_bytes = args
            .get("maxBytes")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(MIN_SCRIPT_MAX_BYTES, MAX_SCRIPT_MAX_BYTES))
            .unwrap_or(DEFAULT_SCRIPT_MAX_BYTES);
        let reset_state = args
            .get("resetState")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        match run_sandboxed_script(
            Arc::clone(&ctx),
            ScriptRunOptions {
                code,
                timeout_ms,
                reset_state,
            },
        )
        .await
        {
            Ok(outcome) => {
                let mut resp = ToolResponse::new();
                let payload = json!({
                    "result": outcome.value,
                    "logs": outcome.logs,
                    "stateKeys": outcome.state_keys,
                    "durationMs": outcome.duration_ms
                });
                let full_json = serde_json::to_string_pretty(&payload)?;
                if full_json.len() <= max_bytes {
                    resp.add_result(full_json);
                } else {
                    // Spill full JSON to safe outputDir and return a strict bounded preview.
                    let cfg = { ctx.lock().await.config.clone() };
                    let spill_path = BrowserContextManager::resolve_output_path(
                        &cfg,
                        None,
                        "script-output",
                        "json",
                    )
                    .ok();
                    let saved_path = if let Some(ref p) = spill_path {
                        if let Some(parent) = p.parent() {
                            let _ = tokio::fs::create_dir_all(parent).await;
                        }
                        if tokio::fs::write(p, full_json.as_bytes()).await.is_ok() {
                            Some(p.display().to_string())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let preview_budget = max_bytes.saturating_sub(320).max(256);
                    let preview = truncate_utf8_prefix(&full_json, preview_budget);
                    let capped = json!({
                        "truncated": true,
                        "totalBytes": full_json.len(),
                        "maxBytes": max_bytes,
                        "fullOutputPath": saved_path,
                        "stateKeys": outcome.state_keys,
                        "durationMs": outcome.duration_ms,
                        "preview": preview,
                        "hint": "Filter or summarize inside browser_run_code before returning, raise maxBytes, or inspect fullOutputPath."
                    });
                    resp.add_result(serde_json::to_string_pretty(&capped)?);
                }
                Ok(resp.to_mcp_result())
            }
            Err(err) => {
                let mut resp = ToolResponse::new();
                let raw = err.to_string();
                let formatted = if raw.contains("[UNTRUSTED_PAGE_EXCEPTION") {
                    raw
                } else {
                    wrap_untrusted_page_error("browser_run_code", &raw)
                };
                resp.add_error(formatted);
                Ok(resp.to_mcp_result())
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_search_filters_by_query_and_category() {
        let all = search_api_catalog(None, None, false);
        assert!(all.contains("24/24 methods"));
        assert!(all.contains("page.auditA11y"));
        assert!(all.contains("page.snapshotDiff"));
        assert!(all.contains("page.networkRequests"));

        let audits = search_api_catalog(Some("a11y|layout"), Some("audit"), true);
        assert!(audits.contains("2/24 methods"));
        assert!(audits.contains("--read-only active"));
        assert!(audits.contains("page.auditA11y"));
        assert!(audits.contains("page.auditLayout"));
        assert!(!audits.contains("page.click"));
    }
}
