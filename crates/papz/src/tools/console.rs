//! Console message inspection tool (`core` capability).
//! Mirrors upstream `packages/playwright-core/src/tools/backend/console.ts`.

use crate::context::{BrowserContextManager, ConsoleEntry};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::Context;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

pub static BROWSER_CONSOLE_MESSAGES: ToolDef = ToolDef {
    name: "browser_console_messages",
    capability: "core",
    description: "Returns all console messages of the page",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "level": {
                    "type": "string",
                    "enum": ["error", "warning", "info", "debug"],
                    "description": "Minimum severity level (each level includes more severe levels). Defaults to info."
                },
                "all": {
                    "type": "boolean",
                    "description": "Return all messages from the session instead of only since the last navigation."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save console messages to."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_console_messages,
};

pub static BROWSER_CONSOLE_CLEAR: ToolDef = ToolDef {
    name: "browser_console_clear",
    capability: "core",
    description: "Clear all captured console messages for the current tab.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_console_clear,
};

fn handle_console_clear(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let tabs = { ctx.lock().await.shared_tabs.clone() };
        let mut st = tabs.lock().await;
        if let Some(tab) = st.current_mut() {
            tab.console.clear();
        }
        let mut resp = ToolResponse::new();
        resp.add_result("Cleared console messages");
        Ok(resp.to_mcp_result())
    })
}

fn level_rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "error" | "assert" => 0,
        "warning" | "warn" => 1,
        "info" | "log" | "dir" | "table" | "count" | "timeend" => 2,
        _ => 3, // debug, trace, verbose
    }
}

fn format_console_line(e: &ConsoleEntry) -> String {
    let tag = e.level.to_ascii_uppercase();
    match (&e.url, e.line) {
        (Some(url), Some(line)) => format!("[{tag}] {} @ {url}:{line}", e.text),
        (Some(url), None) => format!("[{tag}] {} @ {url}", e.text),
        _ => format!("[{tag}] {}", e.text),
    }
}

fn handle_console_messages(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let level = args.get("level").and_then(Value::as_str).unwrap_or("info");
        let include_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
        let filename = args.get("filename").and_then(Value::as_str);
        let max_rank = level_rank(level);

        BrowserContextManager::flush_engine_telemetry_shared(&ctx).await;

        let (cfg, entries) = {
            let mgr = ctx.lock().await;
            let cfg = mgr.config.clone();
            let tabs = mgr.shared_tabs.clone();
            drop(mgr);

            let st = tabs.lock().await;
            let entries: Vec<ConsoleEntry> = match st.current() {
                Some(tab) => tab
                    .console
                    .iter()
                    .filter(|e| include_all || e.nav_generation == tab.nav_generation)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            (cfg, entries)
        };

        let total = entries.len();
        let errors = entries.iter().filter(|e| level_rank(&e.level) == 0).count();
        let warnings = entries.iter().filter(|e| level_rank(&e.level) == 1).count();
        let filtered: Vec<&ConsoleEntry> = entries
            .iter()
            .filter(|e| level_rank(&e.level) <= max_rank)
            .collect();

        let mut lines = vec![format!(
            "Total messages: {total} (Errors: {errors}, Warnings: {warnings})"
        )];
        if filtered.len() != total {
            lines.push(format!(
                "Returning {} messages for level \"{level}\"",
                filtered.len()
            ));
        }
        if !filtered.is_empty() {
            lines.push(String::new());
            for entry in filtered {
                lines.push(format_console_line(entry));
            }
        }
        let body = lines.join("\n");

        let mut resp = ToolResponse::new();
        if let Some(path_arg) = filename {
            let out_path =
                BrowserContextManager::resolve_output_path(&cfg, Some(path_arg), "console", "log")?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, body.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Console]({})", out_path.display()));
        } else {
            resp.add_result(body);
        }

        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_severity_ranking_includes_higher_severities() {
        assert!(level_rank("error") <= level_rank("error"));
        assert!(level_rank("warning") > level_rank("error"));
        assert!(level_rank("warn") <= level_rank("warning"));
        assert!(level_rank("log") <= level_rank("info"));
        assert!(level_rank("debug") > level_rank("info"));
    }
}
