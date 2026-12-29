//! Snapshot search tool (`core` capability): grep-like context snippets with YAML ancestor paths.
//! Mirrors upstream `packages/playwright-core/src/tools/backend/find.ts`.

use crate::context::BrowserContextManager;
use crate::response::ToolResponse;
use crate::snapshot_engine::{capture_snapshot_yaml_engine, SnapshotOptions};
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{Context, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Mutex;

const CONTEXT_LINES: usize = 3;

pub static BROWSER_FIND: ToolDef = ToolDef {
    name: "browser_find",
    capability: "core",
    description: "Search the accessibility snapshot of the current page for text or a regex, returning matched lines with ancestor paths and ±3 lines of context.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Plain text to search for (case-insensitive substring). Provide either text or regex, not both."
                },
                "regex": {
                    "type": "string",
                    "description": "Regular expression to search for (supports /pattern/i slash flags). Provide either text or regex, not both."
                },
                "maxResults": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Maximum number of matches to return."
                },
                "filename": {
                    "type": "string",
                    "description": "Optional file path to save find results to."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_find,
};

/// Compile either a raw regex or a JS-style `/pattern/flags` literal.
pub fn compile_find_regex(source: &str) -> Result<Regex> {
    if source.starts_with('/') && source.len() >= 2 {
        if let Some(last_slash) = source.rfind('/') {
            if last_slash > 0 {
                let pattern = &source[1..last_slash];
                let flags = &source[last_slash + 1..];
                if flags
                    .chars()
                    .all(|c| matches!(c, 'i' | 'm' | 's' | 'u' | 'g'))
                {
                    let unescaped = pattern.replace("\\/", "/");
                    return crate::security::bounded_regex(
                        &unescaped,
                        flags.contains('i'),
                        flags.contains('m'),
                        flags.contains('s'),
                    );
                }
            }
        }
    }
    crate::security::bounded_regex(source, false, false, false)
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn ancestor_indices(lines: &[&str], indents: &[usize], index: usize) -> Vec<usize> {
    let mut result = Vec::new();
    let mut indent = indents[index];
    for i in (0..index).rev() {
        if indent == 0 {
            break;
        }
        if lines[i].trim().is_empty() {
            continue;
        }
        if indents[i] < indent {
            result.push(i);
            indent = indents[i];
        }
    }
    result.reverse();
    result
}

/// Format grep-style snapshot search snippets with ancestor paths matching upstream `find.ts`.
pub fn format_find_results(
    snapshot: &str,
    query_label: &str,
    matcher: impl Fn(&str) -> bool,
    max_results: Option<usize>,
) -> String {
    let lines: Vec<&str> = snapshot.lines().collect();
    let indents: Vec<usize> = lines.iter().map(|l| indent_of(l)).collect();
    let matched: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| if matcher(l) { Some(i) } else { None })
        .collect();

    if matched.is_empty() {
        return format!("No matches found for {query_label}.");
    }

    let total = matched.len();
    let shown: &[usize] = match max_results {
        Some(limit) if limit < total => &matched[..limit],
        _ => &matched[..],
    };

    // Merge overlapping ±CONTEXT_LINES windows.
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for &idx in shown {
        let start = idx.saturating_sub(CONTEXT_LINES);
        let end = (idx + CONTEXT_LINES).min(lines.len().saturating_sub(1));
        if let Some(last) = windows.last_mut() {
            if start <= last.1 + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        windows.push((start, end));
    }

    let mut path_set: HashSet<usize> = HashSet::new();
    for &m in shown {
        path_set.insert(m);
        for anc in ancestor_indices(&lines, &indents, m) {
            path_set.insert(anc);
        }
    }

    let snippets: Vec<String> = windows
        .into_iter()
        .map(|(start, end)| {
            let mut indices = ancestor_indices(&lines, &indents, start);
            indices.extend(start..=end);
            let mut out = Vec::new();
            for (pos, &idx) in indices.iter().enumerate() {
                if pos > 0
                    && idx > indices[pos - 1] + 1
                    && !path_set.contains(&idx)
                    && !path_set.contains(&indices[pos - 1])
                {
                    out.push(format!("{}...", " ".repeat(indents[idx])));
                }
                out.push(lines[idx].to_string());
            }
            out.join("\n")
        })
        .collect();

    let word = if total == 1 { "match" } else { "matches" };
    let header = if shown.len() < total {
        format!(
            "Found {total} {word} for {query_label} (showing first {}):",
            shown.len()
        )
    } else {
        format!("Found {total} {word} for {query_label}:")
    };
    format!("{header}\n\n{}", snippets.join("\n\n----\n\n"))
}

fn handle_find(args: Value, ctx: Arc<Mutex<BrowserContextManager>>) -> ToolFuture<'static> {
    Box::pin(async move {
        let text = args.get("text").and_then(Value::as_str);
        let regex_raw = args.get("regex").and_then(Value::as_str);
        let max_results = args
            .get("maxResults")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let filename = args.get("filename").and_then(Value::as_str);

        if text.is_none() && regex_raw.is_none() {
            let mut resp = ToolResponse::new();
            resp.add_error("Provide either \"text\" or \"regex\" to search for.");
            return Ok(resp.to_mcp_result());
        }
        if text.is_some() && regex_raw.is_some() {
            let mut resp = ToolResponse::new();
            resp.add_error("Provide only one of \"text\" or \"regex\", not both.");
            return Ok(resp.to_mcp_result());
        }
        if max_results == Some(0) {
            let mut resp = ToolResponse::new();
            resp.add_error("\"maxResults\" must be a positive integer.");
            return Ok(resp.to_mcp_result());
        }

        let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(&ctx).await?;
        let snapshot = capture_snapshot_yaml_engine(
            engine.as_ref(),
            &sid,
            &SnapshotOptions::default(),
            cfg.action_timeout,
        )
        .await?;

        let output = if let Some(pat) = regex_raw {
            let re = match compile_find_regex(pat) {
                Ok(r) => r,
                Err(e) => {
                    let mut resp = ToolResponse::new();
                    resp.add_error(e.to_string());
                    return Ok(resp.to_mcp_result());
                }
            };
            format_find_results(&snapshot, pat, |line| re.is_match(line), max_results)
        } else {
            let needle = text.unwrap_or("").to_ascii_lowercase();
            let label = format!("\"{}\"", text.unwrap_or(""));
            format_find_results(
                &snapshot,
                &label,
                |line| line.to_ascii_lowercase().contains(&needle),
                max_results,
            )
        };

        let mut resp = ToolResponse::new();
        if let Some(path_arg) = filename {
            let out_path =
                BrowserContextManager::resolve_output_path(&cfg, Some(path_arg), "find", "md")?;
            if let Some(parent) = out_path.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            tokio::fs::write(&out_path, output.as_bytes())
                .await
                .with_context(|| format!("failed to write {}", out_path.display()))?;
            resp.add_result(format!("- [Find results]({})", out_path.display()));
        } else {
            resp.add_result(output);
        }
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_matches_with_ancestors_and_slash_regex_flags() {
        let yaml = "\
- main [ref=e1]:
  - heading \"Users\" [level=1] [ref=e2]
  - list [ref=e3]:
    - listitem [ref=e4]: \"Alice\"
    - listitem [ref=e5]: \"Bob\"
    - listitem [ref=e6]: \"Charlie\"
    - listitem [ref=e7]: \"Delta\"
    - listitem [ref=e8]: \"Echo\"
    - button \"Delete Echo\" [ref=e9]";

        let re = compile_find_regex("/delete echo/i").expect("regex");
        let res = format_find_results(yaml, "/delete echo/i", |l| re.is_match(l), None);
        assert!(res.contains("Found 1 match"));
        assert!(res.contains("- main [ref=e1]:"));
        assert!(res.contains("- list [ref=e3]:"));
        assert!(res.contains("button \"Delete Echo\" [ref=e9]"));
    }
}
