//! Native Chrome DevTools performance tracing tools (`devtools` capability).
//! Improved over upstream `tracing.ts`: streams native DevTools/Perfetto `.json` via CDP `IO.read`
//! (zero WebSocket frame bloat), saves companion `.network.json`, and returns an instant perf digest.

use crate::context::{ActiveTrace, BrowserContextManager};
use crate::response::ToolResponse;
use crate::tools::{ToolDef, ToolFuture};
use anyhow::{anyhow, Context};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const DEFAULT_TRACE_CATEGORIES: &[&str] = &[
    "devtools.timeline",
    "v8.execute",
    "disabled-by-default-devtools.timeline",
    "disabled-by-default-devtools.timeline.frame",
    "blink.user_timing",
    "latencyInfo",
    "loading",
];

pub static BROWSER_START_TRACING: ToolDef = ToolDef {
    name: "browser_start_tracing",
    capability: "devtools",
    description: "Start native Chrome DevTools performance trace recording (opens in Chrome DevTools Performance tab & Perfetto).",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {
                "filename": {
                    "type": "string",
                    "description": "Optional output .json path for the Chrome trace (defaults to outputDir/trace-<ts>.json)."
                },
                "categories": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional custom Chrome trace categories (defaults to curated devtools.timeline + v8 + loading)."
                },
                "screenshots": {
                    "type": "boolean",
                    "description": "Include filmstrip screenshots inside the trace (default false)."
                }
            },
            "additionalProperties": false
        })
    },
    handler: handle_start_tracing,
};

pub static BROWSER_STOP_TRACING: ToolDef = ToolDef {
    name: "browser_stop_tracing",
    capability: "devtools",
    description: "Stop trace recording, stream the Chrome DevTools .json + companion .network.json to disk, and return a performance summary.",
    input_schema: || {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    },
    handler: handle_stop_tracing,
};

pub fn resolve_trace_categories(args: &Value) -> Vec<String> {
    let mut cats: Vec<String> = args
        .get("categories")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            DEFAULT_TRACE_CATEGORIES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        });

    if args
        .get("screenshots")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !cats
            .iter()
            .any(|c| c == "disabled-by-default-devtools.screenshot")
    {
        cats.push("disabled-by-default-devtools.screenshot".to_string());
    }
    cats
}

/// Extract a quick high-signal summary from raw Chrome trace JSON bytes.
pub fn summarize_trace_bytes(raw: &[u8]) -> (usize, usize) {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return (0, 0);
    };
    let events = val
        .get("traceEvents")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let long_tasks = events
        .iter()
        .filter(|e| {
            e.get("name").and_then(Value::as_str) == Some("RunTask")
                && e.get("dur").and_then(Value::as_u64).unwrap_or(0) >= 50_000
        })
        .count();
    (events.len(), long_tasks)
}

fn handle_start_tracing(
    args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, cfg, start_network_index) = {
            let mut mgr = ctx.lock().await;
            if mgr.active_trace.is_some() {
                let mut resp = ToolResponse::new();
                resp.add_error("Tracing is already active; call browser_stop_tracing first.");
                return Ok(resp.to_mcp_result());
            }
            let cdp = mgr.ensure_ready().await?;
            let cfg = mgr.config.clone();
            let net_idx = {
                let st = mgr.shared_tabs.lock().await;
                st.current().map(|t| t.next_request_index).unwrap_or(1)
            };
            (cdp, cfg, net_idx)
        };

        let categories = resolve_trace_categories(&args);
        let output_path = BrowserContextManager::resolve_output_path(
            &cfg,
            args.get("filename").and_then(Value::as_str),
            "trace",
            "json",
        )?;

        cdp.call(
            None,
            "Tracing.start",
            json!({
                "transferMode": "ReturnAsStream",
                "traceConfig": {
                    "recordMode": "recordUntilFull",
                    "includedCategories": categories,
                }
            }),
            cfg.action_timeout,
        )
        .await?;

        {
            let mut mgr = ctx.lock().await;
            mgr.active_trace = Some(ActiveTrace {
                started_at: Instant::now(),
                output_path: output_path.clone(),
                start_network_index,
            });
        }

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Trace recording started ({} categories) -> {}",
            categories.len(),
            output_path.display()
        ));
        Ok(resp.to_mcp_result())
    })
}

fn handle_stop_tracing(
    _args: Value,
    ctx: Arc<Mutex<BrowserContextManager>>,
) -> ToolFuture<'static> {
    Box::pin(async move {
        let (cdp, cfg, trace, net_snapshot) = {
            let mut mgr = ctx.lock().await;
            let Some(trace) = mgr.active_trace.take() else {
                let mut resp = ToolResponse::new();
                resp.add_error("Tracing is not started.");
                return Ok(resp.to_mcp_result());
            };
            let cdp = mgr.ensure_ready().await?;
            let cfg = mgr.config.clone();
            let net_entries: Vec<Value> = {
                let st = mgr.shared_tabs.lock().await;
                st.current()
                    .map(|t| {
                        t.network
                            .iter()
                            .filter(|n| n.index >= trace.start_network_index)
                            .map(|n| {
                                json!({
                                    "index": n.index,
                                    "method": n.method,
                                    "url": n.url,
                                    "resourceType": n.resource_type,
                                    "status": n.status,
                                    "failedError": n.failed_error,
                                    "mimeType": n.mime_type,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            (cdp, cfg, trace, net_entries)
        };

        // 1. Subscribe BEFORE `Tracing.end` so we cannot miss `Tracing.tracingComplete`.
        let mut events = cdp.subscribe();
        cdp.call(None, "Tracing.end", json!({}), cfg.action_timeout)
            .await?;

        let stream_handle = tokio::time::timeout(Duration::from_secs(15), async {
            while let Ok(ev) = events.recv().await {
                if ev.method == "Tracing.tracingComplete" {
                    if let Some(handle) = ev.params.get("stream").and_then(Value::as_str) {
                        return Ok(handle.to_string());
                    }
                    return Err(anyhow!("Tracing.tracingComplete missing stream handle"));
                }
            }
            Err(anyhow!(
                "CDP event stream closed before Tracing.tracingComplete"
            ))
        })
        .await
        .map_err(|_| anyhow!("Timed out waiting for Tracing.tracingComplete"))??;

        // 2. Drain stream in 1 MiB chunks via `IO.read` and close handle.
        let mut raw_bytes: Vec<u8> = Vec::new();
        loop {
            let chunk = cdp
                .call(
                    None,
                    "IO.read",
                    json!({ "handle": stream_handle, "size": 1_048_576 }),
                    cfg.action_timeout,
                )
                .await?;
            let data = chunk.get("data").and_then(Value::as_str).unwrap_or("");
            let is_b64 = chunk
                .get("base64Encoded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !data.is_empty() {
                if is_b64 {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .context("invalid base64 in trace IO.read chunk")?;
                    raw_bytes.extend_from_slice(&decoded);
                } else {
                    raw_bytes.extend_from_slice(data.as_bytes());
                }
            }
            if chunk.get("eof").and_then(Value::as_bool).unwrap_or(true) {
                break;
            }
        }
        let _ = cdp
            .call(
                None,
                "IO.close",
                json!({ "handle": stream_handle }),
                cfg.action_timeout,
            )
            .await;

        // 3. Persist trace JSON + companion network JSON.
        if let Some(parent) = trace.output_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&trace.output_path, &raw_bytes)
            .await
            .with_context(|| format!("failed to write {}", trace.output_path.display()))?;

        let network_path = trace.output_path.with_extension("network.json");
        let net_json = serde_json::to_vec_pretty(&net_snapshot)?;
        tokio::fs::write(&network_path, &net_json)
            .await
            .with_context(|| format!("failed to write {}", network_path.display()))?;

        // 4. Compute instant perf digest so agents get actionable metrics immediately.
        let elapsed_ms = trace.started_at.elapsed().as_millis();
        let (event_count, long_tasks) = summarize_trace_bytes(&raw_bytes);
        let net_failed = net_snapshot
            .iter()
            .filter(|n| {
                n.get("failedError").is_some_and(|v| !v.is_null())
                    || n.get("status")
                        .and_then(Value::as_u64)
                        .is_some_and(|s| s >= 400)
            })
            .count();
        let size_kb = raw_bytes.len() as f64 / 1024.0;

        let mut resp = ToolResponse::new();
        resp.add_result(format!(
            "Trace recording stopped ({elapsed_ms} ms, {event_count} events, {long_tasks} long task(s) >=50ms, {} network req(s) / {net_failed} error(s), {size_kb:.1} KiB).\n- [Trace JSON]({})\n- [Network Log]({})",
            net_snapshot.len(),
            trace.output_path.display(),
            network_path.display()
        ));
        Ok(resp.to_mcp_result())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_screenshot_categories() {
        let def = resolve_trace_categories(&json!({}));
        assert!(def.iter().any(|c| c == "devtools.timeline"));
        assert!(!def
            .iter()
            .any(|c| c == "disabled-by-default-devtools.screenshot"));

        let with_shots = resolve_trace_categories(&json!({ "screenshots": true }));
        assert!(with_shots
            .iter()
            .any(|c| c == "disabled-by-default-devtools.screenshot"));
    }

    #[test]
    fn summarizes_trace_events_and_long_tasks() {
        let raw = br#"{"traceEvents":[{"name":"RunTask","dur":12000},{"name":"RunTask","dur":75000},{"name":"Layout","dur":3000}]}"#;
        assert_eq!(summarize_trace_bytes(raw), (3, 1));
    }
}
