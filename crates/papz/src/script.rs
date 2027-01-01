//! Sandboxed QuickJS-ng (`rquickjs`) multi-step browser script orchestrator (`browser_run_code`).
//!
//! Security & isolation invariants:
//! - Hard C-level heap cap (`32 MiB`) via `Runtime::set_memory_limit`.
//! - Hard C-level call stack cap (`512 KiB`) via `Runtime::set_max_stack_size`.
//! - Bytecode-level wall-clock interrupt handler (`Runtime::set_interrupt_handler`) killing
//!   `while (true) {}` infinite loops within milliseconds.
//! - Zero host filesystem, network, process, or environment APIs exposed to QuickJS.
//! - Every `page.*` bridge call routes through `BrowserEngine` AND enforces the exact same
//!   `--read-only` tool allowlist and `--allow-domains` navigation allowlist as direct MCP tools.
//! - Host-side `state` mirror survives timeouts/OOM/errors between `browser_run_code` calls.

use crate::config::ResolvedConfig;
#[cfg(feature = "quickjs")]
use crate::config::Viewport;
use crate::context::BrowserContextManager;
#[cfg(feature = "quickjs")]
use crate::engine::{KeyEvent, KeyEventType, MouseEvent, MouseEventType, ScreenshotRequest};
#[cfg(feature = "quickjs")]
use crate::security::{bounded_regex, check_tool_policy, wrap_untrusted_page_error};
#[cfg(feature = "quickjs")]
use crate::snapshot_engine::{
    capture_snapshot_yaml_engine, diff_snapshot_yaml, resolve_actionable_box_engine,
    SnapshotOptions,
};
#[cfg(feature = "quickjs")]
use crate::tools::audit::{run_audit_a11y_json, run_audit_layout_json};
#[cfg(feature = "quickjs")]
use crate::tools::devtools::run_annotate_engine;
#[cfg(feature = "quickjs")]
use crate::tools::evaluate::wrap_js_expression;
#[cfg(feature = "quickjs")]
use crate::tools::keyboard::parse_key_chord;
#[cfg(feature = "quickjs")]
use crate::tools::navigate::navigate_current_tab;
#[cfg(feature = "quickjs")]
use crate::tools::webmcp::{
    call_webmcp_tool, list_webmcp_tools, WEBMCP_CALL_UNTRUSTED_WARNING,
    WEBMCP_LIST_UNTRUSTED_WARNING,
};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "quickjs")]
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::sync::Mutex;

pub const SCRIPT_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const SCRIPT_MAX_STACK_BYTES: usize = 512 * 1024;
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 15_000;
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_SPILLBACK_MAX_BYTES: usize = 8_192;
pub const MIN_SPILLBACK_MAX_BYTES: usize = 512;
pub const MAX_SPILLBACK_MAX_BYTES: usize = 65_536;
pub const DEFAULT_SPILLBACK_MAX_LINES: usize = 2_000;
pub const MIN_SPILLBACK_MAX_LINES: usize = 20;
pub const MAX_SPILLBACK_MAX_LINES: usize = 2_000;
const SPILL_WRITE_CHUNK_BYTES: usize = 8_192;
const MAX_RETAINED_SPILL_FILES: usize = 50;
#[cfg(feature = "quickjs")]
const MAX_CONSOLE_LINES: usize = 200;
#[cfg(feature = "quickjs")]
const MAX_CONSOLE_BYTES: usize = 65_536;
#[cfg(feature = "quickjs")]
const MAX_STATE_JSON_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScriptRunOptions {
    pub code: String,
    pub timeout_ms: u64,
    pub reset_state: bool,
}

#[derive(Debug, Clone)]
pub struct ScriptRunOutcome {
    pub value: Value,
    pub logs: Vec<String>,
    pub state_keys: Vec<String>,
    pub duration_ms: u64,
}

/// Tail-truncated UTF-8 slice preserving the newest lines/bytes and exact line-offset metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailSlice {
    pub text: String,
    pub total_bytes: usize,
    pub total_lines: usize,
    pub first_line: usize,
    pub partial_line: bool,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillbackStatus {
    Saved { path: String },
    NotSaved { reason: String },
}

/// Structured spillback descriptor emitted when `browser_run_code` exceeds byte or line caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillbackMetadata {
    pub status: SpillbackStatus,
    pub total_bytes: usize,
    pub total_lines: usize,
    pub first_line: usize,
    pub partial_line: bool,
}

impl SpillbackMetadata {
    #[must_use]
    pub fn to_json(&self) -> Value {
        match &self.status {
            SpillbackStatus::Saved { path } => json!({
                "status": "saved",
                "path": path,
                "totalBytes": self.total_bytes,
                "totalLines": self.total_lines,
                "firstLine": self.first_line,
                "partialLine": self.partial_line,
            }),
            SpillbackStatus::NotSaved { reason } => json!({
                "status": "not-saved",
                "reason": reason,
                "totalBytes": self.total_bytes,
                "totalLines": self.total_lines,
                "firstLine": self.first_line,
                "partialLine": self.partial_line,
            }),
        }
    }
}

/// Tail-truncate `input` to at most `max_lines` trailing lines and `max_bytes` trailing UTF-8 bytes.
/// Keeps the end of the output (never cuts mid-UTF-8 codepoint) and marks `partial_line = true`
/// only when the final retained line itself exceeds `max_bytes`.
#[must_use]
pub fn tail_truncate_utf8(input: &str, max_bytes: usize, max_lines: usize) -> TailSlice {
    let total_bytes = input.len();
    let total_lines = if input.is_empty() {
        0
    } else {
        input.bytes().filter(|&b| b == b'\n').count() + 1
    };

    if total_bytes <= max_bytes && total_lines <= max_lines {
        return TailSlice {
            text: input.to_string(),
            total_bytes,
            total_lines,
            first_line: usize::from(total_lines > 0),
            partial_line: false,
            truncated: false,
        };
    }

    let bytes = input.as_bytes();
    // 1. Locate byte offset of the last `max_lines` lines.
    let line_start = if max_lines == 0 {
        total_bytes
    } else if total_lines <= max_lines {
        0
    } else {
        let mut seen_newlines = 0usize;
        let mut pos = total_bytes;
        while pos > 0 {
            pos -= 1;
            if bytes[pos] == b'\n' {
                seen_newlines += 1;
                if seen_newlines == max_lines {
                    pos += 1;
                    break;
                }
            }
        }
        pos
    };

    // 2. Enforce `max_bytes` cap from the tail without splitting a UTF-8 codepoint.
    let (actual_start, partial_line) = if total_bytes.saturating_sub(line_start) <= max_bytes {
        (line_start, false)
    } else {
        let mut byte_start = total_bytes.saturating_sub(max_bytes);
        while byte_start < total_bytes && !input.is_char_boundary(byte_start) {
            byte_start += 1;
        }
        let at_line_boundary = byte_start == 0 || bytes[byte_start - 1] == b'\n';
        if at_line_boundary {
            (byte_start, false)
        } else if let Some(rel_nl) = input[byte_start..].find('\n') {
            let next_line = byte_start + rel_nl + 1;
            if next_line < total_bytes {
                (next_line, false)
            } else {
                // Only a single trailing newline remained; keep the partial final line itself.
                (byte_start, true)
            }
        } else {
            (byte_start, true)
        }
    };

    let first_line = 1 + bytes[..actual_start]
        .iter()
        .filter(|&&b| b == b'\n')
        .count();

    TailSlice {
        text: input[actual_start..].to_string(),
        total_bytes,
        total_lines,
        first_line,
        partial_line,
        truncated: true,
    }
}

/// Stream full output bytes in bounded chunks to a sandboxed spill file in `output_dir`,
/// pruning older `script-output-*.json` spill files beyond the newest 50.
pub async fn stream_spill_output(cfg: &ResolvedConfig, content: &[u8]) -> SpillbackStatus {
    let spill_path = match BrowserContextManager::resolve_output_path(
        cfg,
        None,
        "script-output",
        "json",
    ) {
        Ok(p) => p,
        Err(e) => {
            return SpillbackStatus::NotSaved {
                reason: format!("failed to resolve spillback path: {e}"),
            };
        }
    };

    if let Some(parent) = spill_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            return SpillbackStatus::NotSaved {
                reason: format!("failed to create spillback dir: {e}"),
            };
        }
    }

    let file = match tokio::fs::File::create(&spill_path).await {
        Ok(f) => f,
        Err(e) => {
            return SpillbackStatus::NotSaved {
                reason: format!("failed to create spillback file: {e}"),
            };
        }
    };
    let mut writer = BufWriter::with_capacity(SPILL_WRITE_CHUNK_BYTES, file);
    for chunk in content.chunks(SPILL_WRITE_CHUNK_BYTES) {
        if let Err(e) = writer.write_all(chunk).await {
            return SpillbackStatus::NotSaved {
                reason: format!("failed to stream spillback bytes: {e}"),
            };
        }
    }
    if let Err(e) = writer.flush().await {
        return SpillbackStatus::NotSaved {
            reason: format!("failed to flush spillback file: {e}"),
        };
    }

    if let Some(parent) = spill_path.parent() {
        prune_old_spill_files(parent, MAX_RETAINED_SPILL_FILES).await;
    }

    SpillbackStatus::Saved {
        path: spill_path.display().to_string(),
    }
}

async fn prune_old_spill_files(dir: &Path, keep_newest: usize) {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with("script-output-") && name_str.ends_with(".json")) {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            if meta.is_file() {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                files.push((mtime, entry.path()));
            }
        }
    }
    if files.len() <= keep_newest {
        return;
    }
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (_, old_path) in files.into_iter().skip(keep_newest) {
        let _ = tokio::fs::remove_file(old_path).await;
    }
}

/// Format script output inline if within `(max_bytes, max_lines)`, otherwise stream the full
/// byte-for-byte payload to a spill file and return tail-truncated JSON with structured metadata.
pub async fn format_or_spill_script_output(
    cfg: &ResolvedConfig,
    outcome: &ScriptRunOutcome,
    max_bytes: usize,
    max_lines: usize,
) -> Result<String> {
    let payload = json!({
        "result": outcome.value,
        "logs": outcome.logs,
        "stateKeys": outcome.state_keys,
        "durationMs": outcome.duration_ms
    });
    let full_json = serde_json::to_string_pretty(&payload)?;
    let full_lines = if full_json.is_empty() {
        0
    } else {
        full_json.bytes().filter(|&b| b == b'\n').count() + 1
    };

    if full_json.len() <= max_bytes && full_lines <= max_lines {
        return Ok(full_json);
    }

    let status = stream_spill_output(cfg, full_json.as_bytes()).await;
    // Reserve headroom for the structured JSON envelope so total returned text fits near `max_bytes`.
    let tail_budget = max_bytes.saturating_sub(512).max(128);
    let tail = tail_truncate_utf8(&full_json, tail_budget, max_lines);
    let spill_meta = SpillbackMetadata {
        status: status.clone(),
        total_bytes: tail.total_bytes,
        total_lines: tail.total_lines,
        first_line: tail.first_line,
        partial_line: tail.partial_line,
    };

    let (status_str, saved_path, reason) = match status {
        SpillbackStatus::Saved { path } => ("saved", Some(path), None),
        SpillbackStatus::NotSaved { reason } => ("not-saved", None, Some(reason)),
    };

    let mut capped = serde_json::Map::new();
    capped.insert("truncated".to_string(), Value::Bool(true));
    capped.insert("status".to_string(), Value::String(status_str.to_string()));
    if let Some(ref p) = saved_path {
        capped.insert("path".to_string(), Value::String(p.clone()));
    }
    if let Some(ref r) = reason {
        capped.insert("reason".to_string(), Value::String(r.clone()));
    }
    capped.insert(
        "fullOutputPath".to_string(),
        saved_path.map_or(Value::Null, Value::String),
    );
    capped.insert("totalBytes".to_string(), json!(tail.total_bytes));
    capped.insert("totalLines".to_string(), json!(tail.total_lines));
    capped.insert("firstLine".to_string(), json!(tail.first_line));
    capped.insert("partialLine".to_string(), json!(tail.partial_line));
    capped.insert("maxBytes".to_string(), json!(max_bytes));
    capped.insert("maxLines".to_string(), json!(max_lines));
    capped.insert("spillback".to_string(), spill_meta.to_json());
    capped.insert("stateKeys".to_string(), json!(outcome.state_keys));
    capped.insert("durationMs".to_string(), json!(outcome.duration_ms));
    capped.insert("tail".to_string(), Value::String(tail.text));
    capped.insert(
        "hint".to_string(),
        Value::String(
            "Filter or summarize inside browser_run_code before returning, raise maxBytes/maxLines, or inspect path."
                .to_string(),
        ),
    );

    Ok(serde_json::to_string_pretty(&Value::Object(capped))?)
}

#[cfg(feature = "quickjs")]
struct HostCall {
    op: String,
    args: Value,
    reply: std::sync::mpsc::SyncSender<Result<Value>>,
}

/// Execute user-supplied ES2023 JavaScript inside a hard-bounded QuickJS-ng sandbox with
/// an async `page.*` bridge routed through `BrowserEngine` + active security policies.
#[cfg(feature = "quickjs")]
pub async fn run_sandboxed_script(
    ctx: Arc<Mutex<BrowserContextManager>>,
    opts: ScriptRunOptions,
) -> Result<ScriptRunOutcome> {
    let started = Instant::now();
    let timeout_ms = opts.timeout_ms.clamp(100, MAX_SCRIPT_TIMEOUT_MS);
    let timeout = Duration::from_millis(timeout_ms);
    let deadline = started + timeout;

    let state_arc = { ctx.lock().await.script_state.clone() };
    let initial_state_json = {
        let mut st = state_arc.lock().await;
        if opts.reset_state {
            *st = json!({});
        }
        serde_json::to_string(&*st).unwrap_or_else(|_| "{}".to_string())
    };

    let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<HostCall>(16);
    let logs_buf: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let logs_bytes: Arc<std::sync::Mutex<usize>> = Arc::new(std::sync::Mutex::new(0));
    let checkpoint_json: Arc<std::sync::Mutex<Option<String>>> =
        Arc::new(std::sync::Mutex::new(None));

    let logs_c = Arc::clone(&logs_buf);
    let bytes_c = Arc::clone(&logs_bytes);
    let checkpoint_c = Arc::clone(&checkpoint_json);
    let user_code = opts.code;

    // 1. Spawn QuickJS runtime on a dedicated blocking OS thread (deadlock-free on current_thread Tokio).
    let js_task = tokio::task::spawn_blocking(move || -> Result<Value> {
        use rquickjs::{Context, Function, Runtime};

        let rt = Runtime::new().map_err(|e| anyhow!("QuickJS Runtime::new failed: {e}"))?;
        rt.set_memory_limit(SCRIPT_MEMORY_LIMIT_BYTES);
        rt.set_max_stack_size(SCRIPT_MAX_STACK_BYTES);
        rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));

        let js_ctx =
            Context::full(&rt).map_err(|e| anyhow!("QuickJS Context::full failed: {e}"))?;

        let eval_res: Result<()> =
            js_ctx.with(|qctx| {
                let globals = qctx.globals();

                // Expose bounded console logger.
                let logs_fn = Arc::clone(&logs_c);
                let bytes_fn = Arc::clone(&bytes_c);
                globals
                    .set(
                        "__cdp_log",
                        Function::new(qctx.clone(), move |level: String, text: String| {
                            let Ok(mut lines) = logs_fn.lock() else {
                                return;
                            };
                            let Ok(mut used) = bytes_fn.lock() else {
                                return;
                            };
                            if lines.len() >= MAX_CONSOLE_LINES || *used >= MAX_CONSOLE_BYTES {
                                return;
                            }
                            let entry = format!("[{level}] {text}");
                            *used = used.saturating_add(entry.len());
                            lines.push(entry);
                        })
                        .map_err(|e| anyhow!("bind __cdp_log failed: {e}"))?,
                    )
                    .map_err(|e| anyhow!("set __cdp_log failed: {e}"))?;

                // Expose host-side state checkpoint mirror (survives OOM / timeout / thrown errors).
                let cp_fn = Arc::clone(&checkpoint_c);
                globals
                    .set(
                        "__cdp_save_state",
                        Function::new(qctx.clone(), move |json_str: String| {
                            if json_str.len() <= MAX_STATE_JSON_BYTES {
                                if let Ok(mut guard) = cp_fn.lock() {
                                    *guard = Some(json_str);
                                }
                            }
                        })
                        .map_err(|e| anyhow!("bind __cdp_save_state failed: {e}"))?,
                    )
                    .map_err(|e| anyhow!("set __cdp_save_state failed: {e}"))?;

                // Expose single synchronous bridge function pumped asynchronously by Tokio.
                let tx_fn = req_tx.clone();
                globals
                .set(
                    "__cdp_call",
                    Function::new(qctx.clone(), move |op: String, args_json: String| -> String {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return json!({"ok": false, "error": "Script execution timed out"})
                                .to_string();
                        }
                        let args: Value =
                            serde_json::from_str(&args_json).unwrap_or_else(|_| json!({}));
                        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                        if tx_fn
                            .blocking_send(HostCall {
                                op,
                                args,
                                reply: reply_tx,
                            })
                            .is_err()
                        {
                            return json!({"ok": false, "error": "Host bridge closed"}).to_string();
                        }
                        match reply_rx.recv_timeout(remaining) {
                            Ok(Ok(val)) => json!({"ok": true, "value": val}).to_string(),
                            Ok(Err(e)) => json!({"ok": false, "error": e.to_string()}).to_string(),
                            Err(_) => {
                                json!({"ok": false, "error": "Host bridge call timed out"})
                                    .to_string()
                            }
                        }
                    })
                    .map_err(|e| anyhow!("bind __cdp_call failed: {e}"))?,
                )
                .map_err(|e| anyhow!("set __cdp_call failed: {e}"))?;

                globals
                    .set("__cdp_initial_state_json", initial_state_json)
                    .map_err(|e| anyhow!("set __cdp_initial_state_json failed: {e}"))?;

                // Build ergonomic ES2023 sandbox prelude + async user wrapper.
                let wrapped = build_sandbox_script(&user_code);
                let run_result: std::result::Result<(), rquickjs::Error> =
                    qctx.eval(wrapped.as_bytes());
                if let Err(err) = run_result {
                    if Instant::now() >= deadline {
                        return Err(anyhow!(
                            "Script exceeded timeout ({timeout_ms}ms) and was interrupted"
                        ));
                    }
                    let detail = qctx.catch();
                    return Err(anyhow!("QuickJS error: {err} ({detail:?})"));
                }

                // 2. Drain QuickJS microtask queue (async/await promises) until settled or timed out.
                if let Err(job_err) = qctx.drain_jobs() {
                    if Instant::now() >= deadline {
                        return Err(anyhow!(
                            "Script exceeded timeout ({timeout_ms}ms) and was interrupted"
                        ));
                    }
                    return Err(anyhow!("QuickJS async job error: {job_err:?}"));
                }
                Ok(())
            });

        // Drop channel sender once evaluation + pending jobs finish so host pump exits cleanly.
        let result = match eval_res {
            Err(e) => Err(e),
            Ok(()) => {
                if Instant::now() >= deadline {
                    return Err(anyhow!(
                        "Script exceeded timeout ({timeout_ms}ms) and was interrupted"
                    ));
                }

                // 3. Extract final JSON result or caught JS exception string.
                js_ctx.with(|qctx| {
                    let globals = qctx.globals();
                    if let Ok(Some(err_str)) = globals.get::<_, Option<String>>("__cdp_err") {
                        return Err(anyhow!("Script threw error: {err_str}"));
                    }
                    let out_json: String = globals
                        .get::<_, Option<String>>("__cdp_out_json")
                        .unwrap_or(None)
                        .unwrap_or_else(|| "null".to_string());
                    let parsed: Value =
                        serde_json::from_str(&out_json).unwrap_or(Value::String(out_json));
                    Ok(parsed)
                })
            }
        };

        drop(req_tx);
        result
    });

    // 4. Async host bridge pump: executes browser ops on the Tokio runtime with full security checks.
    while let Some(call) = req_rx.recv().await {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let outcome = if remaining.is_zero() {
            Err(anyhow!("Script timed out before host call '{}'", call.op))
        } else {
            match tokio::time::timeout(remaining, dispatch_script_op(&ctx, &call.op, call.args))
                .await
            {
                Ok(res) => res,
                Err(_) => Err(anyhow!("Host call '{}' timed out", call.op)),
            }
        };
        let _ = call.reply.send(outcome);
    }

    let js_outcome = js_task
        .await
        .map_err(|e| anyhow!("QuickJS worker panicked: {e}"))?;

    // 5. Always commit the latest host-side state checkpoint even if the script timed out/errored.
    let state_keys = {
        let maybe_cp = checkpoint_json.lock().ok().and_then(|mut g| g.take());
        let mut st = state_arc.lock().await;
        if let Some(raw_state) = maybe_cp {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw_state) {
                if parsed.is_object() {
                    *st = parsed;
                }
            }
        }
        st.as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    };

    let logs = logs_buf.lock().map(|g| g.clone()).unwrap_or_default();

    let value = js_outcome?;
    Ok(ScriptRunOutcome {
        value,
        logs,
        state_keys,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(not(feature = "quickjs"))]
pub async fn run_sandboxed_script(
    _ctx: Arc<Mutex<BrowserContextManager>>,
    _opts: ScriptRunOptions,
) -> Result<ScriptRunOutcome> {
    Err(anyhow!(
        "browser_run_code requires the 'quickjs' Cargo feature (enabled by default on native builds)"
    ))
}

#[cfg(feature = "quickjs")]
fn build_sandbox_script(user_code: &str) -> String {
    format!(
        r#"
(function() {{
  try {{
    globalThis.state = JSON.parse(globalThis.__cdp_initial_state_json || "{{}}");
    if (!globalThis.state || typeof globalThis.state !== "object" || Array.isArray(globalThis.state)) {{
      globalThis.state = {{}};
    }}
  }} catch (_) {{
    globalThis.state = {{}};
  }}

  function __cdp_checkpoint() {{
    try {{
      const s = JSON.stringify(globalThis.state || {{}});
      if (typeof s === "string") __cdp_save_state(s);
    }} catch (_) {{}}
  }}

  function __fmt(args) {{
    return args.map((a) => {{
      if (typeof a === "string") return a;
      try {{ return JSON.stringify(a); }} catch (_) {{ return String(a); }}
    }}).join(" ");
  }}

  globalThis.console = Object.freeze({{
    log: (...a) => __cdp_log("log", __fmt(a)),
    info: (...a) => __cdp_log("info", __fmt(a)),
    warn: (...a) => __cdp_log("warn", __fmt(a)),
    error: (...a) => __cdp_log("error", __fmt(a)),
  }});

  function __host(op, args) {{
    __cdp_checkpoint();
    const raw = __cdp_call(op, JSON.stringify(args || {{}}));
    const parsed = JSON.parse(raw);
    if (!parsed.ok) {{
      throw new Error(parsed.error || ("Host call failed: " + op));
    }}
    return parsed.value;
  }}

  globalThis.page = Object.freeze({{
    goto: async (url) => __host("goto", {{ url: String(url) }}),
    snapshot: async (opts) => __host("snapshot", opts || {{}}),
    snapshotDiff: async (opts) => __host("snapshotDiff", opts || {{}}),
    queryAx: async (filter) => __host("queryAx", filter || {{}}),
    state: async () => __host("state", {{}}),
    paintDamageSince: async (seq, opts) => __host("paintDamageSince", Object.assign({{ seq: Number(seq || 0) }}, opts || {{}})),
    title: async () => __host("title", {{}}),
    url: async () => __host("url", {{}}),
    text: async (selector) => __host("text", selector ? {{ selector: String(selector) }} : {{}}),
    eval: async (expression) => __host("eval", {{ expression: typeof expression === "function" ? expression.toString() : String(expression) }}),
    click: async (ref) => __host("click", {{ ref: String(ref) }}),
    fill: async (ref, value) => __host("fill", {{ ref: String(ref), value: String(value) }}),
    pressKey: async (key) => __host("pressKey", {{ key: String(key) }}),
    selectOption: async (ref, values) => __host("selectOption", {{ ref: String(ref), values: Array.isArray(values) ? values.map(String) : [String(values)] }}),
    scroll: async (deltaX, deltaY) => __host("scroll", {{ deltaX: Number(deltaX || 0), deltaY: Number(deltaY || 0) }}),
    wait: async (ms) => __host("wait", {{ ms: Number(ms || 0) }}),
    waitFor: async (opts) => __host("waitFor", typeof opts === "string" ? {{ text: opts }} : (opts || {{}})),
    resize: async (width, height) => __host("resize", {{ width: Number(width), height: Number(height) }}),
    auditA11y: async (opts) => __host("auditA11y", opts || {{}}),
    auditLayout: async (opts) => __host("auditLayout", opts || {{}}),
    screenshot: async (opts) => __host("screenshot", opts || {{}}),
    annotate: async (opts) => __host("annotate", opts || {{}}),
    tabs: async (action, opts) => __host("tabs", Object.assign({{ action: String(action || "list") }}, opts || {{}})),
    consoleMessages: async (opts) => __host("consoleMessages", opts || {{}}),
    networkRequests: async (opts) => __host("networkRequests", opts || {{}}),
    cookies: async (domain) => __host("cookies", domain ? {{ domain: String(domain) }} : {{}}),
    webmcp: Object.freeze({{
      list: async () => __host("webmcp.list", {{}}),
      call: async (name, params, frame) => __host(
        "webmcp.call",
        frame ? {{ name: String(name), params: params || {{}}, frame: String(frame) }} : {{ name: String(name), params: params || {{}} }}
      ),
    }}),
    close: async () => __host("close", {{}}),
  }});

  globalThis.__cdp_err = null;
  globalThis.__cdp_out_json = "null";

  (async () => {{
    try {{
      const __val = await (async () => {{
{user_code}
      }})();
      __cdp_checkpoint();
      globalThis.__cdp_out_json = __val === undefined ? "null" : JSON.stringify(__val);
    }} catch (err) {{
      __cdp_checkpoint();
      globalThis.__cdp_err = (err && err.message) ? String(err.message) : String(err);
    }}
  }})();
}})();
"#
    )
}

#[cfg(feature = "quickjs")]
async fn dispatch_script_op(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    op: &str,
    args: Value,
) -> Result<Value> {
    let cfg_snapshot = { ctx.lock().await.config.clone() };

    match op {
        "goto" => {
            check_tool_policy(&cfg_snapshot, "browser_navigate")?;
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.goto requires a url string"))?;
            if let Some(err_msg) = navigate_current_tab(url, ctx).await? {
                return Err(anyhow!("{err_msg}"));
            }
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let meta = engine.get_tab_metadata(&sid, cfg.action_timeout).await?;
            Ok(json!({ "url": meta.url, "title": meta.title }))
        }
        "snapshot" | "snapshotDiff" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let mut snap_opts = SnapshotOptions::default();
            if let Some(max_depth) = args.get("maxDepth").and_then(Value::as_u64) {
                snap_opts.max_depth = Some((max_depth as usize).clamp(1, 64));
            }
            let full_yaml =
                capture_snapshot_yaml_engine(engine.as_ref(), &sid, &snap_opts, cfg.action_timeout)
                    .await?;
            let prev =
                BrowserContextManager::swap_last_snapshot_shared(ctx, full_yaml.clone()).await;
            let mut yaml = if op == "snapshotDiff" {
                match prev {
                    Some(ref p) => diff_snapshot_yaml(p, &full_yaml),
                    None => full_yaml,
                }
            } else {
                full_yaml
            };
            if let Some(max_lines) = args.get("maxLines").and_then(Value::as_u64) {
                let limit = (max_lines as usize).clamp(20, 5000);
                yaml = yaml.lines().take(limit).collect::<Vec<_>>().join("\n");
            }
            Ok(Value::String(yaml))
        }
        "title" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let meta = engine.get_tab_metadata(&sid, cfg.action_timeout).await?;
            Ok(Value::String(meta.title))
        }
        "queryAx" => {
            check_tool_policy(&cfg_snapshot, "browser_query_ax")?;
            let filter = crate::tools::ax_query::parse_ax_query_filter(&args)?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            engine.query_ax(&sid, &filter, cfg.action_timeout).await
        }
        "state" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            engine.page_state(&sid, cfg.action_timeout).await
        }
        "paintDamageSince" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let since_seq = args.get("seq").and_then(Value::as_u64).unwrap_or(0);
            let exclude_node_id = args
                .get("excludeNodeId")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            engine
                .paint_damage_since(&sid, since_seq, exclude_node_id, cfg.action_timeout)
                .await
        }
        "webmcp.list" => {
            check_tool_policy(&cfg_snapshot, "browser_webmcp_list")?;
            let tools = list_webmcp_tools(ctx).await?;
            Ok(json!({
                "untrusted": true,
                "warning": WEBMCP_LIST_UNTRUSTED_WARNING,
                "tools": tools
            }))
        }
        "webmcp.call" => {
            check_tool_policy(&cfg_snapshot, "browser_webmcp_call")?;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.webmcp.call requires a tool name string"))?;
            let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
            let frame = args.get("frame").and_then(Value::as_str);
            let outcome = call_webmcp_tool(ctx, name, params, frame).await?;
            Ok(json!({
                "name": outcome.name,
                "frameUrl": outcome.frame_url,
                "untrusted": true,
                "warning": WEBMCP_CALL_UNTRUSTED_WARNING,
                "isError": outcome.is_error,
                "output": outcome.output
            }))
        }
        "url" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let meta = engine.get_tab_metadata(&sid, cfg.action_timeout).await?;
            Ok(Value::String(meta.url))
        }
        "text" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let sel = args.get("selector").and_then(Value::as_str);
            let expr = match sel {
                Some(s) => {
                    let s_json = serde_json::to_string(s)?;
                    format!(
                        "(() => {{ const el = document.querySelector({s_json}); return el ? (el.innerText || el.textContent || '') : ''; }})()"
                    )
                }
                None => "(() => (document.body ? (document.body.innerText || document.body.textContent || '') : ''))()".to_string(),
            };
            let out = engine
                .evaluate(&sid, &expr, false, cfg.action_timeout)
                .await?;
            if let Some(exc) = out.exception {
                return Err(anyhow!("{}", wrap_untrusted_page_error("page.text", &exc)));
            }
            Ok(out.value.unwrap_or(Value::Null))
        }
        "eval" => {
            check_tool_policy(&cfg_snapshot, "browser_evaluate")?;
            let expr = args
                .get("expression")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.eval requires an expression or function"))?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let wrapped = wrap_js_expression(expr, None)?;
            let out = engine
                .evaluate(&sid, &wrapped, true, cfg.action_timeout)
                .await?;
            if let Some(exc) = out.exception {
                return Err(anyhow!("{}", wrap_untrusted_page_error("page.eval", &exc)));
            }
            Ok(out.value.unwrap_or(Value::Null))
        }
        "click" => {
            check_tool_policy(&cfg_snapshot, "browser_click")?;
            let ref_id = args
                .get("ref")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.click requires an ARIA ref (e.g. 'e3')"))?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let box_info = resolve_actionable_box_engine(
                engine.as_ref(),
                &sid,
                ref_id,
                true,
                cfg.action_timeout,
            )
            .await?;
            let (cx, cy) = box_info.center();
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Moved,
                        x: cx,
                        y: cy,
                        button: None,
                        buttons: None,
                        click_count: None,
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Pressed,
                        x: cx,
                        y: cy,
                        button: Some("left".to_string()),
                        buttons: Some(1),
                        click_count: Some(1),
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Released,
                        x: cx,
                        y: cy,
                        button: Some("left".to_string()),
                        buttons: Some(0),
                        click_count: Some(1),
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    cfg.action_timeout,
                )
                .await?;
            Ok(json!({ "clicked": ref_id, "x": cx, "y": cy }))
        }
        "fill" => {
            check_tool_policy(&cfg_snapshot, "browser_type")?;
            let ref_id = args
                .get("ref")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.fill requires an ARIA ref"))?;
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.fill requires a value string"))?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let box_info = resolve_actionable_box_engine(
                engine.as_ref(),
                &sid,
                ref_id,
                true,
                cfg.action_timeout,
            )
            .await?;
            let (cx, cy) = box_info.center();
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Pressed,
                        x: cx,
                        y: cy,
                        button: Some("left".to_string()),
                        buttons: Some(1),
                        click_count: Some(1),
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Released,
                        x: cx,
                        y: cy,
                        button: Some("left".to_string()),
                        buttons: Some(0),
                        click_count: Some(1),
                        modifiers: 0,
                        delta_x: None,
                        delta_y: None,
                    },
                    cfg.action_timeout,
                )
                .await?;
            // Select existing text and replace via insert_text.
            let select_mod = if cfg!(target_os = "macos") { 4 } else { 2 };
            engine
                .dispatch_key(
                    &sid,
                    KeyEvent {
                        kind: KeyEventType::KeyDown,
                        key: "a".to_string(),
                        code: "KeyA".to_string(),
                        text: None,
                        windows_vk: 65,
                        modifiers: select_mod,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine
                .dispatch_key(
                    &sid,
                    KeyEvent {
                        kind: KeyEventType::KeyUp,
                        key: "a".to_string(),
                        code: "KeyA".to_string(),
                        text: None,
                        windows_vk: 65,
                        modifiers: select_mod,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine.insert_text(&sid, value, cfg.action_timeout).await?;
            Ok(json!({ "filled": ref_id }))
        }
        "scroll" => {
            check_tool_policy(&cfg_snapshot, "browser_mouse_wheel")?;
            let dx = args.get("deltaX").and_then(Value::as_f64).unwrap_or(0.0);
            let dy = args.get("deltaY").and_then(Value::as_f64).unwrap_or(0.0);
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let (mx, my) = BrowserContextManager::mouse_pos_shared(ctx).await;
            engine
                .dispatch_mouse(
                    &sid,
                    MouseEvent {
                        kind: MouseEventType::Wheel,
                        x: mx,
                        y: my,
                        button: None,
                        buttons: None,
                        click_count: None,
                        modifiers: 0,
                        delta_x: Some(dx),
                        delta_y: Some(dy),
                    },
                    cfg.action_timeout,
                )
                .await?;
            Ok(json!({ "deltaX": dx, "deltaY": dy }))
        }
        "wait" => {
            let ms = args
                .get("ms")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(10_000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(json!({ "waitedMs": ms }))
        }
        "screenshot" => {
            check_tool_policy(&cfg_snapshot, "browser_take_screenshot")?;
            let full_page = args
                .get("fullPage")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let png = engine
                .capture_screenshot(
                    &sid,
                    ScreenshotRequest {
                        format: "png".to_string(),
                        quality: None,
                        full_page,
                        clip: None,
                        omit_background: false,
                    },
                    cfg.action_timeout,
                )
                .await?;
            let path =
                BrowserContextManager::resolve_output_path(&cfg, None, "script-shot", "png")?;
            if let Some(parent) = path.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(&path, &png).await?;
            Ok(json!({
                "path": path.display().to_string(),
                "bytes": png.len()
            }))
        }
        "cookies" => {
            check_tool_policy(&cfg_snapshot, "browser_cookie_list")?;
            let domain_filter = args
                .get("domain")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let cookies = engine.get_cookies(&sid, cfg.action_timeout).await?;
            let filtered: Vec<Value> = cookies
                .into_iter()
                .filter(|c| match &domain_filter {
                    None => true,
                    Some(dom) => c.get("domain").and_then(Value::as_str).is_some_and(|d| {
                        d.trim_start_matches('.')
                            .to_ascii_lowercase()
                            .ends_with(dom)
                    }),
                })
                .collect();
            Ok(Value::Array(filtered))
        }
        "auditA11y" => {
            check_tool_policy(&cfg_snapshot, "browser_audit_a11y")?;
            let contrast = args
                .get("contrast")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let max_issues = args.get("maxIssues").and_then(Value::as_u64).unwrap_or(30);
            run_audit_a11y_json(ctx, contrast, max_issues).await
        }
        "auditLayout" => {
            check_tool_policy(&cfg_snapshot, "browser_audit_layout")?;
            let min_tap = args.get("minTapPx").and_then(Value::as_u64);
            run_audit_layout_json(ctx, min_tap).await
        }
        "annotate" => {
            check_tool_policy(&cfg_snapshot, "browser_annotate")?;
            let custom = args.get("annotations").and_then(Value::as_array).cloned();
            let max_marks = args.get("maxMarks").and_then(Value::as_u64).unwrap_or(50);
            let keep_overlays = args
                .get("keepOverlays")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let filename = args.get("filename").and_then(Value::as_str);
            let out = run_annotate_engine(ctx, custom, max_marks, keep_overlays, filename).await?;
            Ok(json!({
                "path": out.path.display().to_string(),
                "vw": out.vw,
                "vh": out.vh,
                "marksCount": out.marks.len(),
                "marks": out.marks,
            }))
        }
        "waitFor" => {
            check_tool_policy(&cfg_snapshot, "browser_wait_for")?;
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let text_gone = args
                .get("textGone")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if text.is_none() && text_gone.is_none() {
                return Err(anyhow!("page.waitFor requires `text` or `textGone`"));
            }
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let wait_ms = args
                .get("timeoutMs")
                .and_then(Value::as_u64)
                .unwrap_or(cfg.action_timeout.as_millis() as u64)
                .clamp(50, 30_000);
            let started = Instant::now();
            let deadline = started + Duration::from_millis(wait_ms);
            let check_visible = |needle: &str| -> Result<String> {
                let lit = serde_json::to_string(needle)?;
                Ok(format!(
                    "(() => {{ \
                        const needle = {lit}; \
                        const checkRoot = (root) => {{ \
                            if (!root) return false; \
                            const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); \
                            let n; \
                            while ((n = w.nextNode())) {{ \
                                if (!n.nodeValue || !n.nodeValue.includes(needle)) continue; \
                                const el = n.parentElement; \
                                if (!el) continue; \
                                const tag = el.tagName.toLowerCase(); \
                                if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template') continue; \
                                const cs = getComputedStyle(el); \
                                if (cs.display === 'none' || cs.visibility === 'hidden') continue; \
                                const r = el.getBoundingClientRect(); \
                                if (r.width > 0 || r.height > 0) return true; \
                            }} \
                            for (const el of root.querySelectorAll('*')) {{ \
                                if (el.shadowRoot && checkRoot(el.shadowRoot)) return true; \
                            }} \
                            return false; \
                        }}; \
                        return checkRoot(document.body || document.documentElement); \
                    }})()"
                ))
            };
            loop {
                if let Some(needle) = text {
                    let expr = check_visible(needle)?;
                    let eval = engine
                        .evaluate(
                            &sid,
                            &expr,
                            false,
                            Duration::from_secs(5).min(cfg.action_timeout),
                        )
                        .await?;
                    if eval.value.and_then(|v| v.as_bool()) == Some(true) {
                        return Ok(json!({
                            "matched": needle,
                            "elapsedMs": started.elapsed().as_millis() as u64
                        }));
                    }
                }
                if let Some(needle) = text_gone {
                    let expr = check_visible(needle)?;
                    let eval = engine
                        .evaluate(
                            &sid,
                            &expr,
                            false,
                            Duration::from_secs(5).min(cfg.action_timeout),
                        )
                        .await?;
                    if eval.value.and_then(|v| v.as_bool()) != Some(true) {
                        return Ok(json!({
                            "matchedGone": needle,
                            "elapsedMs": started.elapsed().as_millis() as u64
                        }));
                    }
                }
                if Instant::now() >= deadline {
                    return Err(anyhow!("page.waitFor timed out after {wait_ms}ms"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        "pressKey" => {
            check_tool_policy(&cfg_snapshot, "browser_press_key")?;
            let key_str = args
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.pressKey requires a key string"))?;
            let spec = parse_key_chord(key_str)?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            engine
                .dispatch_key(
                    &sid,
                    KeyEvent {
                        kind: KeyEventType::KeyDown,
                        key: spec.key.clone(),
                        code: spec.code.clone(),
                        text: spec.text.clone(),
                        windows_vk: spec.windows_vk,
                        modifiers: spec.modifiers,
                    },
                    cfg.action_timeout,
                )
                .await?;
            engine
                .dispatch_key(
                    &sid,
                    KeyEvent {
                        kind: KeyEventType::KeyUp,
                        key: spec.key,
                        code: spec.code,
                        text: None,
                        windows_vk: spec.windows_vk,
                        modifiers: spec.modifiers,
                    },
                    cfg.action_timeout,
                )
                .await?;
            Ok(json!({ "key": key_str }))
        }
        "selectOption" => {
            check_tool_policy(&cfg_snapshot, "browser_select_option")?;
            let target = args
                .get("ref")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("page.selectOption requires an ARIA ref or selector"))?;
            let values: Vec<String> = args
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            if values.is_empty() {
                return Err(anyhow!("page.selectOption requires at least one value"));
            }
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let _ = resolve_actionable_box_engine(
                engine.as_ref(),
                &sid,
                target,
                true,
                cfg.action_timeout,
            )
            .await?;
            let target_lit = serde_json::to_string(target)?;
            let vals_lit = serde_json::to_string(&values)?;
            let expr = format!(
                "(() => {{ \
                    const t = {target_lit}; \
                    const wanted = new Set({vals_lit}); \
                    const refs = window.__cdpMcpRefs; \
                    const el = (refs && refs.get(t)) || (() => {{ try {{ return document.querySelector(t); }} catch (_) {{ return null; }} }})(); \
                    if (!el || !el.isConnected) return {{ err: 'Element not found: ' + t }}; \
                    if (el.tagName.toLowerCase() !== 'select') return {{ err: 'Element is not a <select>: ' + el.tagName }}; \
                    let matched = 0; \
                    const picked = []; \
                    for (const opt of Array.from(el.options)) {{ \
                        const hit = wanted.has(opt.value) || wanted.has((opt.textContent || '').trim()); \
                        if (el.multiple) {{ \
                            opt.selected = hit; \
                            if (hit) {{ matched++; picked.push(opt.value); }} \
                        }} else if (hit && matched === 0) {{ \
                            opt.selected = true; \
                            matched++; \
                            picked.push(opt.value); \
                        }} \
                    }} \
                    if (matched === 0) return {{ err: 'No matching option found for values: ' + Array.from(wanted).join(', ') }}; \
                    el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                    el.dispatchEvent(new Event('change', {{ bubbles: true }})); \
                    return {{ ok: true, selected: picked }}; \
                }})()"
            );
            let eval = engine
                .evaluate(&sid, &expr, false, cfg.action_timeout)
                .await?;
            if let Some(exc) = eval.exception {
                return Err(anyhow!(
                    "{}",
                    wrap_untrusted_page_error("page.selectOption", &exc)
                ));
            }
            let val = eval.value.unwrap_or(Value::Null);
            if let Some(err) = val.get("err").and_then(Value::as_str) {
                return Err(anyhow!("{err}"));
            }
            Ok(json!({ "selected": val.get("selected").cloned().unwrap_or(json!(values)) }))
        }
        "resize" => {
            check_tool_policy(&cfg_snapshot, "browser_resize")?;
            let w_raw = args
                .get("width")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("page.resize requires numeric width"))?;
            let h_raw = args
                .get("height")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("page.resize requires numeric height"))?;
            if !(1.0..=16384.0).contains(&w_raw) || !(1.0..=16384.0).contains(&h_raw) {
                return Err(anyhow!(
                    "page.resize dimensions must be between 1 and 16384"
                ));
            }
            let width = w_raw.round() as u32;
            let height = h_raw.round() as u32;
            {
                let mut mgr = ctx.lock().await;
                let device_scale_factor = mgr.config.viewport.device_scale_factor;
                mgr.config.viewport = Viewport {
                    width,
                    height,
                    device_scale_factor,
                };
            }
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            engine
                .set_viewport(&sid, width, height, cfg.action_timeout)
                .await?;
            Ok(json!({ "width": width, "height": height }))
        }
        "tabs" => {
            check_tool_policy(&cfg_snapshot, "browser_tabs")?;
            let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
            let index = args
                .get("index")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let url = args.get("url").and_then(Value::as_str);
            let isolated = args.get("isolatedContext").and_then(Value::as_str);
            match action {
                "list" => {
                    let _ = BrowserContextManager::ensure_ready_engine_shared(ctx).await?;
                    BrowserContextManager::flush_engine_telemetry_shared(ctx).await;
                }
                "new" | "create" => {
                    let _ = BrowserContextManager::ensure_ready_engine_shared(ctx).await?;
                    BrowserContextManager::create_tab_in_context_shared(
                        ctx,
                        "about:blank",
                        isolated,
                    )
                    .await?;
                    if let Some(raw_url) = url {
                        if let Some(err_msg) = navigate_current_tab(raw_url, ctx).await? {
                            return Err(anyhow!("{err_msg}"));
                        }
                    }
                }
                "select" => {
                    let idx = index.ok_or_else(|| anyhow!("page.tabs('select') requires index"))?;
                    BrowserContextManager::select_tab_shared(ctx, idx).await?;
                    BrowserContextManager::flush_engine_telemetry_shared(ctx).await;
                }
                "close" => {
                    BrowserContextManager::close_tab_shared(ctx, index).await?;
                    BrowserContextManager::flush_engine_telemetry_shared(ctx).await;
                }
                other => return Err(anyhow!("unsupported page.tabs action: '{other}'")),
            }
            let headers = {
                let tabs = { ctx.lock().await.shared_tabs.clone() };
                let st = tabs.lock().await;
                st.headers()
            };
            let list: Vec<Value> = headers
                .into_iter()
                .map(|t| {
                    json!({
                        "index": t.index,
                        "title": t.title,
                        "url": t.url,
                        "current": t.current
                    })
                })
                .collect();
            Ok(Value::Array(list))
        }
        "consoleMessages" => {
            check_tool_policy(&cfg_snapshot, "browser_console_messages")?;
            let level = args.get("level").and_then(Value::as_str).unwrap_or("info");
            let include_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
            let rank = |lvl: &str| -> u8 {
                match lvl.to_ascii_lowercase().as_str() {
                    "error" | "assert" => 0,
                    "warning" | "warn" => 1,
                    "info" | "log" | "dir" | "table" | "count" | "timeend" => 2,
                    _ => 3,
                }
            };
            let max_rank = rank(level);
            let entries = {
                let tabs = { ctx.lock().await.shared_tabs.clone() };
                let st = tabs.lock().await;
                match st.current() {
                    Some(tab) => tab
                        .console
                        .iter()
                        .filter(|e| include_all || e.nav_generation == tab.nav_generation)
                        .cloned()
                        .collect::<Vec<_>>(),
                    None => Vec::new(),
                }
            };
            let total = entries.len();
            let errors = entries.iter().filter(|e| rank(&e.level) == 0).count();
            let warnings = entries.iter().filter(|e| rank(&e.level) == 1).count();
            let messages: Vec<Value> = entries
                .into_iter()
                .filter(|e| rank(&e.level) <= max_rank)
                .map(|e| {
                    json!({
                        "level": e.level,
                        "text": e.text,
                        "url": e.url,
                        "line": e.line
                    })
                })
                .collect();
            Ok(json!({
                "total": total,
                "errors": errors,
                "warnings": warnings,
                "messages": messages
            }))
        }
        "networkRequests" => {
            check_tool_policy(&cfg_snapshot, "browser_network_requests")?;
            let include_static = args
                .get("static")
                .or_else(|| args.get("includeStatic"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let include_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
            let failed_only = args
                .get("failedOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let filter_re = match args.get("filter").and_then(Value::as_str) {
                Some(pat) if !pat.is_empty() => Some(bounded_regex(pat, false, false, false)?),
                _ => None,
            };
            let entries = {
                let tabs = { ctx.lock().await.shared_tabs.clone() };
                let st = tabs.lock().await;
                match st.current() {
                    Some(tab) => tab
                        .network
                        .iter()
                        .filter(|e| include_all || e.nav_generation == tab.nav_generation)
                        .cloned()
                        .collect::<Vec<_>>(),
                    None => Vec::new(),
                }
            };
            let mut hidden_static = 0usize;
            let mut requests: Vec<Value> = Vec::new();
            for e in entries {
                let is_failed = e.failed_error.is_some() || e.status.is_some_and(|s| s >= 400);
                let is_dynamic = matches!(
                    e.resource_type.as_str(),
                    "Document" | "XHR" | "Fetch" | "WebSocket" | "EventSource"
                );
                if !include_static && !is_dynamic && !is_failed {
                    hidden_static += 1;
                    continue;
                }
                if failed_only && !is_failed {
                    continue;
                }
                if let Some(ref re) = filter_re {
                    if !re.is_match(&e.url) {
                        continue;
                    }
                }
                requests.push(json!({
                    "index": e.index,
                    "method": e.method,
                    "status": e.status,
                    "resourceType": e.resource_type,
                    "url": e.url,
                    "failed": is_failed,
                    "errorText": e.failed_error
                }));
            }
            Ok(json!({
                "total": requests.len(),
                "hiddenStatic": hidden_static,
                "requests": requests
            }))
        }
        "close" => {
            check_tool_policy(&cfg_snapshot, "browser_close")?;
            BrowserContextManager::close_browser_shared(ctx).await;
            Ok(json!({ "closed": true }))
        }
        other => Err(anyhow!("Unknown sandbox host operation: '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_truncate_utf8_respects_lines_bytes_and_char_boundaries() {
        let small = "line1\nline2\nline3";
        let fit = tail_truncate_utf8(small, 1024, 10);
        assert!(!fit.truncated);
        assert_eq!(fit.total_lines, 3);
        assert_eq!(fit.first_line, 1);
        assert!(!fit.partial_line);
        assert_eq!(fit.text, small);

        // Line-limit truncation keeps the tail lines.
        let many_lines = (1..=2500)
            .map(|i| format!("row-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let by_lines = tail_truncate_utf8(&many_lines, 65_536, 2000);
        assert!(by_lines.truncated);
        assert_eq!(by_lines.total_lines, 2500);
        assert_eq!(by_lines.first_line, 501);
        assert!(!by_lines.partial_line);
        assert!(by_lines.text.starts_with("row-501\n"));
        assert!(by_lines.text.ends_with("row-2500"));

        // Single huge multibyte line sets `partial_line = true` without splitting UTF-8.
        let emoji_line = "🦀".repeat(500); // 2000 bytes
        let by_bytes = tail_truncate_utf8(&emoji_line, 101, 2000);
        assert!(by_bytes.truncated);
        assert!(by_bytes.partial_line);
        assert_eq!(by_bytes.first_line, 1);
        assert!(by_bytes.text.len() <= 101);
        assert!(by_bytes.text.ends_with('🦀'));
    }
}
