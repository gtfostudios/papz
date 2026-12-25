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

use crate::context::BrowserContextManager;
#[cfg(feature = "quickjs")]
use crate::engine::{KeyEvent, KeyEventType, MouseEvent, MouseEventType, ScreenshotRequest};
#[cfg(feature = "quickjs")]
use crate::security::check_tool_policy;
#[cfg(feature = "quickjs")]
use crate::snapshot_engine::{
    capture_snapshot_yaml_engine, resolve_actionable_box_engine, SnapshotOptions,
};
#[cfg(feature = "quickjs")]
use crate::tools::evaluate::wrap_js_expression;
#[cfg(feature = "quickjs")]
use crate::tools::navigate::navigate_current_tab;
use anyhow::{anyhow, Result};
#[cfg(feature = "quickjs")]
use serde_json::json;
use serde_json::Value;
use std::sync::Arc;
#[cfg(feature = "quickjs")]
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub const SCRIPT_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
pub const SCRIPT_MAX_STACK_BYTES: usize = 512 * 1024;
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 15_000;
pub const MAX_SCRIPT_TIMEOUT_MS: u64 = 60_000;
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
    title: async () => __host("title", {{}}),
    url: async () => __host("url", {{}}),
    text: async (selector) => __host("text", selector ? {{ selector: String(selector) }} : {{}}),
    eval: async (expression) => __host("eval", {{ expression: typeof expression === "function" ? expression.toString() : String(expression) }}),
    click: async (ref) => __host("click", {{ ref: String(ref) }}),
    fill: async (ref, value) => __host("fill", {{ ref: String(ref), value: String(value) }}),
    scroll: async (deltaX, deltaY) => __host("scroll", {{ deltaX: Number(deltaX || 0), deltaY: Number(deltaY || 0) }}),
    wait: async (ms) => __host("wait", {{ ms: Number(ms || 0) }}),
    screenshot: async (opts) => __host("screenshot", opts || {{}}),
    cookies: async (domain) => __host("cookies", domain ? {{ domain: String(domain) }} : {{}}),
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
        "snapshot" => {
            check_tool_policy(&cfg_snapshot, "browser_snapshot")?;
            let (engine, sid, cfg) = BrowserContextManager::active_engine_shared(ctx).await?;
            let mut snap_opts = SnapshotOptions::default();
            if let Some(max_depth) = args.get("maxDepth").and_then(Value::as_u64) {
                snap_opts.max_depth = Some((max_depth as usize).clamp(1, 64));
            }
            let mut yaml =
                capture_snapshot_yaml_engine(engine.as_ref(), &sid, &snap_opts, cfg.action_timeout)
                    .await?;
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
                return Err(anyhow!("page.text failed: {exc}"));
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
                return Err(anyhow!("page.eval exception: {exc}"));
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
        other => Err(anyhow!("Unknown sandbox host operation: '{other}'")),
    }
}
