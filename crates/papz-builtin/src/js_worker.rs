//! Persistent per-tab QuickJS-ng (`rquickjs`) worker thread with lazy `u32` Arena DOM
//! reflection, bubbling `EventTarget`, `MutationObserver`, in-page `fetch()`, and real
//! SSRF-validated `tokio-tungstenite` `WebSocket`s (`#![forbid(unsafe_code)]`).

use crate::{JsEvalResult, TabDocState};
use anyhow::{anyhow, Result};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use papz_dom::{decode_html_bytes, TagAtom, NONE_ID};
use papz_style::eval_media_query;
use papz_wire::security_headers::{
    is_blocked_mixed_content, is_loopback_host, FetchCredentials, FetchMode,
};
use papz_wire::{resolve_url, ParsedUrl, WireClient, WireFetchContext};
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::module::Declared;
use rquickjs::promise::PromiseState;
use rquickjs::{Context, Ctx, Error as QjsError, Function, Module, Object, Persistent, Runtime};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;

enum JsCmd {
    Eval {
        code: String,
        timeout: Duration,
        reply: oneshot::Sender<JsEvalResult>,
    },
    EvalModule {
        name: String,
        code: String,
        timeout: Duration,
        reply: oneshot::Sender<JsEvalResult>,
    },
    DispatchDomEvent {
        node_id: u32,
        event_type: String,
        detail_json: String,
        timeout: Duration,
        reply: oneshot::Sender<(bool, JsEvalResult)>,
    },
}

#[derive(Debug, Clone)]
struct WsInboundEvent {
    ws_id: u32,
    kind: &'static str,
    data: String,
}

/// Handle to a tab's dedicated OS thread owning its persistent QuickJS-ng `Runtime` + `Context`.
/// Dropping `TabJsWorker` closes the command channel so the thread exits and drops the entire
/// QuickJS heap in one contiguous release.
#[derive(Clone)]
pub(crate) struct TabJsWorker {
    tx: tokio_mpsc::UnboundedSender<JsCmd>,
}

impl TabJsWorker {
    pub(crate) fn spawn(
        doc_state: Arc<Mutex<TabDocState>>,
        wire: Arc<WireClient>,
        heap_cap_bytes: usize,
        stack_cap_bytes: usize,
        default_timeout: Duration,
    ) -> Result<Self> {
        let (tx, rx) = tokio_mpsc::unbounded_channel::<JsCmd>();
        let (boot_tx, boot_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("papz-qjs-tab".into())
            .spawn(move || {
                run_worker_loop(
                    rx,
                    boot_tx,
                    doc_state,
                    wire,
                    heap_cap_bytes,
                    stack_cap_bytes,
                    default_timeout,
                );
            })
            .map_err(|e| anyhow!("failed spawning QuickJS tab worker thread: {e}"))?;

        match boot_rx.recv() {
            Ok(Ok(())) => Ok(Self { tx }),
            Ok(Err(e)) => Err(anyhow!("QuickJS tab worker boot failed: {e}")),
            Err(e) => Err(anyhow!("QuickJS tab worker channel closed: {e}")),
        }
    }

    pub(crate) async fn eval(&self, code: &str, timeout: Duration) -> Result<JsEvalResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(JsCmd::Eval {
                code: code.to_string(),
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| anyhow!("QuickJS tab worker exited"))?;
        reply_rx
            .await
            .map_err(|_| anyhow!("QuickJS tab worker dropped reply"))
    }

    pub(crate) async fn eval_module(
        &self,
        name: &str,
        code: &str,
        timeout: Duration,
    ) -> Result<JsEvalResult> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(JsCmd::EvalModule {
                name: name.to_string(),
                code: code.to_string(),
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| anyhow!("QuickJS tab worker exited"))?;
        reply_rx
            .await
            .map_err(|_| anyhow!("QuickJS tab worker dropped module reply"))
    }

    pub(crate) async fn dispatch_dom_event(
        &self,
        node_id: u32,
        event_type: &str,
        detail_json: &str,
        timeout: Duration,
    ) -> Result<(bool, JsEvalResult)> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(JsCmd::DispatchDomEvent {
                node_id,
                event_type: event_type.to_string(),
                detail_json: detail_json.to_string(),
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| anyhow!("QuickJS tab worker exited"))?;
        reply_rx
            .await
            .map_err(|_| anyhow!("QuickJS tab worker dropped event reply"))
    }
}

struct SealedBridgeHooks {
    refresh_meta: Persistent<Function<'static>>,
    dispatch_native: Persistent<Function<'static>>,
    on_ws_event: Persistent<Function<'static>>,
}

/// Resolves ES module specifiers (`./`, `../`, `/`, and `http(s)://`/`data:` URLs) against the
/// importing module's URL (or the active document URL for inline modules).
struct PapzModuleResolver {
    doc_state: Arc<Mutex<TabDocState>>,
}

impl Resolver for PapzModuleResolver {
    fn resolve<'js>(
        &mut self,
        _ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        let trimmed = name.trim();
        let is_url = trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("data:");
        let is_relative_or_abs_path =
            trimmed.starts_with("./") || trimmed.starts_with("../") || trimmed.starts_with('/');
        if !is_url && !is_relative_or_abs_path {
            return Err(QjsError::new_resolving_message(
                base,
                trimmed,
                "bare module specifiers require an explicit relative or URL path",
            ));
        }
        let effective_base = if base.starts_with("http://") || base.starts_with("https://") {
            base.split('#').next().unwrap_or(base).to_string()
        } else {
            self.doc_state
                .lock()
                .ok()
                .map(|s| s.url.clone())
                .unwrap_or_else(|| "http://localhost/".into())
        };
        let resolved = resolve_url(&effective_base, trimmed);
        if resolved.is_empty() {
            return Err(QjsError::new_resolving(base, trimmed));
        }
        Ok(resolved)
    }
}

/// Fetches resolved ES modules over `WireClient` with mixed-content & CSP `script-src` checks.
struct PapzModuleLoader {
    doc_state: Arc<Mutex<TabDocState>>,
    wire: Arc<WireClient>,
    io_rt: Arc<tokio::runtime::Runtime>,
}

impl Loader for PapzModuleLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        let (page_url, offline, csp, referrer_policy) = self
            .doc_state
            .lock()
            .ok()
            .map(|s| (s.url.clone(), s.offline, s.csp.clone(), s.referrer_policy))
            .unwrap_or_else(|| {
                (
                    "about:blank".into(),
                    false,
                    papz_wire::security_headers::CspPolicySet::default(),
                    papz_wire::security_headers::ReferrerPolicy::default(),
                )
            });

        if offline && !name.starts_with("data:") {
            return Err(QjsError::new_loading_message(name, "offline"));
        }
        if is_blocked_mixed_content(&page_url, name, true) {
            return Err(QjsError::new_loading_message(
                name,
                "blocked mixed content module",
            ));
        }
        if !csp.allows_url("script-src", &page_url, name, None) {
            return Err(QjsError::new_loading_message(
                name,
                "blocked by Content Security Policy",
            ));
        }

        let fetch_ctx = WireFetchContext {
            initiator_url: Some(page_url),
            mode: FetchMode::Cors,
            credentials: FetchCredentials::SameOrigin,
            dest: "script".to_string(),
            referrer_policy,
        };
        let resp = self
            .io_rt
            .block_on(self.wire.fetch_with_context(
                "GET",
                name,
                &[],
                None,
                true,
                &fetch_ctx,
                Duration::from_secs(10),
            ))
            .map_err(|e| QjsError::new_loading_message(name, e.to_string()))?;

        if !(200..300).contains(&resp.status) {
            return Err(QjsError::new_loading_message(
                name,
                format!("HTTP {}", resp.status),
            ));
        }
        let code = decode_html_bytes(&resp.body, &resp.content_type).into_owned();
        let module = Module::declare(ctx.clone(), name, code)?;
        if let Ok(meta) = module.meta() {
            let _ = meta.set("url", name);
        }
        Ok(module)
    }
}

fn run_worker_loop(
    mut rx: tokio_mpsc::UnboundedReceiver<JsCmd>,
    boot_tx: SyncSender<Result<(), String>>,
    doc_state: Arc<Mutex<TabDocState>>,
    wire: Arc<WireClient>,
    heap_cap_bytes: usize,
    stack_cap_bytes: usize,
    default_timeout: Duration,
) {
    let io_rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => Arc::new(r),
        Err(e) => {
            let _ = boot_tx.send(Err(format!("worker tokio init failed: {e}")));
            return;
        }
    };

    let rt = match Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            let _ = boot_tx.send(Err(format!("QuickJS runtime init failed: {e}")));
            return;
        }
    };
    rt.set_memory_limit(heap_cap_bytes);
    rt.set_max_stack_size(stack_cap_bytes);
    rt.set_loader(
        PapzModuleResolver {
            doc_state: Arc::clone(&doc_state),
        },
        PapzModuleLoader {
            doc_state: Arc::clone(&doc_state),
            wire: Arc::clone(&wire),
            io_rt: Arc::clone(&io_rt),
        },
    );

    let deadline_ms = Arc::new(Mutex::new(Instant::now() + default_timeout));
    let timed_out = Arc::new(AtomicBool::new(false));
    {
        let dl_c = Arc::clone(&deadline_ms);
        let to_c = Arc::clone(&timed_out);
        rt.set_interrupt_handler(Some(Box::new(move || {
            let expired = dl_c.lock().is_ok_and(|d| Instant::now() >= *d);
            if expired {
                to_c.store(true, Ordering::Relaxed);
            }
            expired
        })));
    }

    let ctx = match Context::full(&rt) {
        Ok(c) => c,
        Err(e) => {
            let _ = boot_tx.send(Err(format!("QuickJS context init failed: {e}")));
            return;
        }
    };

    let turn_logs: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let ws_senders: Arc<Mutex<HashMap<u32, tokio_mpsc::UnboundedSender<WsMessage>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let ws_events: Arc<Mutex<Vec<WsInboundEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let next_ws_id = Arc::new(AtomicU32::new(1));

    let boot_res: Result<SealedBridgeHooks, String> = ctx.with(|ctx| {
        let native_obj = install_native_bindings(
            &ctx,
            &doc_state,
            &wire,
            &io_rt,
            &turn_logs,
            &ws_senders,
            &ws_events,
            &next_ws_id,
        )?;
        let boot_fn: Function<'_> = ctx
            .eval(DOM_BRIDGE_JS.as_bytes())
            .map_err(|e| format!("DOM bridge bootstrap compile failed: {e}"))?;
        let hooks_obj: Object<'_> = boot_fn
            .call((native_obj,))
            .map_err(|e| format!("DOM bridge bootstrap call failed: {e}"))?;
        let refresh_meta: Function<'_> = hooks_obj
            .get("refreshMeta")
            .map_err(|e| format!("missing refreshMeta hook: {e}"))?;
        let dispatch_native: Function<'_> = hooks_obj
            .get("dispatchNative")
            .map_err(|e| format!("missing dispatchNative hook: {e}"))?;
        let on_ws_event: Function<'_> = hooks_obj
            .get("onWsEvent")
            .map_err(|e| format!("missing onWsEvent hook: {e}"))?;
        Ok(SealedBridgeHooks {
            refresh_meta: Persistent::save(&ctx, refresh_meta),
            dispatch_native: Persistent::save(&ctx, dispatch_native),
            on_ws_event: Persistent::save(&ctx, on_ws_event),
        })
    });

    let hooks = match boot_res {
        Ok(h) => h,
        Err(e) => {
            let _ = boot_tx.send(Err(e));
            return;
        }
    };
    let _ = boot_tx.send(Ok(()));

    // Blocking on `rx.recv()` inside `io_rt.block_on` keeps the worker's epoll reactor driving
    // live background WebSocket streams whenever QuickJS is idle between evaluations!
    while let Some(cmd) = io_rt.block_on(rx.recv()) {
        if let Ok(mut lg) = turn_logs.lock() {
            lg.clear();
        }
        timed_out.store(false, Ordering::Relaxed);

        match cmd {
            JsCmd::Eval {
                code,
                timeout,
                reply,
            } => {
                if let Ok(mut dl) = deadline_ms.lock() {
                    *dl = Instant::now() + timeout.min(default_timeout);
                }
                let mut res = execute_in_ctx(&ctx, &hooks, &code, &io_rt, &ws_events);
                wire.storage.flush();
                collect_and_store_logs(&turn_logs, &doc_state, &mut res);
                let _ = reply.send(res);
            }
            JsCmd::EvalModule {
                name,
                code,
                timeout,
                reply,
            } => {
                if let Ok(mut dl) = deadline_ms.lock() {
                    *dl = Instant::now() + timeout.min(default_timeout);
                }
                let mut res = execute_module_in_ctx(
                    &ctx,
                    &hooks,
                    &name,
                    &code,
                    &io_rt,
                    &ws_senders,
                    &ws_events,
                );
                wire.storage.flush();
                collect_and_store_logs(&turn_logs, &doc_state, &mut res);
                let _ = reply.send(res);
            }
            JsCmd::DispatchDomEvent {
                node_id,
                event_type,
                detail_json,
                timeout,
                reply,
            } => {
                if let Ok(mut dl) = deadline_ms.lock() {
                    *dl = Instant::now() + timeout.min(default_timeout);
                }
                let (default_prevented, mut res) = dispatch_sealed_event(
                    &ctx,
                    &hooks,
                    node_id,
                    &event_type,
                    &detail_json,
                    &io_rt,
                    &ws_events,
                );
                wire.storage.flush();
                collect_and_store_logs(&turn_logs, &doc_state, &mut res);
                let _ = reply.send((default_prevented, res));
            }
        }
    }
}

fn collect_and_store_logs(
    turn_logs: &Arc<Mutex<Vec<(String, String)>>>,
    doc_state: &Arc<Mutex<TabDocState>>,
    res: &mut JsEvalResult,
) {
    let logs = turn_logs.lock().map(|g| g.clone()).unwrap_or_default();
    if let Ok(mut st) = doc_state.lock() {
        for entry in &logs {
            if st.console_logs.len() < 500 {
                st.console_logs.push(entry.clone());
            }
        }
        if let Some(ref exc) = res.exception {
            if st.console_logs.len() < 500 {
                st.console_logs.push(("error".to_string(), exc.clone()));
            }
        }
    }
    res.console_logs = logs;
}

fn dispatch_sealed_event(
    ctx: &Context,
    hooks: &SealedBridgeHooks,
    node_id: u32,
    event_type: &str,
    detail_json: &str,
    io_rt: &Arc<tokio::runtime::Runtime>,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
) -> (bool, JsEvalResult) {
    io_rt.block_on(async {
        tokio::task::yield_now().await;
    });
    ctx.with(|ctx| {
        if let Ok(rf) = hooks.refresh_meta.clone().restore(&ctx) {
            let _ = rf.call::<_, ()>((false,));
        }
        for _ in 0..8 {
            let delivered = deliver_ws_events(&ctx, hooks, ws_events);
            let _ = ctx.drain_jobs();
            if !delivered {
                break;
            }
        }
        let Ok(df) = hooks.dispatch_native.clone().restore(&ctx) else {
            return (
                false,
                JsEvalResult {
                    value: None,
                    undefined: true,
                    description: None,
                    exception: Some("sealed dispatch hook unavailable".into()),
                    console_logs: Vec::new(),
                },
            );
        };
        let call_res: rquickjs::Result<String> =
            df.call((node_id, event_type.to_string(), detail_json.to_string()));
        for _ in 0..8 {
            let _ = ctx.drain_jobs();
            io_rt.block_on(async {
                tokio::task::yield_now().await;
            });
            if !deliver_ws_events(&ctx, hooks, ws_events) {
                break;
            }
        }
        let _ = ctx.drain_jobs();
        match call_res {
            Ok(raw_json) => {
                let val: Value = serde_json::from_str(&raw_json).unwrap_or(Value::Null);
                let dp = val
                    .get("defaultPrevented")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                (
                    dp,
                    JsEvalResult {
                        description: Some(raw_json),
                        value: Some(val),
                        undefined: false,
                        exception: None,
                        console_logs: Vec::new(),
                    },
                )
            }
            Err(_) => {
                let exc = ctx.catch();
                let msg = exc
                    .as_exception()
                    .and_then(|ex| ex.message())
                    .unwrap_or_else(|| format!("{exc:?}"));
                (
                    false,
                    JsEvalResult {
                        value: None,
                        undefined: false,
                        description: None,
                        exception: Some(msg),
                        console_logs: Vec::new(),
                    },
                )
            }
        }
    })
}

fn format_qjs_exception(ctx: &rquickjs::Ctx<'_>) -> String {
    let exc = ctx.catch();
    if let Some(ex) = exc.as_exception() {
        let msg = ex.message().unwrap_or_default();
        if let Some(stack) = ex.stack() {
            let first_line = stack.lines().next().unwrap_or("").trim();
            if !first_line.is_empty() && !msg.contains(first_line) {
                return format!("{msg} ({first_line})");
            }
        }
        if !msg.is_empty() {
            return msg;
        }
    }
    format!("{exc:?}")
}

fn execute_module_in_ctx(
    ctx: &Context,
    hooks: &SealedBridgeHooks,
    name: &str,
    code: &str,
    io_rt: &Arc<tokio::runtime::Runtime>,
    ws_senders: &Arc<Mutex<HashMap<u32, tokio_mpsc::UnboundedSender<WsMessage>>>>,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
) -> JsEvalResult {
    io_rt.block_on(async {
        tokio::task::yield_now().await;
    });

    ctx.with(|ctx| {
        if let Ok(rf) = hooks.refresh_meta.clone().restore(&ctx) {
            let _ = rf.call::<_, ()>((false,));
        }
        for _ in 0..8 {
            let delivered = deliver_ws_events(&ctx, hooks, ws_events);
            let _ = ctx.drain_jobs();
            if !delivered {
                break;
            }
        }

        let ws_before = ws_senders.lock().map(|g| g.len()).unwrap_or(0);

        let declared = match Module::declare(ctx.clone(), name, code) {
            Ok(m) => m,
            Err(e) => {
                let msg = match e {
                    QjsError::Exception => format_qjs_exception(&ctx),
                    other => other.to_string(),
                };
                return JsEvalResult {
                    value: None,
                    undefined: false,
                    description: None,
                    exception: Some(msg),
                    console_logs: Vec::new(),
                };
            }
        };
        if let Ok(meta) = declared.meta() {
            let _ = meta.set("url", name);
        }

        let eval_promise = match declared.eval() {
            Ok((_eval_mod, promise)) => promise,
            Err(e) => {
                let msg = match e {
                    QjsError::Exception => format_qjs_exception(&ctx),
                    other => other.to_string(),
                };
                return JsEvalResult {
                    value: None,
                    undefined: false,
                    description: None,
                    exception: Some(msg),
                    console_logs: Vec::new(),
                };
            }
        };

        // Drain Promise microtasks (including async module boot fetches) and pump WebSocket events.
        for _ in 0..16 {
            let _ = ctx.drain_jobs();
            io_rt.block_on(async {
                tokio::task::yield_now().await;
            });
            if !deliver_ws_events(&ctx, hooks, ws_events) {
                break;
            }
        }
        // If module boot opened a WebSocket, allow a brief settle window for loopback handshake.
        let ws_after = ws_senders.lock().map(|g| g.len()).unwrap_or(0);
        if ws_after > ws_before {
            for _ in 0..10 {
                io_rt.block_on(async {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                });
                let delivered = deliver_ws_events(&ctx, hooks, ws_events);
                let _ = ctx.drain_jobs();
                if delivered {
                    break;
                }
            }
        }
        let _ = ctx.drain_jobs();

        if eval_promise.state() == PromiseState::Rejected {
            let err_msg = match eval_promise.result::<rquickjs::Value<'_>>() {
                Some(Err(QjsError::Exception)) => format_qjs_exception(&ctx),
                Some(Err(other)) => other.to_string(),
                _ => "module evaluation rejected".to_string(),
            };
            return JsEvalResult {
                value: None,
                undefined: false,
                description: None,
                exception: Some(err_msg),
                console_logs: Vec::new(),
            };
        }

        JsEvalResult {
            value: None,
            undefined: true,
            description: None,
            exception: None,
            console_logs: Vec::new(),
        }
    })
}

fn execute_in_ctx(
    ctx: &Context,
    hooks: &SealedBridgeHooks,
    expression: &str,
    io_rt: &Arc<tokio::runtime::Runtime>,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
) -> JsEvalResult {
    // Yield briefly on the worker's async I/O loop so any pending WebSocket tasks advance.
    io_rt.block_on(async {
        tokio::task::yield_now().await;
    });

    ctx.with(|ctx| {
        let globals = ctx.globals();
        let _ = globals.remove("__PAPZ_OUT");
        let _ = globals.remove("__PAPZ_ERR");

        // Sync fresh refs & viewport metrics via sealed hook and drain queued WebSocket events.
        if let Ok(rf) = hooks.refresh_meta.clone().restore(&ctx) {
            let _ = rf.call::<_, ()>((false,));
        }
        for _ in 0..8 {
            let delivered = deliver_ws_events(&ctx, hooks, ws_events);
            let _ = ctx.drain_jobs();
            if !delivered {
                break;
            }
        }

        let wrapped = format!(
            "(() => {{ \
                const __r = (0, eval)({}); \
                if (__r && (typeof __r === 'object' || typeof __r === 'function') && typeof __r.then === 'function') {{ \
                    __r.then( \
                        (__v) => {{ globalThis.__PAPZ_OUT = __v === undefined ? JSON.stringify({{ u: true }}) : JSON.stringify({{ v: __v }}); }}, \
                        (__e) => {{ globalThis.__PAPZ_ERR = (__e && __e.message) ? String(__e.message) : String(__e); }} \
                    ); \
                    return; \
                }} \
                globalThis.__PAPZ_OUT = __r === undefined ? JSON.stringify({{ u: true }}) : JSON.stringify({{ v: __r }}); \
            }})()",
            serde_json::to_string(expression).unwrap_or_else(|_| "\"\"".into())
        );

        if ctx.eval::<(), _>(wrapped.as_bytes()).is_err() {
            let exc = ctx.catch();
            let msg = exc
                .as_exception()
                .and_then(|ex| ex.message())
                .unwrap_or_else(|| format!("{exc:?}"));
            return JsEvalResult {
                value: None,
                undefined: false,
                description: None,
                exception: Some(msg),
                console_logs: Vec::new(),
            };
        }

        // Drain Promise microtasks and pump async WebSocket I/O up to 8 bounded rounds if WS active.
        for _ in 0..8 {
            let _ = ctx.drain_jobs();
            io_rt.block_on(async {
                tokio::task::yield_now().await;
            });
            if !deliver_ws_events(&ctx, hooks, ws_events) {
                break;
            }
        }
        let _ = ctx.drain_jobs();

        if let Ok(err_msg) = globals.get::<_, String>("__PAPZ_ERR") {
            let _ = globals.remove("__PAPZ_ERR");
            return JsEvalResult {
                value: None,
                undefined: false,
                description: None,
                exception: Some(err_msg),
                console_logs: Vec::new(),
            };
        }
        if let Ok(raw_json) = globals.get::<_, String>("__PAPZ_OUT") {
            let _ = globals.remove("__PAPZ_OUT");
            let parsed: Value = serde_json::from_str(&raw_json).unwrap_or(Value::Null);
            let is_undef = parsed.get("u").and_then(Value::as_bool).unwrap_or(false);
            let val = if is_undef {
                None
            } else {
                parsed.get("v").cloned()
            };
            JsEvalResult {
                description: val.as_ref().map(ToString::to_string),
                value: val,
                undefined: is_undef,
                exception: None,
                console_logs: Vec::new(),
            }
        } else {
            JsEvalResult {
                value: None,
                undefined: true,
                description: None,
                exception: None,
                console_logs: Vec::new(),
            }
        }
    })
}

fn deliver_ws_events(
    ctx: &rquickjs::Ctx<'_>,
    hooks: &SealedBridgeHooks,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
) -> bool {
    let batch: Vec<WsInboundEvent> = ws_events
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    if batch.is_empty() {
        return false;
    }
    if let Ok(cb) = hooks.on_ws_event.clone().restore(ctx) {
        for ev in batch {
            let _ = cb.call::<_, ()>((ev.ws_id, ev.kind.to_string(), ev.data));
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn install_native_bindings<'js>(
    ctx: &rquickjs::Ctx<'js>,
    doc_state: &Arc<Mutex<TabDocState>>,
    wire: &Arc<WireClient>,
    io_rt: &Arc<tokio::runtime::Runtime>,
    turn_logs: &Arc<Mutex<Vec<(String, String)>>>,
    ws_senders: &Arc<Mutex<HashMap<u32, tokio_mpsc::UnboundedSender<WsMessage>>>>,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
    next_ws_id: &Arc<AtomicU32>,
) -> Result<Object<'js>, String> {
    // Sealed private bridge object passed ONLY into `DOM_BRIDGE_JS(native)` — never exposed on `globalThis`.
    let globals = Object::new(ctx.clone()).map_err(|e| e.to_string())?;

    // 1. Console logger (`__papz_log`)
    {
        let logs_c = Arc::clone(turn_logs);
        let f = Function::new(ctx.clone(), move |level: String, msg: String| {
            if let Ok(mut g) = logs_c.lock() {
                if g.len() < 256 {
                    g.push((level, msg));
                }
            }
        })
        .map_err(|e| e.to_string())?;
        globals.set("__papz_log", f).map_err(|e| e.to_string())?;
    }

    // 2. Document / viewport / ref metadata reader (`__papz_doc_meta`, zero eager Taffy layout!)
    let meta_epoch_seen = Arc::new(AtomicU32::new(u32::MAX));
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(ctx.clone(), move || -> String {
            let Ok(mut st) = st_c.lock() else {
                return "{}".to_string();
            };
            let html_id = (1..(st.dom.slots.len() as u32))
                .find(|&id| st.dom.slots[id as usize].atom == TagAtom::Html)
                .unwrap_or(0);
            let head_id = (1..(st.dom.slots.len() as u32))
                .find(|&id| st.dom.slots[id as usize].atom == TagAtom::Head)
                .unwrap_or(html_id);
            let body_id = (1..(st.dom.slots.len() as u32))
                .find(|&id| st.dom.slots[id as usize].atom == TagAtom::Body)
                .unwrap_or(html_id);
            let mut refs = serde_json::Map::new();
            for (r, &h) in &st.dom.ref_to_handle {
                if let Some(nid) = st.dom.resolve_handle(h) {
                    refs.insert(r.clone(), json!(nid));
                }
            }
            if st.title.is_empty() {
                st.title = st.dom.document_title();
            }
            let hist_state: Value = st
                .history
                .get(st.history_idx)
                .and_then(|e| serde_json::from_str(&e.state_json).ok())
                .unwrap_or(Value::Null);
            json!({
                "url": st.url,
                "origin": extract_origin(&st.url),
                "title": st.title,
                "vw": st.viewport_w,
                "vh": st.viewport_h,
                "htmlId": html_id,
                "headId": head_id,
                "bodyId": body_id,
                "focusedId": st.focused_node,
                "historyLen": st.history.len(),
                "historyState": hist_state,
                "refs": refs,
                "metaRev": st.meta_revision,
            })
            .to_string()
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_doc_meta", f)
            .map_err(|e| e.to_string())?;

        let st_rev = Arc::clone(doc_state);
        let seen_c = Arc::clone(&meta_epoch_seen);
        let f_dirty = Function::new(ctx.clone(), move || -> bool {
            let Ok(st) = st_rev.lock() else {
                return false;
            };
            let prev = seen_c.swap(st.meta_revision, Ordering::Relaxed);
            prev != st.meta_revision
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_meta_changed", f_dirty)
            .map_err(|e| e.to_string())?;

        let st_scroll = Arc::clone(doc_state);
        let f_scroll = Function::new(ctx.clone(), move || -> Vec<f32> {
            let Ok(mut st) = st_scroll.lock() else {
                return vec![1280.0, 900.0];
            };
            st.ensure_layout();
            vec![st.dom.scroll_width, st.dom.scroll_height]
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_scroll_dims", f_scroll)
            .map_err(|e| e.to_string())?;

        let st_gscroll = Arc::clone(doc_state);
        let f_get_scroll = Function::new(ctx.clone(), move || -> Vec<f64> {
            let Ok(st) = st_gscroll.lock() else {
                return vec![0.0, 0.0];
            };
            vec![st.scroll_x, st.scroll_y]
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_get_scroll", f_get_scroll)
            .map_err(|e| e.to_string())?;

        let st_sscroll = Arc::clone(doc_state);
        let f_set_scroll =
            Function::new(ctx.clone(), move |x: f64, y: f64, relative: bool| {
                if let Ok(mut st) = st_sscroll.lock() {
                    st.ensure_layout();
                    let max_x =
                        (f64::from(st.dom.scroll_width) - f64::from(st.viewport_w)).max(0.0);
                    let max_y =
                        (f64::from(st.dom.scroll_height) - f64::from(st.viewport_h)).max(0.0);
                    if relative {
                        st.scroll_x = (st.scroll_x + x).clamp(0.0, max_x);
                        st.scroll_y = (st.scroll_y + y).clamp(0.0, max_y);
                    } else {
                        st.scroll_x = x.clamp(0.0, max_x);
                        st.scroll_y = y.clamp(0.0, max_y);
                    }
                    let sy = st.scroll_y as f32;
                    let vh = st.viewport_h as f32;
                    let _ = st.dom.compact_offscreen_inline_text(sy, vh);
                }
            })
            .map_err(|e| e.to_string())?;
        globals
            .set("__papz_set_scroll", f_set_scroll)
            .map_err(|e| e.to_string())?;
    }

    // 3. Direct zero-JSON numeric DOM reflectors & mutators (shared prototype, 0 Proxy traps)
    {
        let st_c = Arc::clone(doc_state);
        let f_create_el = Function::new(ctx.clone(), move |tag: String| -> Option<u32> {
            let mut st = st_c.lock().ok()?;
            st.layout_dirty = true;
            let atom = TagAtom::from_tag_name(&tag);
            let custom = (atom == TagAtom::Custom).then_some(tag.as_str());
            st.dom.alloc_element(atom, custom)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_create_el", f_create_el)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_create_txt = Function::new(ctx.clone(), move |txt: String| -> Option<u32> {
            let mut st = st_c.lock().ok()?;
            st.layout_dirty = true;
            st.dom.alloc_text(&txt)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_create_text", f_create_txt)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_append = Function::new(ctx.clone(), move |parent: u32, child: u32| -> u32 {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.append_child(parent, child);
            }
            child
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_append_child", f_append)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_ins = Function::new(
            ctx.clone(),
            move |parent: u32, new_c: u32, ref_c: Option<u32>| -> u32 {
                if let Ok(mut st) = st_c.lock() {
                    st.layout_dirty = true;
                    st.dom
                        .insert_before(parent, ref_c.unwrap_or(NONE_ID), new_c);
                }
                new_c
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_insert_before", f_ins)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_detach = Function::new(ctx.clone(), move |nid: u32| {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.detach(nid);
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_detach", f_detach)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_clear_ch = Function::new(ctx.clone(), move |nid: u32| {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.detach_all_children(nid);
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_clear_children", f_clear_ch)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_clone = Function::new(ctx.clone(), move |nid: u32, deep: bool| -> Option<u32> {
            let mut st = st_c.lock().ok()?;
            st.layout_dirty = true;
            st.dom.clone_subtree(nid, deep)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_clone_node", f_clone)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_parse_frag = Function::new(ctx.clone(), move |markup: String| -> Option<u32> {
            let mut st = st_c.lock().ok()?;
            st.layout_dirty = true;
            st.dom.parse_fragment_root(&markup)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_parse_fragment", f_parse_frag)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_info = Function::new(ctx.clone(), move |id: u32| -> Option<String> {
            let st = st_c.lock().ok()?;
            let slot = *st.dom.slots.get(id as usize)?;
            let node_type = if slot.atom == TagAtom::Text {
                3u8
            } else if id == 0 {
                9u8
            } else {
                1u8
            };
            Some(format!(
                "{node_type}:{}",
                st.dom.tag_name(id).to_ascii_uppercase()
            ))
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_node_info", f_info)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_parent = Function::new(ctx.clone(), move |id: u32| -> Option<u32> {
            let st = st_c.lock().ok()?;
            let p = st.dom.slots.get(id as usize).map_or(NONE_ID, |s| s.parent);
            (p != 0 && p != NONE_ID).then_some(p)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_node_parent", f_parent)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_kids = Function::new(
            ctx.clone(),
            move |id: u32, elements_only: bool| -> Vec<u32> {
                let Ok(st) = st_c.lock() else {
                    return Vec::new();
                };
                let Some(slot) = st.dom.slots.get(id as usize) else {
                    return Vec::new();
                };
                let mut out = Vec::new();
                let mut ch = slot.first_child;
                while ch != NONE_ID {
                    let cslot = st.dom.slots[ch as usize];
                    if !elements_only || cslot.atom != TagAtom::Text {
                        out.push(ch);
                    }
                    ch = cslot.next_sibling;
                }
                out
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_node_children", f_kids)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_gattr = Function::new(ctx.clone(), move |id: u32, k: String| -> Option<String> {
            st_c.lock().ok()?.dom.get_attribute(id, &k)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_get_attr", f_gattr)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_sattr = Function::new(ctx.clone(), move |id: u32, k: String, v: String| {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.set_attribute(id, &k, &v);
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_set_attr", f_sattr)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_rattr = Function::new(ctx.clone(), move |id: u32, k: String| {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.remove_attribute(id, &k);
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_rem_attr", f_rattr)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_gtxt = Function::new(ctx.clone(), move |id: u32| -> String {
            st_c.lock()
                .ok()
                .map(|st| st.dom.text_content(id))
                .unwrap_or_default()
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_get_text", f_gtxt)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_stxt = Function::new(ctx.clone(), move |id: u32, txt: String| {
            if let Ok(mut st) = st_c.lock() {
                st.layout_dirty = true;
                st.dom.set_text_content(id, &txt);
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_set_text", f_stxt)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let f_box = Function::new(ctx.clone(), move |id: u32| -> Vec<f32> {
            let Ok(mut st) = st_c.lock() else {
                return vec![0.0, 0.0, 0.0, 0.0];
            };
            st.ensure_layout();
            let r = st.dom.layout_boxes.get(&id).copied().unwrap_or_default();
            vec![r.x, r.y, r.width, r.height]
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_get_box", f_box)
            .map_err(|e| e.to_string())?;
    }

    // 3b. Cold `getComputedStyle` reader (`__papz_get_style`)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(ctx.clone(), move |id: u32| -> Option<String> {
            let mut st = st_c.lock().ok()?;
            st.ensure_layout();
            let cs = st.dom.computed_styles.get(&id).cloned().unwrap_or_default();
            let disp_str = match cs.display {
                papz_style::DisplayMode::None => "none",
                papz_style::DisplayMode::Flex => "flex",
                papz_style::DisplayMode::Grid => "grid",
                papz_style::DisplayMode::Inline => "inline",
                papz_style::DisplayMode::InlineBlock => "inline-block",
                papz_style::DisplayMode::Block => "block",
            };
            Some(
                json!({
                    "display": disp_str,
                    "visibility": if cs.hidden_visibility { "hidden" } else { "visible" },
                    "opacity": if cs.opacity_zero { "0" } else { "1" },
                    "overflowX": if cs.overflow_x_hidden { "hidden" } else { "visible" },
                    "color": format!("rgb({}, {}, {})", cs.color.r, cs.color.g, cs.color.b),
                    "backgroundColor": format!("rgba({}, {}, {}, {:.3})", cs.background.r, cs.background.g, cs.background.b, f32::from(cs.background.a) / 255.0),
                    "fontSize": format!("{}px", cs.font_size_px),
                    "fontWeight": cs.font_weight.to_string(),
                })
                .to_string(),
            )
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_get_style", f)
            .map_err(|e| e.to_string())?;
    }

    // 4. Native Rust `u32` Arena selector engine (`__papz_query`)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(
            ctx.clone(),
            move |root_id: u32, selector: String, first_only: bool| -> Vec<u32> {
                let Ok(st) = st_c.lock() else {
                    return Vec::new();
                };
                if let Some(id_only) = selector.strip_prefix('#') {
                    if !id_only.is_empty()
                        && !id_only.contains([' ', '>', '+', '~', '.', '[', ':', ','])
                        && root_id == 0
                    {
                        return st.dom.get_element_by_id(id_only).into_iter().collect();
                    }
                }
                let all = st.dom.query_selector_all(&selector);
                let filtered: Vec<u32> = if root_id == 0 {
                    all
                } else {
                    all.into_iter()
                        .filter(|&nid| is_descendant_of(&st.dom, nid, root_id))
                        .collect()
                };
                if first_only {
                    filtered.into_iter().take(1).collect()
                } else {
                    filtered
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals.set("__papz_query", f).map_err(|e| e.to_string())?;
    }

    // 5. Immediate live DOM mutator (`__papz_dom_mut` -> mutates `ArenaDom` + marks Spineless dirty!)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(
            ctx.clone(),
            move |nid: u32, op: String, arg1: String, arg2: String| -> u32 {
                let Ok(mut st) = st_c.lock() else {
                    return NONE_ID;
                };
                st.layout_dirty = true;
                match op.as_str() {
                    "title" => {
                        st.title = arg1;
                        let _ = st.dom.record_mutation(0);
                        0
                    }
                    "focus" => {
                        st.focused_node = Some(nid);
                        nid
                    }
                    "createElement" => {
                        let atom = TagAtom::from_tag_name(&arg1);
                        let custom = (atom == TagAtom::Custom).then_some(arg1.as_str());
                        st.dom.alloc_element(atom, custom).unwrap_or(NONE_ID)
                    }
                    "createTextNode" => st.dom.alloc_text(&arg1).unwrap_or(NONE_ID),
                    "appendChild" => {
                        if let Ok(child_id) = arg1.parse::<u32>() {
                            st.dom.append_child(nid, child_id);
                            child_id
                        } else {
                            NONE_ID
                        }
                    }
                    "insertBefore" => {
                        let new_c = arg1.parse::<u32>().unwrap_or(NONE_ID);
                        let ref_c = arg2.parse::<u32>().unwrap_or(NONE_ID);
                        if new_c != NONE_ID {
                            st.dom.insert_before(nid, ref_c, new_c);
                        }
                        new_c
                    }
                    "removeChild" => {
                        if let Ok(child_id) = arg1.parse::<u32>() {
                            st.dom.detach(child_id);
                            child_id
                        } else {
                            NONE_ID
                        }
                    }
                    "detach" => {
                        st.dom.detach(nid);
                        nid
                    }
                    "textContent" => {
                        st.dom.set_text_content(nid, &arg1);
                        nid
                    }
                    "innerHTML" => {
                        st.dom.set_inner_html(nid, &arg1);
                        nid
                    }
                    "setAttr" => {
                        st.dom.set_attribute(nid, &arg1, &arg2);
                        nid
                    }
                    "remAttr" => {
                        st.dom.remove_attribute(nid, &arg1);
                        nid
                    }
                    "value" => {
                        st.dom.form_values.insert(nid, arg1.clone());
                        st.dom.set_attribute(nid, "value", &arg1);
                        nid
                    }
                    "checked" => {
                        let b = arg1 == "true";
                        st.dom.set_checked(nid, b);
                        nid
                    }
                    "getChecked" => {
                        u32::from(st.dom.checked_states.get(&nid).copied().unwrap_or(false))
                    }
                    "matches" => u32::from(st.dom.query_selector_all(&arg1).contains(&nid)),
                    _ => NONE_ID,
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_dom_mut", f)
            .map_err(|e| e.to_string())?;
    }

    // 6. Fast write-through Web Storage (`localStorage` + `sessionStorage`) backed by
    //    origin-scoped JS `Map` caches (0 FFI calls on `getItem`, deferred disk flush on turn end).
    {
        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let f_snap = Function::new(ctx.clone(), move |is_session: bool| -> Vec<String> {
            if is_session {
                let Ok(st) = st_c.lock() else {
                    return Vec::new();
                };
                let origin = extract_origin(&st.url);
                let mut flat = Vec::new();
                if let Some(m) = st.session_storage.get(&origin) {
                    flat.reserve(m.len() * 2);
                    for (k, v) in m {
                        flat.push(k.clone());
                        flat.push(v.clone());
                    }
                }
                return flat;
            }
            let origin = st_c
                .lock()
                .ok()
                .map(|s| extract_origin(&s.url))
                .unwrap_or_else(|| "null".into());
            let ns = format!("ls:{origin}");
            let pairs = wire_c.storage.kv_list_prefix(&ns);
            let mut flat = Vec::with_capacity(pairs.len() * 2);
            for (k, v) in pairs {
                flat.push(k);
                flat.push(String::from_utf8_lossy(&v).into_owned());
            }
            flat
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_storage_snapshot", f_snap)
            .map_err(|e| e.to_string())?;

        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let f = Function::new(
            ctx.clone(),
            move |kind: String, op: String, key: String, val: String| -> Option<String> {
                if kind == "session" {
                    let mut st = st_c.lock().ok()?;
                    let origin = extract_origin(&st.url);
                    let bucket = st.session_storage.entry(origin).or_default();
                    return match op.as_str() {
                        "get" => bucket.get(&key).cloned(),
                        "set" => {
                            if bucket.len() < 1024 || bucket.contains_key(&key) {
                                bucket.insert(key, val);
                            }
                            None
                        }
                        "remove" => {
                            bucket.remove(&key);
                            None
                        }
                        "clear" => {
                            bucket.clear();
                            None
                        }
                        _ => None,
                    };
                }

                let ns = st_c
                    .lock()
                    .ok()
                    .map(|s| format!("ls:{}", extract_origin(&s.url)))
                    .unwrap_or_else(|| "ls:null".into());
                match op.as_str() {
                    "get" => wire_c
                        .storage
                        .kv_get(&ns, &key)
                        .map(|b| String::from_utf8_lossy(&b).into_owned()),
                    "set" => {
                        wire_c.storage.kv_set(&ns, &key, val.into_bytes());
                        None
                    }
                    "remove" => {
                        wire_c.storage.kv_delete(&ns, &key);
                        None
                    }
                    "clear" => {
                        wire_c.storage.kv_clear_namespace(&ns);
                        None
                    }
                    _ => None,
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_storage_op", f)
            .map_err(|e| e.to_string())?;
    }

    // 6b. History API (`pushState`, `replaceState`, `go`), URL resolution, and `<form>` entry serialization
    {
        let st_c = Arc::clone(doc_state);
        let f_hist = Function::new(
            ctx.clone(),
            move |op: String, arg1: String, arg2: String| -> String {
                let Ok(mut st) = st_c.lock() else {
                    return "ERR:InvalidStateError".to_string();
                };
                match op.as_str() {
                    "push" | "replace" => {
                        let cur_origin = extract_origin(&st.url);
                        let next_url = if arg2.is_empty() {
                            st.url.clone()
                        } else {
                            resolve_url(&st.url, &arg2)
                        };
                        let next_origin = extract_origin(&next_url);
                        if st.url != "about:blank" && cur_origin != next_origin {
                            return "ERR:SecurityError: cross-origin history state URL".to_string();
                        }
                        let state_json = if arg1.is_empty() {
                            "null".to_string()
                        } else {
                            arg1
                        };
                        let epoch = st.current_doc_epoch;
                        st.url = next_url.clone();
                        let cur_idx = st.history_idx;
                        if op == "push" {
                            let keep = cur_idx + 1;
                            st.history.truncate(keep);
                            st.history.push(crate::HistoryEntry {
                                url: next_url,
                                state_json,
                                doc_epoch: epoch,
                            });
                            st.history_idx = st.history.len() - 1;
                        } else if let Some(cur) = st.history.get_mut(cur_idx) {
                            cur.url = next_url;
                            cur.state_json = state_json;
                        }
                        "OK".to_string()
                    }
                    "go" => {
                        let delta: isize = arg1.parse().unwrap_or(0);
                        if delta == 0 {
                            let cur_url = st.url.clone();
                            st.pending_history_nav_url = Some(cur_url);
                            return json!({ "moved": true, "sameDoc": false, "state": null })
                                .to_string();
                        }
                        let target = (st.history_idx as isize) + delta;
                        if target < 0 || (target as usize) >= st.history.len() {
                            return json!({ "moved": false, "sameDoc": false, "state": null })
                                .to_string();
                        }
                        let idx = target as usize;
                        st.history_idx = idx;
                        let entry = st.history[idx].clone();
                        let same = entry.doc_epoch == st.current_doc_epoch;
                        if same {
                            st.url = entry.url;
                            let parsed_state: Value =
                                serde_json::from_str(&entry.state_json).unwrap_or(Value::Null);
                            json!({ "moved": true, "sameDoc": true, "state": parsed_state })
                                .to_string()
                        } else {
                            st.pending_history_nav_url = Some(entry.url);
                            json!({ "moved": true, "sameDoc": false, "state": null }).to_string()
                        }
                    }
                    _ => "ERR:Unsupported".to_string(),
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_history_op", f_hist)
            .map_err(|e| e.to_string())?;

        let st_url = Arc::clone(doc_state);
        let f_url = Function::new(
            ctx.clone(),
            move |raw: String, base_opt: String| -> String {
                let base = if base_opt.is_empty() {
                    st_url
                        .lock()
                        .ok()
                        .map(|s| s.url.clone())
                        .unwrap_or_else(|| "http://localhost/".into())
                } else {
                    base_opt
                };
                resolve_url(&base, &raw)
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_resolve_url", f_url)
            .map_err(|e| e.to_string())?;

        let st_form = Arc::clone(doc_state);
        let f_entries = Function::new(
            ctx.clone(),
            move |form_nid: u32, submitter_nid: Option<u32>| -> String {
                let Ok(st) = st_form.lock() else {
                    return "[]".to_string();
                };
                let pairs = st.dom.collect_form_entries(form_nid, submitter_nid);
                serde_json::to_string(&pairs).unwrap_or_else(|_| "[]".into())
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_form_entries", f_entries)
            .map_err(|e| e.to_string())?;

        let st_qsub = Arc::clone(doc_state);
        let f_qsub = Function::new(
            ctx.clone(),
            move |form_nid: u32, submitter_nid: Option<u32>| {
                if let Ok(mut st) = st_qsub.lock() {
                    st.pending_form_submit = Some((form_nid, submitter_nid));
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_queue_form_submit", f_qsub)
            .map_err(|e| e.to_string())?;
    }

    // 7. `@media` query evaluator (`window.matchMedia`)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(ctx.clone(), move |query: String| -> bool {
            let media = st_c.lock().ok().map(|s| s.dom.media).unwrap_or_default();
            eval_media_query(query.trim().to_ascii_lowercase().as_str(), media)
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_match_media", f)
            .map_err(|e| e.to_string())?;
    }

    // 8. Base64 (`atob` / `btoa`)
    {
        let f_btoa = Function::new(ctx.clone(), |s: String| -> String {
            base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_btoa", f_btoa)
            .map_err(|e| e.to_string())?;

        let f_atob = Function::new(ctx.clone(), |s: String| -> Option<String> {
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned())
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_atob", f_atob)
            .map_err(|e| e.to_string())?;
    }

    // 9. In-page `fetch()` over `papz-wire::WireClient` (SOP/CORS + CSP `connect-src` + Mixed Content + SSRF + RFC 6265bis)
    {
        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let rt_c = Arc::clone(io_rt);
        let f = Function::new(
            ctx.clone(),
            move |method: String,
                  raw_url: String,
                  headers_json: String,
                  body_opt: Option<String>,
                  mode_str: String,
                  creds_str: String|
                  -> String {
                let (base_url, offline, csp, referrer_policy) = st_c
                    .lock()
                    .ok()
                    .map(|s| (s.url.clone(), s.offline, s.csp.clone(), s.referrer_policy))
                    .unwrap_or_else(|| {
                        (
                            "about:blank".into(),
                            false,
                            papz_wire::security_headers::CspPolicySet::default(),
                            papz_wire::security_headers::ReferrerPolicy::default(),
                        )
                    });
                let target_url = resolve_url(&base_url, &raw_url);
                if offline && !target_url.starts_with("data:") {
                    return json!({ "error": "TypeError: Failed to fetch: offline" }).to_string();
                }
                if is_blocked_mixed_content(&base_url, &target_url, true) {
                    return json!({ "error": "TypeError: Mixed Content blocked active fetch" })
                        .to_string();
                }
                if !csp.allows_url("connect-src", &base_url, &target_url, None) {
                    return json!({ "error": "TypeError: Refused to connect due to Content Security Policy" })
                        .to_string();
                }
                let mut hdrs: Vec<(String, String)> = Vec::new();
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&headers_json) {
                    for (k, v) in map {
                        if let Some(sv) = v.as_str() {
                            hdrs.push((k, sv.to_string()));
                        }
                    }
                }
                let mode = match mode_str.to_ascii_lowercase().as_str() {
                    "no-cors" => FetchMode::NoCors,
                    "same-origin" => FetchMode::SameOrigin,
                    _ => FetchMode::Cors,
                };
                let credentials = match creds_str.to_ascii_lowercase().as_str() {
                    "omit" => FetchCredentials::Omit,
                    "include" => FetchCredentials::Include,
                    _ => FetchCredentials::SameOrigin,
                };
                let fetch_ctx = WireFetchContext {
                    initiator_url: Some(base_url),
                    mode,
                    credentials,
                    dest: "fetch".to_string(),
                    referrer_policy,
                };
                let body_bytes = body_opt.map(String::into_bytes);
                let res = rt_c.block_on(wire_c.fetch_with_context(
                    &method,
                    &target_url,
                    &hdrs,
                    body_bytes.as_deref(),
                    true,
                    &fetch_ctx,
                    Duration::from_secs(10),
                ));
                match res {
                    Ok(resp) => {
                        if resp.status == 0 {
                            return json!({
                                "type": "opaque",
                                "ok": false,
                                "status": 0,
                                "statusText": "",
                                "url": "",
                                "headers": {},
                                "body": "",
                            })
                            .to_string();
                        }
                        let mut hmap = serde_json::Map::new();
                        for (k, v) in resp.headers {
                            hmap.insert(k.to_ascii_lowercase(), Value::String(v));
                        }
                        if !resp.content_type.is_empty() && !hmap.contains_key("content-type") {
                            hmap.insert("content-type".into(), Value::String(resp.content_type));
                        }
                        json!({
                            "type": "basic",
                            "ok": (200..300).contains(&resp.status),
                            "status": resp.status,
                            "statusText": resp.status_text,
                            "url": resp.final_url,
                            "headers": hmap,
                            "body": String::from_utf8_lossy(&resp.body),
                        })
                        .to_string()
                    }
                    Err(e) => json!({ "error": format!("TypeError: {e}") }).to_string(),
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_fetch_sync", f)
            .map_err(|e| e.to_string())?;
    }

    // 10. Real SSRF-validated `tokio-tungstenite` WebSockets (`__papz_ws_open`, `__papz_ws_send`, `__papz_ws_close`)
    {
        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let rt_c = Arc::clone(io_rt);
        let senders_c = Arc::clone(ws_senders);
        let events_c = Arc::clone(ws_events);
        let id_gen = Arc::clone(next_ws_id);

        let f_open = Function::new(ctx.clone(), move |raw_url: String| -> u32 {
            let ws_id = id_gen.fetch_add(1, Ordering::Relaxed);
            let (base_url, csp) = st_c
                .lock()
                .ok()
                .map(|s| (s.url.clone(), s.csp.clone()))
                .unwrap_or_else(|| {
                    (
                        "http://localhost/".into(),
                        papz_wire::security_headers::CspPolicySet::default(),
                    )
                });
            let resolved = if raw_url.starts_with("ws://") || raw_url.starts_with("wss://") {
                raw_url
            } else {
                let http_resolved = resolve_url(&base_url, &raw_url);
                if let Some(rest) = http_resolved.strip_prefix("https://") {
                    format!("wss://{rest}")
                } else if let Some(rest) = http_resolved.strip_prefix("http://") {
                    format!("ws://{rest}")
                } else {
                    http_resolved
                }
            };
            // Block insecure `ws://` from `https://` pages (non-loopback) and enforce CSP `connect-src`.
            let blocked_ws_mixed = base_url.starts_with("https://")
                && resolved.starts_with("ws://")
                && ParsedUrl::parse_http(&resolved.replacen("ws://", "http://", 1))
                    .is_ok_and(|u| !is_loopback_host(&u.host));
            if blocked_ws_mixed || !csp.allows_url("connect-src", &base_url, &resolved, None) {
                push_ws_event(&events_c, ws_id, "error", "WebSocket blocked by security policy".into());
                push_ws_event(&events_c, ws_id, "close", String::new());
                return ws_id;
            }

            let (out_tx, mut out_rx) = tokio_mpsc::unbounded_channel::<WsMessage>();
            if let Ok(mut g) = senders_c.lock() {
                g.insert(ws_id, out_tx);
            }

            let wire_task = Arc::clone(&wire_c);
            let ev_task = Arc::clone(&events_c);
            let senders_cleanup = Arc::clone(&senders_c);

            rt_c.spawn(async move {
                let stream_res = wire_task.connect_ws_stream(&resolved).await;
                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        push_ws_event(&ev_task, ws_id, "error", e.to_string());
                        push_ws_event(&ev_task, ws_id, "close", String::new());
                        return;
                    }
                };
                let Ok((ws_stream, _)) = tokio_tungstenite::client_async(&resolved, stream).await
                else {
                    push_ws_event(&ev_task, ws_id, "error", "WebSocket handshake failed".into());
                    push_ws_event(&ev_task, ws_id, "close", String::new());
                    return;
                };
                push_ws_event(&ev_task, ws_id, "open", String::new());

                let (mut sink, mut source) = ws_stream.split();
                loop {
                    tokio::select! {
                        Some(outbound) = out_rx.recv() => {
                            let is_close = matches!(outbound, WsMessage::Close(_));
                            if sink.send(outbound).await.is_err() || is_close {
                                break;
                            }
                        }
                        inbound_opt = source.next() => {
                            match inbound_opt {
                                Some(Ok(WsMessage::Text(txt))) => {
                                    push_ws_event(&ev_task, ws_id, "message", txt.to_string());
                                }
                                Some(Ok(WsMessage::Binary(bin))) => {
                                    push_ws_event(&ev_task, ws_id, "message", String::from_utf8_lossy(&bin).into_owned());
                                }
                                Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                                _ => {}
                            }
                        }
                    }
                }
                if let Ok(mut g) = senders_cleanup.lock() {
                    g.remove(&ws_id);
                }
                push_ws_event(&ev_task, ws_id, "close", String::new());
            });
            ws_id
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_ws_open", f_open)
            .map_err(|e| e.to_string())?;
    }

    {
        let senders_c = Arc::clone(ws_senders);
        let rt_c = Arc::clone(io_rt);
        let events_c = Arc::clone(ws_events);
        let f_send = Function::new(ctx.clone(), move |ws_id: u32, msg: String| -> bool {
            let sent = senders_c
                .lock()
                .ok()
                .and_then(|g| g.get(&ws_id).cloned())
                .is_some_and(|tx| tx.send(WsMessage::Text(msg)).is_ok());
            if sent {
                // Allow loopback WS servers to echo within sub-millisecond turns.
                rt_c.block_on(async {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                });
                let _ = &events_c;
            }
            sent
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_ws_send", f_send)
            .map_err(|e| e.to_string())?;
    }

    {
        let senders_c = Arc::clone(ws_senders);
        let f_close = Function::new(ctx.clone(), move |ws_id: u32| {
            if let Ok(mut g) = senders_c.lock() {
                if let Some(tx) = g.remove(&ws_id) {
                    let _ = tx.send(WsMessage::Close(None));
                }
            }
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_ws_close", f_close)
            .map_err(|e| e.to_string())?;
    }

    Ok(globals)
}

fn push_ws_event(
    queue: &Arc<Mutex<Vec<WsInboundEvent>>>,
    ws_id: u32,
    kind: &'static str,
    data: String,
) {
    if let Ok(mut g) = queue.lock() {
        if g.len() < 256 {
            g.push(WsInboundEvent { ws_id, kind, data });
        }
    }
}

fn is_descendant_of(dom: &papz_dom::ArenaDom, mut node: u32, ancestor: u32) -> bool {
    if node == ancestor {
        return false;
    }
    while node != 0 && node != NONE_ID {
        let p = dom.slots[node as usize].parent;
        if p == ancestor {
            return true;
        }
        node = p;
    }
    false
}

fn extract_origin(url: &str) -> String {
    papz_wire::ParsedUrl::parse_http(url)
        .map(|u| u.origin())
        .unwrap_or_else(|_| "null".to_string())
}

const DOM_BRIDGE_JS: &str = r#"
(native) => {
  const {
    __papz_log, __papz_doc_meta, __papz_meta_changed, __papz_scroll_dims,
    __papz_get_scroll, __papz_set_scroll,
    __papz_node_info, __papz_node_parent, __papz_node_children,
    __papz_get_attr, __papz_set_attr, __papz_rem_attr,
    __papz_get_text, __papz_set_text, __papz_get_box, __papz_get_style,
    __papz_query, __papz_create_el, __papz_create_text,
    __papz_append_child, __papz_insert_before, __papz_detach,
    __papz_clear_children, __papz_clone_node, __papz_parse_fragment, __papz_dom_mut,
    __papz_storage_snapshot, __papz_storage_op, __papz_history_op,
    __papz_resolve_url, __papz_form_entries, __papz_queue_form_submit,
    __papz_match_media, __papz_btoa, __papz_atob, __papz_fetch_sync,
    __papz_ws_open, __papz_ws_send, __papz_ws_close,
  } = native;

  // Snapshot core JS intrinsics before any untrusted page script runs (prototype-pollution defense).
  const _jsonParse = JSON.parse;
  const _jsonStringify = JSON.stringify;
  const _objectEntries = Object.entries;
  const _Map = Map;
  const _Set = Set;
  const _Promise = Promise;

  const wrappers = new _Map();
  const observers = new _Set();
  const wsInstances = new _Map();
  let meta = _jsonParse(__papz_doc_meta());
  let storageOrigin = null;
  const localMap = new _Map();
  const sessionMap = new _Map();

  const syncStorageMaps = (nextOrigin) => {
    if (storageOrigin === nextOrigin) return;
    storageOrigin = nextOrigin;
    localMap.clear();
    sessionMap.clear();
    const lsFlat = __papz_storage_snapshot(false);
    for (let i = 0; i + 1 < lsFlat.length; i += 2) localMap.set(lsFlat[i], lsFlat[i + 1]);
    const ssFlat = __papz_storage_snapshot(true);
    for (let i = 0; i + 1 < ssFlat.length; i += 2) sessionMap.set(ssFlat[i], ssFlat[i + 1]);
  };

  const queueMutationRecord = (record) => {
    for (const obs of observers) {
      if (obs._matches(record)) {
        obs._records.push(record);
        if (!obs._scheduled) {
          obs._scheduled = true;
          Promise.resolve().then(() => {
            obs._scheduled = false;
            if (obs._records.length) {
              const batch = obs._records.splice(0);
              obs._cb(batch, obs);
            }
          });
        }
      }
    }
  };

  class EventTargetPolyfill {
    constructor() { this.__listeners = null; }
    addEventListener(type, fn, opts) {
      if (typeof fn !== 'function') return;
      const t = String(type);
      if (!this.__listeners) this.__listeners = new Map();
      if (!this.__listeners.has(t)) this.__listeners.set(t, []);
      const list = this.__listeners.get(t);
      const once = Boolean(opts && typeof opts === 'object' && opts.once);
      if (!list.some(e => e.fn === fn)) list.push({ fn, once });
    }
    removeEventListener(type, fn) {
      if (!this.__listeners) return;
      const list = this.__listeners.get(String(type));
      if (!list) return;
      const idx = list.findIndex(e => e.fn === fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    dispatchEvent(ev) {
      if (!ev || !ev.type) return true;
      if (!ev.target) ev.target = this;
      const path = [this];
      if (ev.bubbles) {
        let cur = this.parentElement;
        while (cur) { path.push(cur); cur = cur.parentElement; }
        if (this !== globalThis.document && this !== globalThis) path.push(globalThis.document, globalThis);
      }
      for (const node of path) {
        ev.currentTarget = node;
        const list = node.__listeners && node.__listeners.get(ev.type);
        if (list) {
          for (const entry of [...list]) {
            if (entry.once) node.removeEventListener(ev.type, entry.fn);
            entry.fn.call(node, ev);
            if (ev.__stopImmediate) break;
          }
        }
        const inlineProp = node['on' + ev.type];
        if (typeof inlineProp === 'function') {
          if (inlineProp.call(node, ev) === false) ev.preventDefault();
        } else if (node.__nid && (ev.type === 'click' || ev.type === 'submit' || ev.type === 'input' || ev.type === 'change')) {
          const inlineCode = node.getAttribute && node.getAttribute('on' + ev.type);
          if (inlineCode) {
            if ((new Function('event', inlineCode)).call(node, ev) === false) ev.preventDefault();
          }
        }
        if (ev.__stopped) break;
      }
      return !ev.defaultPrevented;
    }
  }

  globalThis.EventTarget = EventTargetPolyfill;
  globalThis.Event = class Event {
    constructor(type, opts = {}) {
      this.type = String(type);
      this.bubbles = Boolean(opts.bubbles);
      this.cancelable = opts.cancelable !== false;
      this.defaultPrevented = false;
      this.target = null;
      this.currentTarget = null;
      this.__stopped = false;
      this.__stopImmediate = false;
    }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true; }
    stopPropagation() { this.__stopped = true; }
    stopImmediatePropagation() { this.__stopped = true; this.__stopImmediate = true; }
  };
  globalThis.CustomEvent = class CustomEvent extends globalThis.Event {
    constructor(type, opts = {}) { super(type, opts); this.detail = opts.detail ?? null; }
    initCustomEvent(type, bubbles, cancelable, detail) {
      this.type = String(type);
      this.bubbles = Boolean(bubbles);
      this.cancelable = Boolean(cancelable);
      this.detail = detail ?? null;
    }
  };
  globalThis.PopStateEvent = class PopStateEvent extends globalThis.Event {
    constructor(type, opts = {}) {
      super(type, { bubbles: opts.bubbles ?? false, cancelable: opts.cancelable ?? false });
      this.state = opts.state ?? null;
    }
  };
  globalThis.SubmitEvent = class SubmitEvent extends globalThis.Event {
    constructor(type, opts = {}) {
      super(type, { bubbles: opts.bubbles ?? true, cancelable: opts.cancelable ?? true });
      this.submitter = opts.submitter ?? null;
    }
  };
  globalThis.MouseEvent = class MouseEvent extends globalThis.Event {
    constructor(type, opts = {}) {
      super(type, { bubbles: opts.bubbles ?? true, cancelable: true });
      this.clientX = opts.clientX ?? 0;
      this.clientY = opts.clientY ?? 0;
      this.button = opts.button ?? 0;
    }
  };
  globalThis.KeyboardEvent = class KeyboardEvent extends globalThis.Event {
    constructor(type, opts = {}) {
      super(type, { bubbles: opts.bubbles ?? true, cancelable: true });
      this.key = opts.key ?? '';
      this.code = opts.code ?? '';
    }
  };

  globalThis.MutationObserver = class MutationObserver {
    constructor(cb) { this._cb = cb; this._targets = []; this._records = []; this._scheduled = false; }
    observe(target, opts = {}) {
      this._targets.push({ target, opts });
      observers.add(this);
    }
    disconnect() { this._targets = []; observers.delete(this); }
    takeRecords() { return this._records.splice(0); }
    _matches(rec) {
      return this._targets.some(({ target, opts }) => {
        if (target === rec.target) return true;
        if (opts.subtree && rec.target && rec.target.parentElement) {
          let p = rec.target.parentElement;
          while (p) { if (p === target) return true; p = p.parentElement; }
        }
        return false;
      });
    }
  };

  const toKebab = (s) => String(s).replace(/[A-Z]/g, m => '-' + m.toLowerCase());
  const normalizeCssProp = (s) => {
    const str = String(s).trim();
    return str.startsWith('--') ? str : toKebab(str).toLowerCase();
  };
  const parseStyleMap = (raw) => {
    const map = new _Map();
    for (const part of String(raw || '').split(';')) {
      const idx = part.indexOf(':');
      if (idx > 0) {
        const rawKey = part.slice(0, idx).trim();
        const key = rawKey.startsWith('--') ? rawKey : rawKey.toLowerCase();
        map.set(key, part.slice(idx + 1).trim());
      }
    }
    return map;
  };
  const serializeStyleMap = (map) => [...map.entries()].map(([a, b]) => `${a}: ${b}`).join('; ');

  // Single shared `DomNode` prototype enabling QuickJS-ng Polymorphic Inline Caching (PIC).
  class DomNode extends EventTargetPolyfill {
    constructor(nid, tag, nodeType) {
      super();
      this.__nid = nid;
      this.nodeType = nodeType;
      this.tagName = tag;
      this.nodeName = tag;
      this.shadowRoot = null;
      this._styleProxy = null;
      this._datasetProxy = null;
      this._classList = null;
      this._scrollTop = 0;
      this._scrollLeft = 0;
    }
    get isConnected() {
      if (this.__nid === 0 || this.tagName === 'HTML') return true;
      const p = __papz_node_parent(this.__nid);
      return p !== null && p !== undefined;
    }
    get id() { return __papz_get_attr(this.__nid, 'id') ?? ''; }
    set id(v) { this.setAttribute('id', v); }
    get className() { return __papz_get_attr(this.__nid, 'class') ?? ''; }
    set className(v) { this.setAttribute('class', v); }
    get name() { return __papz_get_attr(this.__nid, 'name') ?? ''; }
    get href() { return __papz_get_attr(this.__nid, 'href') ?? ''; }
    set href(v) { this.setAttribute('href', v); }
    get action() { return __papz_get_attr(this.__nid, 'action') || meta.url || ''; }
    set action(v) { this.setAttribute('action', v); }
    get method() { return (__papz_get_attr(this.__nid, 'method') || 'get').toLowerCase(); }
    set method(v) { this.setAttribute('method', v); }
    get elements() { return this.querySelectorAll('input, select, textarea, button'); }
    submit() {
      if (this.tagName === 'FORM') __papz_queue_form_submit(this.__nid, null);
    }
    requestSubmit(submitter = null) {
      if (this.tagName !== 'FORM') return;
      const ev = new globalThis.SubmitEvent('submit', { bubbles: true, cancelable: true, submitter });
      if (this.dispatchEvent(ev)) {
        const subId = (submitter && submitter.__nid !== undefined) ? submitter.__nid : null;
        __papz_queue_form_submit(this.__nid, subId);
      }
    }
    get disabled() { return this.hasAttribute('disabled'); }
    set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
    get hidden() { return this.hasAttribute('hidden'); }
    set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
    get nodeValue() { return this.nodeType === 3 ? __papz_get_text(this.__nid) : null; }
    get textContent() { return __papz_get_text(this.__nid); }
    set textContent(v) {
      __papz_set_text(this.__nid, String(v ?? ''));
      if (observers.size) queueMutationRecord({ type: 'childList', target: this });
    }
    get innerText() { return this.textContent; }
    set innerText(v) { this.textContent = v; }
    get innerHTML() { return this.textContent; }
    set innerHTML(v) {
      __papz_dom_mut(this.__nid, 'innerHTML', String(v ?? ''), '');
      if (observers.size) queueMutationRecord({ type: 'childList', target: this });
    }
    get value() { return __papz_get_attr(this.__nid, 'value') ?? ''; }
    set value(v) { __papz_dom_mut(this.__nid, 'value', String(v ?? ''), ''); }
    get checked() { return Boolean(__papz_dom_mut(this.__nid, 'getChecked', '', '')); }
    set checked(v) { __papz_dom_mut(this.__nid, 'checked', v ? 'true' : 'false', ''); }
    get selected() { return this.checked || this.hasAttribute('selected'); }
    set selected(v) {
      const b = Boolean(v);
      this.checked = b;
      if (b && this.parentElement && this.parentElement.tagName === 'SELECT') {
        this.parentElement.value = this.getAttribute('value') || (this.textContent || '').trim();
      }
    }
    get multiple() { return this.hasAttribute('multiple'); }
    get options() { return this.querySelectorAll('option'); }
    get parentElement() {
      const pid = __papz_node_parent(this.__nid);
      return (pid === null || pid === undefined) ? null : wrapNode(pid);
    }
    get parentNode() { return this.parentElement; }
    get childNodes() { return __papz_node_children(this.__nid, false).map(id => wrapNode(id)).filter(Boolean); }
    get children() { return __papz_node_children(this.__nid, true).map(id => wrapNode(id)).filter(Boolean); }
    get firstElementChild() { const ids = __papz_node_children(this.__nid, true); return ids.length ? wrapNode(ids[0]) : null; }
    get lastElementChild() { const ids = __papz_node_children(this.__nid, true); return ids.length ? wrapNode(ids[ids.length - 1]) : null; }
    get nextElementSibling() {
      const p = this.parentElement;
      if (!p) return null;
      const sibs = p.children;
      const i = sibs.indexOf(this);
      return (i >= 0 && i + 1 < sibs.length) ? sibs[i + 1] : null;
    }
    get previousElementSibling() {
      const p = this.parentElement;
      if (!p) return null;
      const sibs = p.children;
      const i = sibs.indexOf(this);
      return i > 0 ? sibs[i - 1] : null;
    }
    get classList() {
      if (!this._classList) {
        const self = this;
        this._classList = {
          _set() { return new Set((self.className || '').split(/\s+/).filter(Boolean)); },
          contains(c) { return this._set().has(String(c)); },
          add(...cs) { const s = this._set(); cs.forEach(c => s.add(String(c))); self.className = [...s].join(' '); },
          remove(...cs) { const s = this._set(); cs.forEach(c => s.delete(String(c))); self.className = [...s].join(' '); },
          toggle(c, force) {
            const s = this._set(), k = String(c);
            const next = force !== undefined ? Boolean(force) : !s.has(k);
            if (next) s.add(k); else s.delete(k);
            self.className = [...s].join(' ');
            return next;
          },
        };
      }
      return this._classList;
    }
    get style() {
      if (!this._styleProxy) {
        const self = this;
        const getPropertyValue = (name) => {
          const k = normalizeCssProp(name);
          const map = parseStyleMap(self.getAttribute('style') || '');
          const v = map.get(k);
          if (v === undefined) return '';
          return v.replace(/\s*!important\s*$/i, '').trim();
        };
        const setProperty = (name, value, priority = '') => {
          const k = normalizeCssProp(name);
          const map = parseStyleMap(self.getAttribute('style') || '');
          const sv = (value === null || value === undefined) ? '' : String(value).trim();
          if (!sv) {
            map.delete(k);
          } else {
            const prio = String(priority || '').trim().toLowerCase() === 'important' ? ' !important' : '';
            map.set(k, sv + prio);
          }
          self.setAttribute('style', serializeStyleMap(map));
        };
        const removeProperty = (name) => {
          const k = normalizeCssProp(name);
          const map = parseStyleMap(self.getAttribute('style') || '');
          const prev = map.get(k) || '';
          if (map.delete(k)) {
            self.setAttribute('style', serializeStyleMap(map));
          }
          return prev.replace(/\s*!important\s*$/i, '').trim();
        };
        this._styleProxy = new Proxy({}, {
          get(_t, prop) {
            if (typeof prop !== 'string') return '';
            if (prop === 'setProperty') return setProperty;
            if (prop === 'getPropertyValue') return getPropertyValue;
            if (prop === 'removeProperty') return removeProperty;
            if (prop === 'cssText') return self.getAttribute('style') || '';
            return getPropertyValue(prop);
          },
          set(_t, prop, val) {
            if (typeof prop !== 'string') return true;
            if (prop === 'cssText') { self.setAttribute('style', String(val)); return true; }
            setProperty(prop, val);
            return true;
          },
        });
      }
      return this._styleProxy;
    }
    get dataset() {
      if (!this._datasetProxy) {
        const self = this;
        this._datasetProxy = new Proxy({}, {
          get(_t, prop) {
            if (typeof prop !== 'string') return undefined;
            const v = self.getAttribute('data-' + toKebab(prop));
            return v === null ? undefined : v;
          },
          set(_t, prop, val) {
            if (typeof prop === 'string') self.setAttribute('data-' + toKebab(prop), String(val));
            return true;
          },
        });
      }
      return this._datasetProxy;
    }
    getAttribute(k) { return __papz_get_attr(this.__nid, String(k)) ?? null; }
    setAttribute(k, v) {
      const sk = String(k);
      __papz_set_attr(this.__nid, sk, String(v));
      if (observers.size) queueMutationRecord({ type: 'attributes', target: this, attributeName: sk.toLowerCase() });
    }
    removeAttribute(k) {
      const sk = String(k);
      __papz_rem_attr(this.__nid, sk);
      if (observers.size) queueMutationRecord({ type: 'attributes', target: this, attributeName: sk.toLowerCase() });
    }
    hasAttribute(k) { return __papz_get_attr(this.__nid, String(k)) !== null && __papz_get_attr(this.__nid, String(k)) !== undefined; }
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11 && Array.isArray(child._fragChildren)) {
        const kids = child._fragChildren.splice(0);
        for (const k of kids) this.appendChild(k);
        return child;
      }
      if (child.__nid === undefined) return child;
      __papz_append_child(this.__nid, child.__nid);
      if (observers.size) queueMutationRecord({ type: 'childList', target: this, addedNodes: [child] });
      return child;
    }
    insertBefore(newChild, refChild) {
      if (!newChild) return newChild;
      if (newChild.nodeType === 11 && Array.isArray(newChild._fragChildren)) {
        const kids = newChild._fragChildren.splice(0);
        for (const k of kids) this.insertBefore(k, refChild);
        return newChild;
      }
      if (newChild.__nid === undefined) return newChild;
      const refId = (refChild && refChild.__nid !== undefined) ? refChild.__nid : null;
      __papz_insert_before(this.__nid, newChild.__nid, refId);
      if (observers.size) queueMutationRecord({ type: 'childList', target: this, addedNodes: [newChild] });
      return newChild;
    }
    removeChild(child) {
      if (!child || child.__nid === undefined) return child;
      __papz_detach(child.__nid);
      if (observers.size) queueMutationRecord({ type: 'childList', target: this, removedNodes: [child] });
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (n === undefined || n === null) continue;
        if (n instanceof DomNode) this.appendChild(n);
        else this.appendChild(globalThis.document.createTextNode(String(n)));
      }
    }
    prepend(...nodes) {
      const first = this.childNodes[0] || null;
      for (const n of nodes) {
        if (n === undefined || n === null) continue;
        const child = (n instanceof DomNode) ? n : globalThis.document.createTextNode(String(n));
        this.insertBefore(child, first);
      }
    }
    replaceChildren(...nodes) {
      __papz_clear_children(this.__nid);
      for (const n of nodes) {
        if (n === undefined || n === null) continue;
        if (n instanceof DomNode) this.appendChild(n);
        else this.appendChild(globalThis.document.createTextNode(String(n)));
      }
      if (observers.size) queueMutationRecord({ type: 'childList', target: this });
    }
    contains(other) {
      let cur = other;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode || null;
      }
      return false;
    }
    cloneNode(deep = false) {
      const nid = __papz_clone_node(this.__nid, Boolean(deep));
      return (nid === null || nid === undefined) ? null : wrapNode(nid);
    }
    remove() { __papz_detach(this.__nid); }
    matches(sel) { return Boolean(__papz_dom_mut(this.__nid, 'matches', String(sel), '')); }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (cur.matches(sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    get isContentEditable() {
      const v = this.getAttribute('contenteditable');
      return v === '' || v === 'true';
    }
    get scrollTop() { return this._scrollTop; }
    set scrollTop(v) { this._scrollTop = Math.max(0, Number(v) || 0); }
    get scrollLeft() { return this._scrollLeft; }
    set scrollLeft(v) { this._scrollLeft = Math.max(0, Number(v) || 0); }
    get clientWidth() { return __papz_get_box(this.__nid)[2] || 0; }
    get clientHeight() { return __papz_get_box(this.__nid)[3] || 0; }
    get offsetWidth() { return this.clientWidth; }
    get offsetHeight() { return this.clientHeight; }
    get scrollWidth() { return this.clientWidth; }
    get scrollHeight() { return this.clientHeight; }
    getBoundingClientRect() {
      const [x, y, width, height] = __papz_get_box(this.__nid);
      return { x, y, left: x, top: y, right: x + width, bottom: y + height, width, height };
    }
    getClientRects() { return [this.getBoundingClientRect()]; }
    scrollIntoView() {}
    focus() { __papz_dom_mut(this.__nid, 'focus', '', ''); globalThis.document.activeElement = this; }
    blur() { if (globalThis.document.activeElement === this) globalThis.document.activeElement = globalThis.document.body; }
    select() {}
    setPointerCapture() {}
    releasePointerCapture() {}
    click() { this.dispatchEvent(new globalThis.MouseEvent('click', { bubbles: true })); }
    querySelector(sel) {
      const ids = __papz_query(this.__nid, String(sel), true);
      return ids.length ? wrapNode(ids[0]) : null;
    }
    querySelectorAll(sel) {
      return __papz_query(this.__nid, String(sel), false).map(id => wrapNode(id)).filter(Boolean);
    }
  }

  DomNode.ELEMENT_NODE = 1;
  DomNode.TEXT_NODE = 3;
  DomNode.DOCUMENT_NODE = 9;
  DomNode.DOCUMENT_FRAGMENT_NODE = 11;

  class DocumentFragment extends DomNode {
    constructor() {
      super(-1, '#document-fragment', 11);
      this._fragChildren = [];
    }
    get childNodes() { return [...this._fragChildren]; }
    get children() { return this._fragChildren.filter(n => n && n.nodeType === 1); }
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11 && Array.isArray(child._fragChildren)) {
        for (const k of child._fragChildren.splice(0)) this._fragChildren.push(k);
        return child;
      }
      this._fragChildren.push(child);
      return child;
    }
    insertBefore(newChild, refChild) {
      if (!newChild) return newChild;
      const idx = refChild ? this._fragChildren.indexOf(refChild) : -1;
      const items = (newChild.nodeType === 11 && Array.isArray(newChild._fragChildren))
        ? newChild._fragChildren.splice(0)
        : [newChild];
      if (idx >= 0) this._fragChildren.splice(idx, 0, ...items);
      else this._fragChildren.push(...items);
      return newChild;
    }
    replaceChildren(...nodes) {
      this._fragChildren.length = 0;
      this.append(...nodes);
    }
    cloneNode(deep = false) {
      const copy = new DocumentFragment();
      if (deep) {
        for (const k of this._fragChildren) {
          if (k && typeof k.cloneNode === 'function') copy.appendChild(k.cloneNode(true));
        }
      }
      return copy;
    }
  }

  globalThis.Node = DomNode;
  globalThis.Element = DomNode;
  globalThis.HTMLElement = DomNode;
  globalThis.SVGElement = DomNode;
  globalThis.DocumentFragment = DocumentFragment;

  globalThis.DOMParser = class DOMParser {
    parseFromString(str, _type = 'text/html') {
      const rootId = __papz_parse_fragment(String(str ?? ''));
      const rootEl = (rootId === null || rootId === undefined) ? null : wrapNode(rootId);
      return {
        nodeType: 9,
        documentElement: rootEl,
        body: rootEl,
        querySelector: (sel) => rootEl ? rootEl.querySelector(sel) : null,
        querySelectorAll: (sel) => rootEl ? rootEl.querySelectorAll(sel) : [],
      };
    }
  };

  globalThis.ResizeObserver = class ResizeObserver {
    constructor(cb) { this._cb = cb; this._observed = new _Set(); }
    observe(target) {
      if (!target || this._observed.has(target)) return;
      this._observed.add(target);
      if (typeof this._cb === 'function') {
        _Promise.resolve().then(() => {
          if (!this._observed.has(target)) return;
          const rect = typeof target.getBoundingClientRect === 'function'
            ? target.getBoundingClientRect()
            : { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 };
          this._cb([{ target, contentRect: rect }], this);
        });
      }
    }
    unobserve(target) { this._observed.delete(target); }
    disconnect() { this._observed.clear(); }
  };

  globalThis.IntersectionObserver = class IntersectionObserver {
    constructor(cb) { this._cb = cb; this._observed = new _Set(); }
    observe(target) {
      if (!target || this._observed.has(target)) return;
      this._observed.add(target);
      if (typeof this._cb === 'function') {
        _Promise.resolve().then(() => {
          if (!this._observed.has(target)) return;
          const rect = typeof target.getBoundingClientRect === 'function'
            ? target.getBoundingClientRect()
            : { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 };
          this._cb([{ target, isIntersecting: true, intersectionRatio: 1, boundingClientRect: rect }], this);
        });
      }
    }
    unobserve(target) { this._observed.delete(target); }
    disconnect() { this._observed.clear(); }
  };

  globalThis.Blob = class Blob {
    constructor(parts = [], opts = {}) {
      this._parts = Array.isArray(parts) ? parts : [parts];
      this.type = String((opts && opts.type) || '').toLowerCase();
      let total = 0;
      for (const p of this._parts) {
        if (typeof p === 'string') total += new globalThis.TextEncoder().encode(p).length;
        else if (p instanceof Uint8Array) total += p.byteLength;
        else if (p instanceof ArrayBuffer) total += p.byteLength;
        else if (p instanceof Blob) total += p.size;
      }
      this.size = total;
    }
    async text() {
      const dec = new globalThis.TextDecoder();
      let out = '';
      for (const p of this._parts) {
        if (typeof p === 'string') out += p;
        else if (p instanceof Uint8Array) out += dec.decode(p);
        else if (p instanceof ArrayBuffer) out += dec.decode(new Uint8Array(p));
        else if (p instanceof Blob) out += await p.text();
      }
      return out;
    }
    async arrayBuffer() {
      const enc = new globalThis.TextEncoder();
      const chunks = [];
      let total = 0;
      for (const p of this._parts) {
        let u8;
        if (typeof p === 'string') u8 = enc.encode(p);
        else if (p instanceof Uint8Array) u8 = p;
        else if (p instanceof ArrayBuffer) u8 = new Uint8Array(p);
        else if (p instanceof Blob) u8 = new Uint8Array(await p.arrayBuffer());
        else u8 = new Uint8Array(0);
        chunks.push(u8);
        total += u8.byteLength;
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.byteLength; }
      return out.buffer;
    }
  };

  const wrapNode = (id, knownTag, knownType) => {
    if (id === null || id === undefined || id < 0 || id === 0xFFFFFFFF) return null;
    const hit = wrappers.get(id);
    if (hit !== undefined) return hit;
    let tag = knownTag;
    let ntype = knownType;
    if (tag === undefined) {
      const info = __papz_node_info(id);
      if (!info) return null;
      const sep = info.indexOf(':');
      ntype = Number(info.slice(0, sep));
      tag = info.slice(sep + 1);
    }
    const inst = new DomNode(id, tag, ntype);
    wrappers.set(id, inst);
    return inst;
  };

  Object.setPrototypeOf(globalThis, new EventTargetPolyfill());
  globalThis.window = globalThis;
  globalThis.self = globalThis;

  // W3C WebMCP (`navigator.modelContext`) in-page tool registry with explicit annotation normalization.
  const webmcpTools = new _Map();
  const normalizeWebMcpAnnotations = (raw) => {
    if (!raw || typeof raw !== 'object') return null;
    const out = {};
    if (typeof raw.readOnly === 'boolean') out.readOnly = raw.readOnly;
    else if (typeof raw.readOnlyHint === 'boolean') out.readOnly = raw.readOnlyHint;
    if (typeof raw.untrustedContent === 'boolean') out.untrustedContent = raw.untrustedContent;
    if (typeof raw.consequential === 'boolean') out.consequential = raw.consequential;
    if (typeof raw.autosubmit === 'boolean') out.autosubmit = raw.autosubmit;
    for (const [k, v] of _objectEntries(raw)) {
      if (!(k in out) && k !== 'readOnlyHint' && typeof v === 'boolean') out[k] = v;
    }
    return Object.keys(out).length ? out : null;
  };
  const registerWebMcpEntry = (toolOrName, maybeDef) => {
    const def = (typeof toolOrName === 'string' && maybeDef && typeof maybeDef === 'object')
      ? Object.assign({ name: toolOrName }, maybeDef)
      : toolOrName;
    if (!def || typeof def !== 'object') {
      throw new TypeError('modelContext.registerTool requires a tool definition object');
    }
    const name = typeof def.name === 'string' ? def.name.trim() : '';
    if (!name) {
      throw new TypeError('WebMCP tool requires a non-empty string name');
    }
    if (typeof def.execute !== 'function') {
      throw new TypeError(`WebMCP tool "${name}" requires an execute function`);
    }
    const schema = (def.inputSchema && typeof def.inputSchema === 'object')
      ? _jsonParse(_jsonStringify(def.inputSchema))
      : null;
    webmcpTools.set(name, {
      name,
      description: def.description === undefined || def.description === null ? '' : String(def.description),
      inputSchema: schema,
      annotations: normalizeWebMcpAnnotations(def.annotations),
      execute: def.execute,
    });
  };
  const serializeWebMcpTools = () => {
    const out = [];
    for (const entry of webmcpTools.values()) {
      out.push({
        name: entry.name,
        description: entry.description,
        inputSchema: entry.inputSchema ? _jsonParse(_jsonStringify(entry.inputSchema)) : null,
        annotations: entry.annotations ? Object.assign({}, entry.annotations) : null,
      });
    }
    return out;
  };
  const modelContext = Object.freeze({
    registerTool(toolOrName, maybeDef) {
      registerWebMcpEntry(toolOrName, maybeDef);
    },
    unregisterTool(name) {
      const key = typeof name === 'string' ? name.trim() : String(name || '');
      return webmcpTools.delete(key);
    },
    provideContext(options = {}) {
      webmcpTools.clear();
      const list = Array.isArray(options) ? options : (options && Array.isArray(options.tools) ? options.tools : []);
      for (const item of list) {
        registerWebMcpEntry(item);
      }
    },
    clearContext() {
      webmcpTools.clear();
    },
    async getTools() {
      return serializeWebMcpTools();
    },
    async listTools() {
      return serializeWebMcpTools();
    },
    async callTool(name, params = {}) {
      const key = String(name || '');
      const entry = webmcpTools.get(key);
      if (!entry) {
        throw new Error(`No WebMCP tool named "${key}" is registered`);
      }
      const client = Object.freeze({
        requestUserInteraction: async (cb) => (typeof cb === 'function' ? await cb() : undefined),
      });
      return await entry.execute(params === undefined || params === null ? {} : params, client);
    },
  });

  globalThis.navigator = {
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) papz-builtin/0.2',
    appVersion: '5.0 (X11; Linux x86_64)',
    platform: 'Linux x86_64',
    vendor: '',
    language: 'en-US',
    languages: ['en-US', 'en'],
    hardwareConcurrency: 4,
    maxTouchPoints: 0,
    onLine: true,
    modelContext,
  };
  Object.defineProperties(globalThis, {
    scrollX: { get() { return __papz_get_scroll()[0]; }, configurable: true },
    scrollY: { get() { return __papz_get_scroll()[1]; }, configurable: true },
    pageXOffset: { get() { return __papz_get_scroll()[0]; }, configurable: true },
    pageYOffset: { get() { return __papz_get_scroll()[1]; }, configurable: true },
  });
  globalThis.scrollTo = (xOrOpts, y) => {
    if (xOrOpts && typeof xOrOpts === 'object') {
      const cur = __papz_get_scroll();
      __papz_set_scroll(
        xOrOpts.left !== undefined ? Number(xOrOpts.left) || 0 : cur[0],
        xOrOpts.top !== undefined ? Number(xOrOpts.top) || 0 : cur[1],
        false,
      );
    } else {
      __papz_set_scroll(Number(xOrOpts) || 0, Number(y) || 0, false);
    }
  };
  globalThis.scrollBy = (xOrOpts, y) => {
    if (xOrOpts && typeof xOrOpts === 'object') {
      __papz_set_scroll(Number(xOrOpts.left) || 0, Number(xOrOpts.top) || 0, true);
    } else {
      __papz_set_scroll(Number(xOrOpts) || 0, Number(y) || 0, true);
    }
  };
  globalThis.performance = { now: () => Date.now() };
  globalThis.NodeFilter = { SHOW_TEXT: 4, SHOW_ELEMENT: 1 };
  globalThis.HTMLInputElement = function HTMLInputElement() {};
  globalThis.HTMLTextAreaElement = function HTMLTextAreaElement() {};
  globalThis.CSS = { escape: (s) => String(s).replace(/([^\w-])/g, '\\$1') };
  globalThis.btoa = (s) => __papz_btoa(String(s));
  globalThis.atob = (s) => {
    const r = __papz_atob(String(s));
    if (r === null || r === undefined) throw new Error('InvalidCharacterError');
    return r;
  };
  globalThis.queueMicrotask = (fn) => _Promise.resolve().then(fn);
  let nextTimerId = 1;
  const activeTimers = new _Set();
  globalThis.setTimeout = (fn, ms = 0, ...args) => {
    const id = nextTimerId++;
    const delay = Number(ms) || 0;
    // Run short/immediate timers via microtask; defer long reconnect/toast timers so page boot doesn't spin.
    if (delay < 250) {
      activeTimers.add(id);
      _Promise.resolve().then(() => {
        if (!activeTimers.delete(id)) return;
        if (typeof fn === 'function') fn(...args);
      });
    }
    return id;
  };
  globalThis.clearTimeout = (id) => { activeTimers.delete(id); };
  globalThis.setInterval = (_fn, _ms, ..._args) => nextTimerId++;
  globalThis.clearInterval = (id) => { activeTimers.delete(id); };
  globalThis.requestAnimationFrame = (fn) => globalThis.setTimeout(() => fn(Date.now()), 0);
  globalThis.cancelAnimationFrame = (id) => { activeTimers.delete(id); };

  globalThis.TextEncoder = class TextEncoder {
    encode(str = '') {
      const s = unescape(encodeURIComponent(String(str)));
      const arr = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) arr[i] = s.charCodeAt(i);
      return arr;
    }
  };
  globalThis.TextDecoder = class TextDecoder {
    decode(bytes) {
      if (!bytes) return '';
      const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      let s = '';
      for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
      return decodeURIComponent(escape(s));
    }
  };

  globalThis.Headers = class Headers {
    constructor(init = {}) {
      this._m = new Map();
      if (init instanceof Headers) { for (const [k, v] of init._m) this._m.set(k, v); }
      else if (Array.isArray(init)) { for (const [k, v] of init) this.set(k, v); }
      else if (init && typeof init === 'object') { for (const [k, v] of Object.entries(init)) this.set(k, v); }
    }
    set(k, v) { this._m.set(String(k).toLowerCase(), String(v)); }
    append(k, v) { const lk = String(k).toLowerCase(); this._m.set(lk, this._m.has(lk) ? `${this._m.get(lk)}, ${v}` : String(v)); }
    get(k) { return this._m.get(String(k).toLowerCase()) ?? null; }
    has(k) { return this._m.has(String(k).toLowerCase()); }
    delete(k) { this._m.delete(String(k).toLowerCase()); }
    entries() { return this._m.entries(); }
    [Symbol.iterator]() { return this._m.entries(); }
    toJSON() { return Object.fromEntries(this._m); }
  };

  const parseUrlComponents = (fullHref) => {
    const raw = String(fullHref || '');
    const m = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/);
    if (!m) {
      return {
        href: raw, origin: 'null', protocol: raw.split(':')[0] ? raw.split(':')[0] + ':' : '',
        host: '', hostname: '', port: '', pathname: raw, search: '', hash: '',
      };
    }
    const protocol = m[1].toLowerCase() + ':';
    const authority = m[2];
    let hostname = authority;
    let port = '';
    if (authority.startsWith('[')) {
      const closeIdx = authority.indexOf(']');
      hostname = closeIdx >= 0 ? authority.slice(0, closeIdx + 1) : authority;
      if (closeIdx >= 0 && authority[closeIdx + 1] === ':') port = authority.slice(closeIdx + 2);
    } else {
      const colonIdx = authority.indexOf(':');
      if (colonIdx >= 0) { hostname = authority.slice(0, colonIdx); port = authority.slice(colonIdx + 1); }
    }
    if ((protocol === 'http:' && port === '80') || (protocol === 'https:' && port === '443')) port = '';
    const host = port ? `${hostname}:${port}` : hostname;
    const pathname = m[3] || '/';
    const search = (m[4] && m[4] !== '?') ? m[4] : '';
    const hash = (m[5] && m[5] !== '#') ? m[5] : '';
    const origin = (protocol === 'http:' || protocol === 'https:' || protocol === 'ws:' || protocol === 'wss:')
      ? `${protocol}//${host}` : 'null';
    return {
      href: `${protocol}//${host}${pathname}${search}${hash}`,
      origin, protocol, host, hostname, port, pathname, search, hash,
    };
  };

  globalThis.URLSearchParams = class URLSearchParams {
    constructor(init = '', onMutate = null) {
      this._p = [];
      this._onMutate = onMutate;
      if (typeof init === 'string') {
        const s = init.replace(/^\?/, '');
        if (s) {
          for (const pair of s.split('&')) {
            if (!pair) continue;
            const eq = pair.indexOf('=');
            const k = eq >= 0 ? pair.slice(0, eq) : pair;
            const v = eq >= 0 ? pair.slice(eq + 1) : '';
            this._p.push([decodeURIComponent(k.replace(/\+/g, ' ')), decodeURIComponent(v.replace(/\+/g, ' '))]);
          }
        }
      } else if (Array.isArray(init)) {
        for (const entry of init) {
          if (Array.isArray(entry) && entry.length >= 2) this._p.push([String(entry[0]), String(entry[1])]);
        }
      } else if (init && typeof init[Symbol.iterator] === 'function') {
        for (const [k, v] of init) this._p.push([String(k), String(v)]);
      } else if (init && typeof init === 'object') {
        for (const [k, v] of Object.entries(init)) this._p.push([String(k), String(v)]);
      }
    }
    _sync() { if (typeof this._onMutate === 'function') this._onMutate(this.toString()); }
    get size() { return this._p.length; }
    get(k) { const hit = this._p.find(e => e[0] === String(k)); return hit ? hit[1] : null; }
    getAll(k) { const sk = String(k); return this._p.filter(e => e[0] === sk).map(e => e[1]); }
    set(k, v) {
      const sk = String(k), sv = String(v);
      let replaced = false;
      this._p = this._p.filter(e => {
        if (e[0] !== sk) return true;
        if (!replaced) { e[1] = sv; replaced = true; return true; }
        return false;
      });
      if (!replaced) this._p.push([sk, sv]);
      this._sync();
    }
    append(k, v) { this._p.push([String(k), String(v)]); this._sync(); }
    has(k) { return this._p.some(e => e[0] === String(k)); }
    delete(k) { this._p = this._p.filter(e => e[0] !== String(k)); this._sync(); }
    sort() { this._p.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)); this._sync(); }
    forEach(cb, thisArg) { for (const [k, v] of this._p) cb.call(thisArg, v, k, this); }
    *keys() { for (const [k] of this._p) yield k; }
    *values() { for (const [, v] of this._p) yield v; }
    *entries() { for (const pair of this._p) yield [pair[0], pair[1]]; }
    [Symbol.iterator]() { return this.entries(); }
    toString() {
      return this._p
        .map(([k, v]) => `${encodeURIComponent(k).replace(/%20/g, '+')}=${encodeURIComponent(v).replace(/%20/g, '+')}`)
        .join('&');
    }
  };

  globalThis.URL = class URL {
    constructor(input, base) {
      const baseStr = base !== undefined ? (base instanceof URL ? base.href : String(base)) : (meta.url || 'http://localhost/');
      const resolved = __papz_resolve_url(String(input), baseStr);
      if (!resolved || (!resolved.includes('://') && !resolved.startsWith('data:') && !resolved.startsWith('about:'))) {
        throw new TypeError(`Invalid URL: ${input}`);
      }
      this._apply(parseUrlComponents(resolved));
    }
    _apply(parts) {
      this._parts = parts;
      this.searchParams = new globalThis.URLSearchParams(parts.search, (qs) => {
        this._parts.search = qs ? `?${qs}` : '';
        this._rebuildHref();
      });
    }
    _rebuildHref() {
      const p = this._parts;
      if (p.host) p.href = `${p.protocol}//${p.host}${p.pathname}${p.search}${p.hash}`;
    }
    get href() { return this._parts.href; }
    set href(v) { this._apply(parseUrlComponents(__papz_resolve_url(String(v), meta.url || 'http://localhost/'))); }
    get origin() { return this._parts.origin; }
    get protocol() { return this._parts.protocol; }
    get host() { return this._parts.host; }
    get hostname() { return this._parts.hostname; }
    get port() { return this._parts.port; }
    get pathname() { return this._parts.pathname; }
    set pathname(v) { const s = String(v); this._parts.pathname = s.startsWith('/') ? s : '/' + s; this._rebuildHref(); }
    get search() { return this._parts.search; }
    set search(v) {
      const s = String(v || '');
      this._parts.search = (!s || s === '?') ? '' : (s.startsWith('?') ? s : '?' + s);
      this.searchParams = new globalThis.URLSearchParams(this._parts.search, (qs) => {
        this._parts.search = qs ? `?${qs}` : '';
        this._rebuildHref();
      });
      this._rebuildHref();
    }
    get hash() { return this._parts.hash; }
    set hash(v) {
      const s = String(v || '');
      this._parts.hash = (!s || s === '#') ? '' : (s.startsWith('#') ? s : '#' + s);
      this._rebuildHref();
    }
    toString() { return this._parts.href; }
    toJSON() { return this._parts.href; }
  };

  globalThis.FormData = class FormData {
    constructor(formEl) {
      this._p = [];
      if (formEl && formEl.__nid !== undefined) {
        const pairs = JSON.parse(__papz_form_entries(formEl.__nid, null) || '[]');
        for (const [k, v] of pairs) this._p.push([String(k), String(v)]);
      }
    }
    append(k, v) { this._p.push([String(k), String(v)]); }
    set(k, v) {
      const sk = String(k), sv = String(v);
      let replaced = false;
      this._p = this._p.filter(e => {
        if (e[0] !== sk) return true;
        if (!replaced) { e[1] = sv; replaced = true; return true; }
        return false;
      });
      if (!replaced) this._p.push([sk, sv]);
    }
    get(k) { const hit = this._p.find(e => e[0] === String(k)); return hit ? hit[1] : null; }
    getAll(k) { const sk = String(k); return this._p.filter(e => e[0] === sk).map(e => e[1]); }
    has(k) { return this._p.some(e => e[0] === String(k)); }
    delete(k) { this._p = this._p.filter(e => e[0] !== String(k)); }
    forEach(cb, thisArg) { for (const [k, v] of this._p) cb.call(thisArg, v, k, this); }
    *keys() { for (const [k] of this._p) yield k; }
    *values() { for (const [, v] of this._p) yield v; }
    *entries() { for (const pair of this._p) yield [pair[0], pair[1]]; }
    [Symbol.iterator]() { return this.entries(); }
  };

  globalThis.AbortController = class AbortController {
    constructor() { this.signal = { aborted: false }; }
    abort() { this.signal = { aborted: true }; }
  };

  globalThis.fetch = async (input, init = {}) => {
    const url = (input instanceof globalThis.URL)
      ? input.href
      : (typeof input === 'string' ? input : String((input && input.url) || ''));
    const method = String(init.method || 'GET').toUpperCase();
    const hdrs = new globalThis.Headers(init.headers || {});
    let body = null;
    if (init.body !== undefined && init.body !== null) {
      if (init.body instanceof globalThis.FormData || init.body instanceof globalThis.URLSearchParams) {
        body = new globalThis.URLSearchParams(init.body).toString();
        if (!hdrs.has('content-type')) {
          hdrs.set('content-type', 'application/x-www-form-urlencoded;charset=UTF-8');
        }
      } else {
        body = String(init.body);
      }
    }
    const mode = String(init.mode || 'cors').toLowerCase();
    const credentials = String(init.credentials || 'same-origin').toLowerCase();
    const raw = _jsonParse(__papz_fetch_sync(method, url, _jsonStringify(hdrs.toJSON()), body, mode, credentials));
    if (raw.error) throw new TypeError(raw.error);
    const respHeaders = new globalThis.Headers(raw.headers || {});
    return {
      type: raw.type || 'basic',
      ok: Boolean(raw.ok),
      status: raw.status,
      statusText: raw.statusText || '',
      url: raw.url || url,
      headers: respHeaders,
      text: async () => raw.body ?? '',
      json: async () => _jsonParse(raw.body || 'null'),
    };
  };

  globalThis.WebSocket = class WebSocket extends EventTargetPolyfill {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    constructor(url) {
      super();
      this.url = String(url);
      this.readyState = 0;
      this.onopen = null; this.onmessage = null; this.onerror = null; this.onclose = null;
      this._id = __papz_ws_open(this.url);
      wsInstances.set(this._id, this);
    }
    send(data) {
      if (this.readyState !== 1 && this.readyState !== 0) throw new Error('InvalidStateError');
      __papz_ws_send(this._id, String(data));
    }
    close() {
      this.readyState = 2;
      __papz_ws_close(this._id);
    }
  };

  const onWsEvent = (id, kind, data) => {
    const ws = wsInstances.get(id);
    if (!ws) return;
    if (kind === 'open') {
      ws.readyState = 1;
      ws.dispatchEvent(new globalThis.Event('open'));
    } else if (kind === 'message') {
      const ev = new globalThis.Event('message');
      ev.data = data;
      ws.dispatchEvent(ev);
    } else if (kind === 'error') {
      const ev = new globalThis.Event('error');
      ev.message = data;
      ws.dispatchEvent(ev);
    } else if (kind === 'close') {
      ws.readyState = 3;
      ws.dispatchEvent(new globalThis.Event('close'));
      wsInstances.delete(id);
    }
  };

  globalThis.console = {
    log: (...a) => __papz_log('log', a.map(v => typeof v === 'object' ? JSON.stringify(v) : String(v)).join(' ')),
    info: (...a) => __papz_log('info', a.map(String).join(' ')),
    warn: (...a) => __papz_log('warning', a.map(String).join(' ')),
    error: (...a) => __papz_log('error', a.map(String).join(' ')),
  };

  const makeWebStorage = (kind, map) => ({
    get length() { return map.size; },
    key(i) { let idx = 0; for (const k of map.keys()) { if (idx === i) return k; idx++; } return null; },
    getItem(k) { const sk = String(k); return map.has(sk) ? map.get(sk) : null; },
    setItem(k, v) {
      const sk = String(k), sv = String(v);
      if (map.size < 4096 || map.has(sk)) {
        map.set(sk, sv);
        __papz_storage_op(kind, 'set', sk, sv);
      }
    },
    removeItem(k) {
      const sk = String(k);
      if (map.delete(sk)) __papz_storage_op(kind, 'remove', sk, '');
    },
    clear() { map.clear(); __papz_storage_op(kind, 'clear', '', ''); },
  });
  globalThis.localStorage = makeWebStorage('local', localMap);
  globalThis.sessionStorage = makeWebStorage('session', sessionMap);

  globalThis.history = {
    get length() { return meta.historyLen || 1; },
    get state() { return meta.historyState ?? null; },
    pushState(state, _unused = '', url) {
      const sJson = state === undefined ? 'null' : _jsonStringify(state);
      const uStr = (url === undefined || url === null) ? '' : String(url);
      const res = __papz_history_op('push', sJson, uStr);
      if (res && res.startsWith('ERR:')) throw new Error(res.slice(4));
      refreshMeta(true);
    },
    replaceState(state, _unused = '', url) {
      const sJson = state === undefined ? 'null' : _jsonStringify(state);
      const uStr = (url === undefined || url === null) ? '' : String(url);
      const res = __papz_history_op('replace', sJson, uStr);
      if (res && res.startsWith('ERR:')) throw new Error(res.slice(4));
      refreshMeta(true);
    },
    go(delta = 0) {
      const res = _jsonParse(__papz_history_op('go', String(Number(delta) || 0), '') || '{}');
      if (res.moved && res.sameDoc) {
        refreshMeta(true);
        globalThis.dispatchEvent(new globalThis.PopStateEvent('popstate', { state: res.state ?? null }));
      }
    },
    back() { this.go(-1); },
    forward() { this.go(1); },
  };

  globalThis.matchMedia = (q) => ({
    media: String(q),
    matches: Boolean(__papz_match_media(String(q))),
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {},
  });

  const doc = new EventTargetPolyfill();
  let docReadyState = 'interactive';
  Object.defineProperties(doc, {
    nodeType: { value: 9 },
    readyState: { get() { return docReadyState; } },
    title: {
      get() { return meta.title || ''; },
      set(v) { meta.title = String(v); __papz_dom_mut(0, 'title', meta.title, ''); },
    },
    documentElement: { get() { return wrapNode(meta.htmlId); } },
    head: { get() { return wrapNode(meta.headId); } },
    body: { get() { return wrapNode(meta.bodyId); } },
  });
  doc.activeElement = wrapNode(meta.bodyId);
  doc.getElementById = (id) => {
    const ids = __papz_query(0, '#' + String(id), true);
    return ids.length ? wrapNode(ids[0]) : null;
  };
  doc.querySelector = (sel) => {
    const ids = __papz_query(0, String(sel), true);
    return ids.length ? wrapNode(ids[0]) : null;
  };
  doc.querySelectorAll = (sel) => __papz_query(0, String(sel), false).map(id => wrapNode(id)).filter(Boolean);
  doc.createElement = (tag) => {
    const t = String(tag);
    const id = __papz_create_el(t);
    return (id === null || id === undefined) ? null : wrapNode(id, t.toUpperCase(), 1);
  };
  doc.createElementNS = (_ns, tag) => {
    const t = String(tag);
    const id = __papz_create_el(t);
    return (id === null || id === undefined) ? null : wrapNode(id, t, 1);
  };
  doc.createTextNode = (txt) => {
    const id = __papz_create_text(String(txt ?? ''));
    return (id === null || id === undefined) ? null : wrapNode(id, '#TEXT', 3);
  };
  doc.createDocumentFragment = () => new DocumentFragment();
  doc.importNode = (node, deep = false) => {
    if (!node || typeof node.cloneNode !== 'function') return null;
    return node.cloneNode(Boolean(deep));
  };
  doc.createRange = () => ({
    _el: null,
    selectNodeContents(node) { this._el = (node && node.parentElement) || node; },
    getClientRects() { return this._el ? [this._el.getBoundingClientRect()] : []; },
  });
  doc.createTreeWalker = (root, whatToShow) => {
    const list = [];
    const visit = (w) => {
      if (!w) return;
      if (whatToShow === 4 && w.nodeType === 3) list.push(w);
      else if (whatToShow === 1 && w.nodeType === 1) list.push(w);
      for (const ch of w.childNodes) visit(ch);
    };
    visit(root);
    let idx = -1;
    return { nextNode() { idx += 1; return list[idx] || null; } };
  };
  globalThis.document = doc;

  globalThis.getComputedStyle = (el) => {
    const raw = (el && el.__nid !== undefined) ? __papz_get_style(el.__nid) : null;
    const n = raw ? JSON.parse(raw) : null;
    const computed = {
      display: (n && n.display) || 'block',
      visibility: (n && n.visibility) || 'visible',
      opacity: (n && n.opacity) || '1',
      overflowX: (n && n.overflowX) || 'visible',
      color: (n && n.color) || 'rgb(17, 17, 17)',
      backgroundColor: (n && n.backgroundColor) || 'rgba(0, 0, 0, 0)',
      fontSize: (n && n.fontSize) || '16px',
      fontWeight: (n && n.fontWeight) || '400',
    };
    computed.getPropertyValue = (prop) => {
      const k = normalizeCssProp(prop);
      if (k.startsWith('--') && el && el.style) return el.style.getPropertyValue(k);
      const camel = k.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      return (camel in computed && typeof computed[camel] === 'string') ? computed[camel] : '';
    };
    return computed;
  };

  let scrollPropsBound = false;
  const refreshMeta = (force = false) => {
    if (!force && !__papz_meta_changed()) return;
    meta = _jsonParse(__papz_doc_meta());
    syncStorageMaps(meta.origin || 'null');
    const locParts = parseUrlComponents(meta.url);
    globalThis.location = {
      href: locParts.href,
      origin: locParts.origin,
      protocol: locParts.protocol,
      host: locParts.host,
      hostname: locParts.hostname,
      port: locParts.port,
      pathname: locParts.pathname,
      search: locParts.search,
      hash: locParts.hash,
      toString() { return locParts.href; },
    };
    globalThis.innerWidth = meta.vw;
    globalThis.innerHeight = meta.vh;
    const docEl = wrapNode(meta.htmlId, 'HTML', 1);
    if (docEl) {
      if (!scrollPropsBound) {
        scrollPropsBound = true;
        Object.defineProperties(docEl, {
          clientWidth: { get() { return meta.vw; }, configurable: true },
          clientHeight: { get() { return meta.vh; }, configurable: true },
          scrollWidth: { get() { return __papz_scroll_dims()[0]; }, configurable: true },
          scrollHeight: { get() { return __papz_scroll_dims()[1]; }, configurable: true },
        });
      }
    }
    if (meta.focusedId) doc.activeElement = wrapNode(meta.focusedId);
    const refMap = new _Map();
    for (const [r, nid] of _objectEntries(meta.refs || {})) {
      const w = wrapNode(Number(nid));
      if (w) refMap.set(r, w);
    }
    globalThis.__cdpMcpRefs = refMap;
  };

  const dispatchNative = (nid, type, detailJson) => {
    const detail = _jsonParse(detailJson || '{}');
    if (type === 'popstate') {
      const ev = new globalThis.PopStateEvent('popstate', { state: detail.state ?? null });
      globalThis.dispatchEvent(ev);
      return _jsonStringify({ dispatched: true, defaultPrevented: ev.defaultPrevented });
    }
    if (nid === 0 && type === 'load') {
      docReadyState = 'complete';
      const ev = new globalThis.Event('load', { bubbles: false });
      globalThis.dispatchEvent(ev);
      return _jsonStringify({ dispatched: true, defaultPrevented: ev.defaultPrevented });
    }
    if (nid === 0 && type === 'DOMContentLoaded') {
      docReadyState = 'interactive';
      const ev = new globalThis.Event('DOMContentLoaded', { bubbles: true });
      globalThis.document.dispatchEvent(ev);
      return _jsonStringify({ dispatched: true, defaultPrevented: ev.defaultPrevented });
    }
    const el = wrapNode(nid);
    if (!el) return _jsonStringify({ dispatched: false, defaultPrevented: false });
    let ev;
    if (type === 'click' || type === 'mousedown' || type === 'mouseup' || type === 'mousemove') {
      ev = new globalThis.MouseEvent(type, { bubbles: true, clientX: detail.x || 0, clientY: detail.y || 0 });
    } else if (type === 'keydown' || type === 'keyup') {
      ev = new globalThis.KeyboardEvent(type, { bubbles: true, key: detail.key || '' });
    } else if (type === 'submit') {
      const sub = detail.submitterId ? wrapNode(detail.submitterId) : null;
      ev = new globalThis.SubmitEvent('submit', { bubbles: true, cancelable: true, submitter: sub });
    } else {
      ev = new globalThis.Event(type, { bubbles: true });
    }
    el.dispatchEvent(ev);
    return _jsonStringify({ dispatched: true, defaultPrevented: ev.defaultPrevented });
  };

  refreshMeta(true);
  return { refreshMeta, dispatchNative, onWsEvent };
}
"#;
