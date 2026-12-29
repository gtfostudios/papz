//! Persistent per-tab QuickJS-ng (`rquickjs`) worker thread with lazy `u32` Arena DOM
//! reflection, bubbling `EventTarget`, `MutationObserver`, in-page `fetch()`, and real
//! SSRF-validated `tokio-tungstenite` `WebSocket`s (`#![forbid(unsafe_code)]`).

use crate::{JsEvalResult, TabDocState};
use anyhow::{anyhow, Result};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use papz_dom::{TagAtom, NONE_ID};
use papz_layout::LayoutRect;
use papz_style::eval_media_query;
use papz_wire::{resolve_url, WireClient};
use rquickjs::{Context, Function, Runtime};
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

    let boot_res = ctx.with(|ctx| {
        install_native_bindings(
            &ctx,
            &doc_state,
            &wire,
            &io_rt,
            &turn_logs,
            &ws_senders,
            &ws_events,
            &next_ws_id,
        )?;
        ctx.eval::<(), _>(DOM_BRIDGE_JS.as_bytes())
            .map_err(|e| format!("DOM bridge bootstrap failed: {e}"))
    });

    if let Err(e) = boot_res {
        let _ = boot_tx.send(Err(e));
        return;
    }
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
                let mut res = execute_in_ctx(&ctx, &code, &io_rt, &ws_events);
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
                let js = format!(
                    "globalThis.__papz_dispatch_native({node_id}, {}, {detail_json})",
                    serde_json::to_string(&event_type).unwrap_or_else(|_| "\"click\"".into())
                );
                let mut res = execute_in_ctx(&ctx, &js, &io_rt, &ws_events);
                let default_prevented = res
                    .value
                    .as_ref()
                    .and_then(|v| v.get("defaultPrevented"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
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

fn execute_in_ctx(
    ctx: &Context,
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

        // Sync fresh refs & viewport metrics and drain all queued WebSocket events (including cascades).
        let _ = ctx.eval::<(), _>(b"globalThis.__papz_refresh_meta && globalThis.__papz_refresh_meta();");
        for _ in 0..8 {
            let delivered = deliver_ws_events(&ctx, ws_events);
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
            if !deliver_ws_events(&ctx, ws_events) {
                break;
            }
        }
        let _ = ctx.drain_jobs();

        if let Ok(err_msg) = globals.get::<_, String>("__PAPZ_ERR") {
            return JsEvalResult {
                value: None,
                undefined: false,
                description: None,
                exception: Some(err_msg),
                console_logs: Vec::new(),
            };
        }
        if let Ok(raw_json) = globals.get::<_, String>("__PAPZ_OUT") {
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

fn deliver_ws_events(ctx: &rquickjs::Ctx<'_>, ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>) -> bool {
    let batch: Vec<WsInboundEvent> = ws_events
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    if batch.is_empty() {
        return false;
    }
    for ev in batch {
        let data_json = serde_json::to_string(&ev.data).unwrap_or_else(|_| "\"\"".into());
        let call = format!(
            "globalThis.__papz_on_ws_event && globalThis.__papz_on_ws_event({}, \"{}\", {});",
            ev.ws_id, ev.kind, data_json
        );
        let _ = ctx.eval::<(), _>(call.as_bytes());
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn install_native_bindings(
    ctx: &rquickjs::Ctx<'_>,
    doc_state: &Arc<Mutex<TabDocState>>,
    wire: &Arc<WireClient>,
    io_rt: &Arc<tokio::runtime::Runtime>,
    turn_logs: &Arc<Mutex<Vec<(String, String)>>>,
    ws_senders: &Arc<Mutex<HashMap<u32, tokio_mpsc::UnboundedSender<WsMessage>>>>,
    ws_events: &Arc<Mutex<Vec<WsInboundEvent>>>,
    next_ws_id: &Arc<AtomicU32>,
) -> Result<(), String> {
    let globals = ctx.globals();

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

    // 2. Document / viewport / ref metadata reader (`__papz_doc_meta`)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(ctx.clone(), move || -> String {
            let Ok(mut st) = st_c.lock() else {
                return "{}".to_string();
            };
            let html_id = (1..(st.dom.slots.len() as u32))
                .find(|&id| st.dom.slots[id as usize].atom == TagAtom::Html)
                .unwrap_or(0);
            let body_id = (1..(st.dom.slots.len() as u32))
                .find(|&id| st.dom.slots[id as usize].atom == TagAtom::Body)
                .unwrap_or(html_id);
            let mut refs = serde_json::Map::new();
            let cloned_refs: Vec<(String, papz_dom::NodeHandle)> = st
                .dom
                .ref_to_handle
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            for (r, h) in cloned_refs {
                if let Some(nid) = st.dom.resolve_handle(h) {
                    refs.insert(r, json!(nid));
                }
            }
            if st.title.is_empty() {
                st.title = st.dom.document_title();
            }
            json!({
                "url": st.url,
                "origin": extract_origin(&st.url),
                "title": st.title,
                "vw": st.viewport_w,
                "vh": st.viewport_h,
                "scrollW": st.dom.scroll_width,
                "scrollH": st.dom.scroll_height,
                "htmlId": html_id,
                "bodyId": body_id,
                "focusedId": st.focused_node,
                "refs": refs,
            })
            .to_string()
        })
        .map_err(|e| e.to_string())?;
        globals
            .set("__papz_doc_meta", f)
            .map_err(|e| e.to_string())?;
    }

    // 3. Lazy per-node reader (`__papz_get_node(id)` -> compact JSON for ONLY touched nodes!)
    {
        let st_c = Arc::clone(doc_state);
        let f = Function::new(ctx.clone(), move |id: u32, want_box: bool| -> Option<String> {
            let mut st = st_c.lock().ok()?;
            if want_box {
                st.ensure_layout();
            }
            let slot = *st.dom.slots.get(id as usize)?;
            let is_text = slot.atom == TagAtom::Text;
            let mut attrs = serde_json::Map::new();
            if !is_text && (slot.payload_idx as usize) < st.dom.node_attrs.len() {
                for entry in &st.dom.node_attrs[slot.payload_idx as usize] {
                    attrs.insert(
                        st.dom.slab.get_str(entry.name),
                        Value::String(st.dom.slab.get_str(entry.value)),
                    );
                }
            }
            let mut children = Vec::new();
            let mut ch = slot.first_child;
            while ch != NONE_ID {
                children.push(ch);
                ch = st.dom.slots[ch as usize].next_sibling;
            }
            let rect = st
                .dom
                .layout_boxes
                .get(&id)
                .copied()
                .unwrap_or(LayoutRect::default());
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
                    "id": id,
                    "tag": st.dom.tag_name(id).to_ascii_uppercase(),
                    "isText": is_text,
                    "parent": (slot.parent != NONE_ID && slot.parent != 0).then_some(slot.parent),
                    "children": children,
                    "text": st.dom.text_content(id),
                    "attrs": attrs,
                    "value": st.dom.form_values.get(&id).cloned().unwrap_or_default(),
                    "checked": st.dom.checked_states.get(&id).copied().unwrap_or(false),
                    "box": { "x": rect.x, "y": rect.y, "width": rect.width, "height": rect.height },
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
            .set("__papz_get_node", f)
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
                        st.dom.checked_states.insert(nid, b);
                        nid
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

    // 6. Web Storage (`localStorage` / `sessionStorage`) backed directly by `papz-wire::StorageBackend`
    {
        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let f = Function::new(
            ctx.clone(),
            move |op: String, key: String, val: String| -> Option<String> {
                let origin = st_c
                    .lock()
                    .ok()
                    .map(|s| extract_origin(&s.url))
                    .unwrap_or_else(|| "null".into());
                let ns = format!("ls:{origin}");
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
                    "keys" => {
                        let keys: Vec<String> = wire_c
                            .storage
                            .kv_list_prefix(&ns)
                            .into_iter()
                            .map(|(k, _)| k)
                            .collect();
                        serde_json::to_string(&keys).ok()
                    }
                    _ => None,
                }
            },
        )
        .map_err(|e| e.to_string())?;
        globals.set("__papz_ls_op", f).map_err(|e| e.to_string())?;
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

    // 9. In-page `fetch()` over `papz-wire::WireClient` (SSRF + RFC 6265 cookies + HTTP/2 + dcz/dcb/zstd/br)
    {
        let st_c = Arc::clone(doc_state);
        let wire_c = Arc::clone(wire);
        let rt_c = Arc::clone(io_rt);
        let f = Function::new(
            ctx.clone(),
            move |method: String,
                  raw_url: String,
                  headers_json: String,
                  body_opt: Option<String>|
                  -> String {
                let (base_url, offline) = st_c
                    .lock()
                    .ok()
                    .map(|s| (s.url.clone(), s.offline))
                    .unwrap_or_else(|| ("about:blank".into(), false));
                let target_url = resolve_url(&base_url, &raw_url);
                if offline && !target_url.starts_with("data:") {
                    return json!({ "error": "Failed to fetch: offline" }).to_string();
                }
                let mut hdrs: Vec<(String, String)> = Vec::new();
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&headers_json) {
                    for (k, v) in map {
                        if let Some(sv) = v.as_str() {
                            hdrs.push((k, sv.to_string()));
                        }
                    }
                }
                let body_bytes = body_opt.map(String::into_bytes);
                let res = rt_c.block_on(wire_c.fetch(
                    &method,
                    &target_url,
                    &hdrs,
                    body_bytes.as_deref(),
                    true,
                    Duration::from_secs(10),
                ));
                match res {
                    Ok(resp) => {
                        let mut hmap = serde_json::Map::new();
                        for (k, v) in resp.headers {
                            hmap.insert(k.to_ascii_lowercase(), Value::String(v));
                        }
                        if !resp.content_type.is_empty() && !hmap.contains_key("content-type") {
                            hmap.insert("content-type".into(), Value::String(resp.content_type));
                        }
                        json!({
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
            let base_url = st_c
                .lock()
                .ok()
                .map(|s| s.url.clone())
                .unwrap_or_else(|| "http://localhost/".into());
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

    Ok(())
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
(() => {
  const wrappers = new Map();
  const nodeCache = new Map();
  const observers = new Set();
  const wsInstances = new Map();
  let meta = JSON.parse(__papz_doc_meta());

  const readNode = (id, wantBox = false) => {
    if (!wantBox && nodeCache.has(id)) return nodeCache.get(id);
    const raw = __papz_get_node(id, Boolean(wantBox));
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    nodeCache.set(id, parsed);
    return parsed;
  };

  const invalidateNode = (id) => {
    nodeCache.delete(id);
    if (id !== undefined && id !== null) {
      const n = readNode(id, false);
      if (n && n.parent) nodeCache.delete(n.parent);
    }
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
    constructor() { this.__listeners = new Map(); }
    addEventListener(type, fn, opts) {
      if (typeof fn !== 'function') return;
      const t = String(type);
      if (!this.__listeners.has(t)) this.__listeners.set(t, []);
      const list = this.__listeners.get(t);
      const once = Boolean(opts && typeof opts === 'object' && opts.once);
      if (!list.some(e => e.fn === fn)) list.push({ fn, once });
    }
    removeEventListener(type, fn) {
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
          inlineProp.call(node, ev);
        } else if (node.__nid && ev.type === 'click') {
          const inlineCode = node.getAttribute && node.getAttribute('onclick');
          if (inlineCode) {
            (new Function('event', inlineCode)).call(node, ev);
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

  const wrapNode = (id) => {
    if (id === null || id === undefined || id === 0xFFFFFFFF) return null;
    if (wrappers.has(id)) return wrappers.get(id);
    const n0 = readNode(id, false);
    if (!n0) return null;

    class DomNode extends EventTargetPolyfill {
      constructor(nid) {
        super();
        this.__nid = nid;
        this.nodeType = n0.isText ? 3 : (nid === 0 ? 9 : 1);
        this.tagName = n0.tag;
        this.nodeName = n0.tag;
        this.shadowRoot = null;
        this._styleProxy = null;
        this._datasetProxy = null;
        this._classList = null;
      }
      get isConnected() {
        const cur = readNode(this.__nid, false);
        return Boolean(cur && (this.__nid === 0 || cur.parent !== null || this.tagName === 'HTML'));
      }
      get id() { return this.getAttribute('id') || ''; }
      set id(v) { this.setAttribute('id', v); }
      get className() { return this.getAttribute('class') || ''; }
      set className(v) { this.setAttribute('class', v); }
      get name() { return this.getAttribute('name') || ''; }
      get href() { return this.getAttribute('href') || ''; }
      set href(v) { this.setAttribute('href', v); }
      get disabled() { return this.hasAttribute('disabled'); }
      set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
      get hidden() { return this.hasAttribute('hidden'); }
      set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
      get nodeValue() { const n = readNode(this.__nid, false); return n && n.isText ? n.text : null; }
      get textContent() { const n = readNode(this.__nid, false); return n ? n.text : ''; }
      set textContent(v) {
        const s = String(v ?? '');
        __papz_dom_mut(this.__nid, 'textContent', s, '');
        nodeCache.clear();
        queueMutationRecord({ type: 'childList', target: this });
      }
      get innerText() { return this.textContent; }
      set innerText(v) { this.textContent = v; }
      get innerHTML() { return this.textContent; }
      set innerHTML(v) {
        __papz_dom_mut(this.__nid, 'innerHTML', String(v ?? ''), '');
        nodeCache.clear();
        queueMutationRecord({ type: 'childList', target: this });
      }
      get value() { const n = readNode(this.__nid, false); return (n && n.value) || ''; }
      set value(v) {
        const s = String(v ?? '');
        __papz_dom_mut(this.__nid, 'value', s, '');
        invalidateNode(this.__nid);
      }
      get checked() { const n = readNode(this.__nid, false); return Boolean(n && n.checked); }
      set checked(v) {
        const b = Boolean(v);
        __papz_dom_mut(this.__nid, 'checked', b ? 'true' : 'false', '');
        invalidateNode(this.__nid);
      }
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
        const n = readNode(this.__nid, false);
        return (n && n.parent) ? wrapNode(n.parent) : null;
      }
      get parentNode() { return this.parentElement; }
      get childNodes() {
        const n = readNode(this.__nid, false);
        return n ? (n.children || []).map(wrapNode).filter(Boolean) : [];
      }
      get children() { return this.childNodes.filter(c => c.nodeType === 1); }
      get firstElementChild() { return this.children[0] || null; }
      get lastElementChild() { const c = this.children; return c[c.length - 1] || null; }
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
          this._styleProxy = new Proxy({}, {
            get(_t, prop) {
              if (typeof prop !== 'string') return '';
              const raw = self.getAttribute('style') || '';
              if (prop === 'cssText') return raw;
              const k = toKebab(prop);
              for (const part of raw.split(';')) {
                const idx = part.indexOf(':');
                if (idx > 0 && part.slice(0, idx).trim().toLowerCase() === k) {
                  return part.slice(idx + 1).trim();
                }
              }
              return '';
            },
            set(_t, prop, val) {
              if (typeof prop !== 'string') return true;
              if (prop === 'cssText') { self.setAttribute('style', String(val)); return true; }
              const k = toKebab(prop);
              const map = new Map();
              for (const part of (self.getAttribute('style') || '').split(';')) {
                const idx = part.indexOf(':');
                if (idx > 0) map.set(part.slice(0, idx).trim().toLowerCase(), part.slice(idx + 1).trim());
              }
              const sv = String(val ?? '').trim();
              if (!sv) map.delete(k); else map.set(k, sv);
              self.setAttribute('style', [...map.entries()].map(([a, b]) => `${a}: ${b}`).join('; '));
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
      getAttribute(k) {
        const n = readNode(this.__nid, false);
        const lc = String(k).toLowerCase();
        return (n && Object.prototype.hasOwnProperty.call(n.attrs, lc)) ? n.attrs[lc] : null;
      }
      setAttribute(k, v) {
        const lc = String(k).toLowerCase();
        __papz_dom_mut(this.__nid, 'setAttr', lc, String(v));
        invalidateNode(this.__nid);
        queueMutationRecord({ type: 'attributes', target: this, attributeName: lc });
      }
      removeAttribute(k) {
        const lc = String(k).toLowerCase();
        __papz_dom_mut(this.__nid, 'remAttr', lc, '');
        invalidateNode(this.__nid);
        queueMutationRecord({ type: 'attributes', target: this, attributeName: lc });
      }
      hasAttribute(k) { return this.getAttribute(k) !== null; }
      appendChild(child) {
        if (!child || child.__nid === undefined) return child;
        __papz_dom_mut(this.__nid, 'appendChild', String(child.__nid), '');
        nodeCache.clear();
        queueMutationRecord({ type: 'childList', target: this, addedNodes: [child] });
        return child;
      }
      insertBefore(newChild, refChild) {
        if (!newChild || newChild.__nid === undefined) return newChild;
        const refId = (refChild && refChild.__nid !== undefined) ? String(refChild.__nid) : '4294967295';
        __papz_dom_mut(this.__nid, 'insertBefore', String(newChild.__nid), refId);
        nodeCache.clear();
        queueMutationRecord({ type: 'childList', target: this, addedNodes: [newChild] });
        return newChild;
      }
      removeChild(child) {
        if (!child || child.__nid === undefined) return child;
        __papz_dom_mut(this.__nid, 'removeChild', String(child.__nid), '');
        nodeCache.clear();
        queueMutationRecord({ type: 'childList', target: this, removedNodes: [child] });
        return child;
      }
      remove() {
        __papz_dom_mut(this.__nid, 'detach', '', '');
        nodeCache.clear();
      }
      matches(sel) { return Boolean(__papz_dom_mut(this.__nid, 'matches', String(sel), '')); }
      closest(sel) {
        let cur = this;
        while (cur && cur.nodeType === 1) {
          if (cur.matches(sel)) return cur;
          cur = cur.parentElement;
        }
        return null;
      }
      getBoundingClientRect() {
        const n = readNode(this.__nid, true);
        const b = (n && n.box) || { x: 0, y: 0, width: 0, height: 0 };
        return { x: b.x, y: b.y, left: b.x, top: b.y, right: b.x + b.width, bottom: b.y + b.height, width: b.width, height: b.height };
      }
      getClientRects() { return [this.getBoundingClientRect()]; }
      scrollIntoView() {}
      focus() { __papz_dom_mut(this.__nid, 'focus', '', ''); globalThis.document.activeElement = this; }
      click() { this.dispatchEvent(new globalThis.MouseEvent('click', { bubbles: true })); }
      querySelector(sel) {
        const ids = __papz_query(this.__nid, String(sel), true);
        return ids.length ? wrapNode(ids[0]) : null;
      }
      querySelectorAll(sel) {
        return __papz_query(this.__nid, String(sel), false).map(wrapNode).filter(Boolean);
      }
    }

    const inst = new DomNode(id);
    wrappers.set(id, inst);
    return inst;
  };

  Object.setPrototypeOf(globalThis, new EventTargetPolyfill());
  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.navigator = { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) papz-builtin/0.2', language: 'en-US' };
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
  globalThis.queueMicrotask = (fn) => Promise.resolve().then(fn);
  globalThis.setTimeout = (fn, _ms, ...args) => {
    Promise.resolve().then(() => { if (typeof fn === 'function') fn(...args); });
    return 1;
  };
  globalThis.clearTimeout = () => {};
  globalThis.requestAnimationFrame = (fn) => globalThis.setTimeout(() => fn(Date.now()), 0);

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

  globalThis.URLSearchParams = class URLSearchParams {
    constructor(init = '') {
      this._p = [];
      const s = typeof init === 'string' ? init.replace(/^\?/, '') : '';
      if (s) {
        for (const pair of s.split('&')) {
          if (!pair) continue;
          const [k, v = ''] = pair.split('=');
          this._p.push([decodeURIComponent(k.replace(/\+/g, ' ')), decodeURIComponent(v.replace(/\+/g, ' '))]);
        }
      } else if (init && typeof init === 'object') {
        for (const [k, v] of Object.entries(init)) this._p.push([String(k), String(v)]);
      }
    }
    get(k) { const hit = this._p.find(e => e[0] === String(k)); return hit ? hit[1] : null; }
    set(k, v) { this.delete(k); this._p.push([String(k), String(v)]); }
    append(k, v) { this._p.push([String(k), String(v)]); }
    has(k) { return this._p.some(e => e[0] === String(k)); }
    delete(k) { this._p = this._p.filter(e => e[0] !== String(k)); }
    toString() { return this._p.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&'); }
  };

  globalThis.AbortController = class AbortController {
    constructor() { this.signal = { aborted: false }; }
    abort() { this.signal.aborted = true; }
  };

  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : String(input && input.url || '');
    const method = String(init.method || 'GET').toUpperCase();
    const hdrs = new globalThis.Headers(init.headers || {});
    const body = init.body !== undefined && init.body !== null ? String(init.body) : null;
    const raw = JSON.parse(__papz_fetch_sync(method, url, JSON.stringify(hdrs.toJSON()), body));
    if (raw.error) throw new Error(raw.error);
    const respHeaders = new globalThis.Headers(raw.headers || {});
    return {
      ok: Boolean(raw.ok),
      status: raw.status,
      statusText: raw.statusText || '',
      url: raw.url || url,
      headers: respHeaders,
      text: async () => raw.body ?? '',
      json: async () => JSON.parse(raw.body || 'null'),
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

  globalThis.__papz_on_ws_event = (id, kind, data) => {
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

  const storageObj = {
    get length() { return JSON.parse(__papz_ls_op('keys', '', '') || '[]').length; },
    key(i) { return JSON.parse(__papz_ls_op('keys', '', '') || '[]')[i] ?? null; },
    getItem(k) { return __papz_ls_op('get', String(k), '') ?? null; },
    setItem(k, v) { __papz_ls_op('set', String(k), String(v)); },
    removeItem(k) { __papz_ls_op('remove', String(k), ''); },
    clear() { __papz_ls_op('clear', '', ''); },
  };
  globalThis.localStorage = storageObj;
  globalThis.sessionStorage = storageObj;

  globalThis.matchMedia = (q) => ({
    media: String(q),
    matches: Boolean(__papz_match_media(String(q))),
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {},
  });

  const doc = new EventTargetPolyfill();
  Object.defineProperties(doc, {
    nodeType: { value: 9 },
    title: {
      get() { return meta.title || ''; },
      set(v) { meta.title = String(v); __papz_dom_mut(0, 'title', meta.title, ''); },
    },
    documentElement: { get() { return wrapNode(meta.htmlId); } },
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
  doc.querySelectorAll = (sel) => __papz_query(0, String(sel), false).map(wrapNode).filter(Boolean);
  doc.createElement = (tag) => wrapNode(__papz_dom_mut(0, 'createElement', String(tag), ''));
  doc.createTextNode = (txt) => wrapNode(__papz_dom_mut(0, 'createTextNode', String(txt ?? ''), ''));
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
    const n = el && readNode(el.__nid, true);
    return {
      display: (n && n.display) || 'block',
      visibility: (n && n.visibility) || 'visible',
      opacity: (n && n.opacity) || '1',
      overflowX: (n && n.overflowX) || 'visible',
      color: (n && n.color) || 'rgb(17, 17, 17)',
      backgroundColor: (n && n.backgroundColor) || 'rgba(0, 0, 0, 0)',
      fontSize: (n && n.fontSize) || '16px',
      fontWeight: (n && n.fontWeight) || '400',
    };
  };

  globalThis.__papz_refresh_meta = () => {
    nodeCache.clear();
    meta = JSON.parse(__papz_doc_meta());
    globalThis.location = { href: meta.url, origin: meta.origin };
    globalThis.innerWidth = meta.vw;
    globalThis.innerHeight = meta.vh;
    const docEl = wrapNode(meta.htmlId);
    if (docEl) {
      docEl.scrollWidth = meta.scrollW;
      docEl.scrollHeight = meta.scrollH;
      docEl.clientWidth = meta.vw;
      docEl.clientHeight = meta.vh;
    }
    if (meta.focusedId) doc.activeElement = wrapNode(meta.focusedId);
    const refMap = new Map();
    for (const [r, nid] of Object.entries(meta.refs || {})) {
      const w = wrapNode(Number(nid));
      if (w) refMap.set(r, w);
    }
    globalThis.__cdpMcpRefs = refMap;
  };

  globalThis.__papz_dispatch_native = (nid, type, detail) => {
    const el = wrapNode(nid);
    if (!el) return { dispatched: false, defaultPrevented: false };
    let ev;
    if (type === 'click' || type === 'mousedown' || type === 'mouseup' || type === 'mousemove') {
      ev = new globalThis.MouseEvent(type, { bubbles: true, clientX: detail.x || 0, clientY: detail.y || 0 });
    } else if (type === 'keydown' || type === 'keyup') {
      ev = new globalThis.KeyboardEvent(type, { bubbles: true, key: detail.key || '' });
    } else {
      ev = new globalThis.Event(type, { bubbles: true });
    }
    el.dispatchEvent(ev);
    return { dispatched: true, defaultPrevented: ev.defaultPrevented };
  };

  globalThis.__papz_refresh_meta();
})();
"#;
