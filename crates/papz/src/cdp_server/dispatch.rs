//! Curated Chrome DevTools Protocol (CDP) JSON-RPC dispatcher over WebSocket.
//!
//! Routes core CDP domains (`Browser`, `Target`, `Page`, `Runtime`, `DOM`, `CSS`,
//! `Accessibility`, `Input`, `Emulation`, `Network`, `WebMCP`) onto `BrowserEngine`
//! (`papz-builtin`) and answers `{}` for secondary DevTools/Playwright attach domains.

#![forbid(unsafe_code)]

use crate::cdp_server::dom_ax::{
    accessibility_get_full_tree, accessibility_get_partial_tree, accessibility_query_tree,
    css_get_computed_style, dom_describe_node, dom_get_box_model, dom_get_document,
    dom_get_outer_html, dom_query_selector, dom_query_selector_all, dom_resolve_node,
};
use crate::cdp_server::http::RewindStream;
use crate::cdp_server::state::{CdpError, CdpServerState, ClientConnection};
use crate::engine::{
    EvalOutcome, KeyEvent, KeyEventType, MediaEmulationRequest, MouseEvent, MouseEventType,
    ScreenshotClip, ScreenshotRequest,
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const OUTBOUND_CHANNEL_CAP: usize = 256;

/// Secondary CDP domains probed by Playwright, Puppeteer, and Chrome DevTools on attach.
/// Answering `{}` prevents clients from failing during session initialization.
const STUBBED_DOMAINS: &[&str] = &[
    "Animation",
    "Audits",
    "Autofill",
    "BackgroundService",
    "CacheStorage",
    "Cast",
    "Console",
    "DOMDebugger",
    "DOMSnapshot",
    "DOMStorage",
    "Database",
    "Debugger",
    "DeviceOrientation",
    "FedCm",
    "Fetch",
    "Headless",
    "HeapProfiler",
    "IO",
    "IndexedDB",
    "Inspector",
    "LayerTree",
    "Log",
    "Media",
    "Memory",
    "Overlay",
    "Page-CSP",
    "Performance",
    "PerformanceTimeline",
    "Preload",
    "Profiler",
    "Schema",
    "Security",
    "ServiceWorker",
    "Storage",
    "Tethering",
    "Tracing",
    "WebAudio",
    "WebAuthn",
];

/// Drive a single authenticated CDP WebSocket client until disconnect.
pub async fn serve_ws_client(
    ws_stream: WebSocketStream<RewindStream>,
    state: Arc<CdpServerState>,
    page_target_id: Option<String>,
) {
    let (mut sink, mut source) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);

    let writer = tokio::spawn(async move {
        while let Some(payload) = out_rx.recv().await {
            if sink.send(Message::Text(payload)).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let mut conn = ClientConnection::new(out_tx.clone(), page_target_id);

    while let Some(frame) = source.next().await {
        let text = match frame {
            Ok(Message::Text(t)) => t,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => continue,
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(_) => continue,
        };

        let Ok(req) = serde_json::from_str::<Value>(&text) else {
            let err_frame = json!({
                "error": { "code": -32700, "message": "Parse error: invalid JSON" }
            });
            let _ = out_tx.send(err_frame.to_string()).await;
            continue;
        };

        let id = req.get("id").cloned();
        let Some(method) = req.get("method").and_then(Value::as_str) else {
            if let Some(req_id) = id {
                let err_frame = json!({
                    "id": req_id,
                    "error": { "code": -32600, "message": "Invalid Request: missing method" }
                });
                let _ = out_tx.send(err_frame.to_string()).await;
            }
            continue;
        };
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        let session_id = req
            .get("sessionId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let outcome = dispatch_command(
            &state,
            &mut conn,
            method,
            params,
            session_id.as_deref(),
        )
        .await;

        if let Some(req_id) = id {
            let mut reply = match outcome {
                Ok(result) => json!({ "id": req_id, "result": result }),
                Err(err) => json!({ "id": req_id, "error": err.to_json() }),
            };
            if let (Some(ref sid), Some(obj)) = (&session_id, reply.as_object_mut()) {
                obj.insert("sessionId".to_string(), Value::String(sid.clone()));
            }
            if out_tx.send(reply.to_string()).await.is_err() {
                break;
            }
        }
    }

    drop(out_tx);
    let _ = writer.await;
}

/// Dispatch one CDP JSON-RPC command across curated domains and `{}` compatibility stubs.
pub async fn dispatch_command(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    let domain = method.split('.').next().unwrap_or("");
    match domain {
        "Browser" => handle_browser(state, method).await,
        "Target" => handle_target(state, conn, method, params).await,
        "Page" => handle_page(state, conn, method, params, session_id).await,
        "Runtime" => handle_runtime(state, conn, method, params, session_id).await,
        "DOM" => handle_dom(state, conn, method, params, session_id).await,
        "CSS" => handle_css(state, conn, method, params, session_id).await,
        "Accessibility" => handle_accessibility(state, conn, method, params, session_id).await,
        "Input" => handle_input(state, conn, method, params, session_id).await,
        "Emulation" => handle_emulation(state, conn, method, params, session_id).await,
        "Network" => handle_network(state, conn, method, params, session_id).await,
        "WebMCP" => handle_webmcp(state, conn, method, params, session_id).await,
        other if STUBBED_DOMAINS.contains(&other) => Ok(json!({})),
        _ => Err(CdpError::method_not_found(method)),
    }
}

async fn handle_browser(state: &CdpServerState, method: &str) -> Result<Value, CdpError> {
    match method {
        "Browser.getVersion" => {
            let product = state
                .engine
                .browser_version(state.config.action_timeout)
                .await
                .unwrap_or_else(|_| format!("papz-builtin/{}", env!("CARGO_PKG_VERSION")));
            Ok(json!({
                "protocolVersion": "1.3",
                "product": product,
                "revision": "@papz",
                "userAgent": state.user_agent,
                "jsVersion": "quickjs-ng",
            }))
        }
        "Browser.close" => Ok(json!({})),
        _ => Ok(json!({})),
    }
}

async fn handle_target(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
) -> Result<Value, CdpError> {
    match method {
        "Target.getTargets" => {
            let targets = state.snapshot_all_targets().await;
            let infos: Vec<Value> = targets
                .into_iter()
                .map(|t| {
                    let attached = conn.sessions.values().any(|tid| tid == &t.target_id);
                    t.to_target_info(attached)
                })
                .collect();
            Ok(json!({ "targetInfos": infos }))
        }
        "Target.getTargetInfo" => {
            let target_id = params.get("targetId").and_then(Value::as_str);
            if let Some(tid) = target_id {
                let rec = state
                    .refresh_target_metadata(tid)
                    .await
                    .ok_or_else(|| CdpError::server_error(format!("No target with id '{tid}'")))?;
                let attached = conn.sessions.values().any(|id| id == tid);
                Ok(json!({ "targetInfo": rec.to_target_info(attached) }))
            } else {
                Ok(json!({
                    "targetInfo": {
                        "targetId": "browser",
                        "type": "browser",
                        "title": "",
                        "url": "",
                        "attached": true,
                        "canAccessOpener": false
                    }
                }))
            }
        }
        "Target.createBrowserContext" => {
            let ctx_id = format!("ctx-{}", state.next_id());
            state
                .registry
                .lock()
                .await
                .browser_contexts
                .insert(ctx_id.clone());
            Ok(json!({ "browserContextId": ctx_id }))
        }
        "Target.disposeBrowserContext" => {
            if let Some(ctx_id) = params.get("browserContextId").and_then(Value::as_str) {
                let to_close: Vec<String> = {
                    let mut reg = state.registry.lock().await;
                    reg.browser_contexts.remove(ctx_id);
                    let ids: Vec<String> = reg
                        .targets
                        .iter()
                        .filter(|t| t.browser_context_id.as_deref() == Some(ctx_id))
                        .map(|t| t.target_id.clone())
                        .collect();
                    reg.targets
                        .retain(|t| t.browser_context_id.as_deref() != Some(ctx_id));
                    ids
                };
                for tid in to_close {
                    if let Some(fut) = state
                        .engine
                        .close_engine_tab(&tid, state.config.action_timeout)
                    {
                        let _ = fut.await;
                    }
                    conn.sessions.retain(|_, v| v != &tid);
                }
            }
            Ok(json!({}))
        }
        "Target.getBrowserContexts" => {
            let ids: Vec<String> = state
                .registry
                .lock()
                .await
                .browser_contexts
                .iter()
                .cloned()
                .collect();
            Ok(json!({ "browserContextIds": ids }))
        }
        "Target.createTarget" => {
            let url = params.get("url").and_then(Value::as_str);
            let ctx_id = params
                .get("browserContextId")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let rec = state.create_page_target(url, ctx_id).await?;
            if conn.discover_targets {
                conn.emit(
                    None,
                    "Target.targetCreated",
                    json!({ "targetInfo": rec.to_target_info(false) }),
                )
                .await;
            }
            if conn.auto_attach {
                let sid = format!("cdp-sess-{}", state.next_id());
                conn.sessions.insert(sid.clone(), rec.target_id.clone());
                conn.emit(
                    None,
                    "Target.attachedToTarget",
                    json!({
                        "sessionId": sid,
                        "targetInfo": rec.to_target_info(true),
                        "waitingForDebugger": false,
                    }),
                )
                .await;
            }
            Ok(json!({ "targetId": rec.target_id }))
        }
        "Target.closeTarget" => {
            let tid = params
                .get("targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| CdpError::invalid_params("Target.closeTarget requires targetId"))?;
            let removed = state.registry.lock().await.remove(tid);
            if removed.is_none() {
                return Ok(json!({ "success": false }));
            }
            if let Some(fut) = state
                .engine
                .close_engine_tab(tid, state.config.action_timeout)
            {
                let _ = fut.await;
            }
            let detached_sids: Vec<String> = conn
                .sessions
                .iter()
                .filter(|(_, v)| v.as_str() == tid)
                .map(|(k, _)| k.clone())
                .collect();
            for sid in detached_sids {
                conn.sessions.remove(&sid);
                conn.emit(
                    None,
                    "Target.detachedFromTarget",
                    json!({ "sessionId": sid, "targetId": tid }),
                )
                .await;
            }
            if conn.discover_targets {
                conn.emit(None, "Target.targetDestroyed", json!({ "targetId": tid }))
                    .await;
            }
            Ok(json!({ "success": true }))
        }
        "Target.attachToTarget" => {
            let tid = params
                .get("targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("Target.attachToTarget requires targetId")
                })?;
            let rec = state
                .refresh_target_metadata(tid)
                .await
                .ok_or_else(|| CdpError::server_error(format!("No target with id '{tid}'")))?;
            let sid = format!("cdp-sess-{}", state.next_id());
            conn.sessions.insert(sid.clone(), rec.target_id.clone());
            conn.emit(
                None,
                "Target.attachedToTarget",
                json!({
                    "sessionId": sid,
                    "targetInfo": rec.to_target_info(true),
                    "waitingForDebugger": false,
                }),
            )
            .await;
            Ok(json!({ "sessionId": sid }))
        }
        "Target.detachFromTarget" => {
            if let Some(sid) = params.get("sessionId").and_then(Value::as_str) {
                if let Some(tid) = conn.sessions.remove(sid) {
                    conn.emit(
                        None,
                        "Target.detachedFromTarget",
                        json!({ "sessionId": sid, "targetId": tid }),
                    )
                    .await;
                }
            }
            Ok(json!({}))
        }
        "Target.setAutoAttach" => {
            conn.auto_attach = params
                .get("autoAttach")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            conn.flatten = params
                .get("flatten")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if conn.auto_attach && conn.page_target_id.is_none() {
                let targets = state.snapshot_all_targets().await;
                for rec in targets {
                    let already = conn.sessions.values().any(|tid| tid == &rec.target_id);
                    if already {
                        continue;
                    }
                    let sid = format!("cdp-sess-{}", state.next_id());
                    conn.sessions.insert(sid.clone(), rec.target_id.clone());
                    conn.emit(
                        None,
                        "Target.attachedToTarget",
                        json!({
                            "sessionId": sid,
                            "targetInfo": rec.to_target_info(true),
                            "waitingForDebugger": false,
                        }),
                    )
                    .await;
                }
            }
            Ok(json!({}))
        }
        "Target.setDiscoverTargets" => {
            conn.discover_targets = params
                .get("discover")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if conn.discover_targets {
                let targets = state.snapshot_all_targets().await;
                for rec in targets {
                    let attached = conn.sessions.values().any(|tid| tid == &rec.target_id);
                    conn.emit(
                        None,
                        "Target.targetCreated",
                        json!({ "targetInfo": rec.to_target_info(attached) }),
                    )
                    .await;
                }
            }
            Ok(json!({}))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_page(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "Page.enable" => {
            conn.set_domain_enabled(session_id, "Page", true);
            Ok(json!({}))
        }
        "Page.disable" => {
            conn.set_domain_enabled(session_id, "Page", false);
            Ok(json!({}))
        }
        "Page.navigate" => {
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CdpError::invalid_params("Page.navigate requires a non-empty url"))?;
            crate::security::validate_navigation_url(url, state.config.allow_file_urls)
                .map_err(|e| CdpError::invalid_params(e.to_string()))?;
            crate::security::validate_domain_allowlist(url, &state.config.allowed_domains)
                .map_err(|e| CdpError::invalid_params(e.to_string()))?;

            let tid = conn.resolve_target_id(state, session_id).await?;
            let nav = state
                .engine
                .navigate(&tid, url, state.config.navigation_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;

            let new_loader_id = format!("loader-{}", state.next_id());
            let meta = state
                .engine
                .get_tab_metadata(&tid, state.config.action_timeout)
                .await
                .ok();
            let (frame_id, final_url) = {
                let mut reg = state.registry.lock().await;
                let rec = reg
                    .get_mut(&tid)
                    .ok_or_else(|| CdpError::server_error("Target disappeared during navigation"))?;
                rec.loader_id = new_loader_id.clone();
                if let Some(m) = meta {
                    rec.url = m.url;
                    rec.title = m.title;
                } else {
                    rec.url = url.to_string();
                }
                (rec.frame_id.clone(), rec.url.clone())
            };

            if conn.is_domain_enabled(session_id, "Page") && nav.error_text.is_none() {
                emit_page_navigated(conn, session_id, &frame_id, &new_loader_id, &final_url).await;
            }
            let mut out = json!({
                "frameId": frame_id,
                "loaderId": new_loader_id,
            });
            if let (Some(err_txt), Some(obj)) = (nav.error_text, out.as_object_mut()) {
                obj.insert("errorText".to_string(), Value::String(err_txt));
            }
            Ok(out)
        }
        "Page.reload" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            state
                .engine
                .reload(&tid, state.config.navigation_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            let new_loader_id = format!("loader-{}", state.next_id());
            let rec = state.refresh_target_metadata(&tid).await;
            if let Some(r) = rec {
                {
                    let mut reg = state.registry.lock().await;
                    if let Some(entry) = reg.get_mut(&tid) {
                        entry.loader_id = new_loader_id.clone();
                    }
                }
                if conn.is_domain_enabled(session_id, "Page") {
                    emit_page_navigated(conn, session_id, &r.frame_id, &new_loader_id, &r.url).await;
                }
            }
            Ok(json!({}))
        }
        "Page.setDocumentContent" => {
            let html = params
                .get("html")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("Page.setDocumentContent requires html string")
                })?;
            let tid = conn.resolve_target_id(state, session_id).await?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(html.as_bytes());
            let data_url = format!("data:text/html;charset=utf-8;base64,{encoded}");
            let nav = state
                .engine
                .navigate(&tid, &data_url, state.config.navigation_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            if let Some(err_txt) = nav.error_text {
                return Err(CdpError::server_error(err_txt));
            }
            let new_loader_id = format!("loader-{}", state.next_id());
            if let Some(rec) = state.refresh_target_metadata(&tid).await {
                {
                    let mut reg = state.registry.lock().await;
                    if let Some(entry) = reg.get_mut(&tid) {
                        entry.loader_id = new_loader_id.clone();
                    }
                }
                if conn.is_domain_enabled(session_id, "Page") {
                    emit_page_navigated(conn, session_id, &rec.frame_id, &new_loader_id, &rec.url)
                        .await;
                }
            }
            Ok(json!({}))
        }
        "Page.getFrameTree" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let rec = state
                .refresh_target_metadata(&tid)
                .await
                .ok_or_else(|| CdpError::server_error("Target not found"))?;
            Ok(json!({
                "frameTree": {
                    "frame": frame_info_json(&rec.frame_id, &rec.loader_id, &rec.url),
                    "childFrames": []
                }
            }))
        }
        "Page.getLayoutMetrics" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let (vw, vh, scale) = {
                let reg = state.registry.lock().await;
                reg.get(&tid)
                    .map(|r| (r.viewport_width, r.viewport_height, r.device_scale_factor))
                    .unwrap_or((
                        state.config.viewport.width,
                        state.config.viewport.height,
                        1.0,
                    ))
            };
            // Best-effort probe of Stage-2 body rect for contentSize; fall back to viewport dims.
            let content = state
                .engine
                .evaluate(
                    &tid,
                    "(() => { const b = document.body; if (!b || !b.getBoundingClientRect) return null; const r = b.getBoundingClientRect(); return [r.width || 0, r.height || 0]; })()",
                    false,
                    state.config.action_timeout,
                )
                .await
                .ok()
                .and_then(|o| o.value);
            let cw = content
                .as_ref()
                .and_then(|v| v.get(0))
                .and_then(Value::as_f64)
                .unwrap_or(f64::from(vw))
                .max(f64::from(vw));
            let ch = content
                .as_ref()
                .and_then(|v| v.get(1))
                .and_then(Value::as_f64)
                .unwrap_or(f64::from(vh))
                .max(f64::from(vh));

            let layout_vp = json!({
                "pageX": 0,
                "pageY": 0,
                "clientWidth": vw,
                "clientHeight": vh,
            });
            let visual_vp = json!({
                "offsetX": 0,
                "offsetY": 0,
                "pageX": 0,
                "pageY": 0,
                "clientWidth": vw,
                "clientHeight": vh,
                "scale": scale,
                "zoom": 1,
            });
            let content_size = json!({
                "x": 0,
                "y": 0,
                "width": cw,
                "height": ch,
            });
            Ok(json!({
                "layoutViewport": layout_vp,
                "visualViewport": visual_vp,
                "contentSize": content_size,
                "cssLayoutViewport": layout_vp,
                "cssVisualViewport": visual_vp,
                "cssContentSize": content_size,
            }))
        }
        "Page.captureScreenshot" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let format = params
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("png")
                .to_string();
            let quality = params
                .get("quality")
                .and_then(Value::as_u64)
                .map(|q| q.min(100) as u8);
            let full_page = params
                .get("captureBeyondViewport")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let clip = params.get("clip").and_then(Value::as_object).map(|c| {
                ScreenshotClip {
                    x: c.get("x").and_then(Value::as_f64).unwrap_or(0.0),
                    y: c.get("y").and_then(Value::as_f64).unwrap_or(0.0),
                    width: c.get("width").and_then(Value::as_f64).unwrap_or(0.0),
                    height: c.get("height").and_then(Value::as_f64).unwrap_or(0.0),
                    scale: c.get("scale").and_then(Value::as_f64).unwrap_or(1.0),
                }
            });
            let req = ScreenshotRequest {
                format,
                quality,
                full_page,
                omit_background: false,
                clip,
            };
            let bytes = state
                .engine
                .capture_screenshot(&tid, req, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            let data = base64::engine::general_purpose::STANDARD.encode(bytes);
            Ok(json!({ "data": data }))
        }
        "Page.printToPDF" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let print_bg = params
                .get("printBackground")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let prefer_css = params
                .get("preferCSSPageSize")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bytes = state
                .engine
                .print_to_pdf(&tid, print_bg, prefer_css, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            let data = base64::engine::general_purpose::STANDARD.encode(bytes);
            Ok(json!({ "data": data }))
        }
        "Page.getNavigationHistory" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let rec = state
                .refresh_target_metadata(&tid)
                .await
                .ok_or_else(|| CdpError::server_error("Target not found"))?;
            Ok(json!({
                "currentIndex": 0,
                "entries": [{
                    "id": 1,
                    "url": rec.url,
                    "userTypedURL": rec.url,
                    "title": rec.title,
                    "transitionType": "typed"
                }]
            }))
        }
        "Page.addScriptToEvaluateOnNewDocument" => {
            Ok(json!({ "identifier": format!("script-{}", state.next_id()) }))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_runtime(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "Runtime.enable" => {
            conn.set_domain_enabled(session_id, "Runtime", true);
            if let Ok(tid) = conn.resolve_target_id(state, session_id).await {
                if let Some(rec) = state.refresh_target_metadata(&tid).await {
                    let origin = url_security_origin(&rec.url);
                    conn.emit(
                        session_id,
                        "Runtime.executionContextCreated",
                        json!({
                            "context": {
                                "id": 1,
                                "origin": origin,
                                "name": "",
                                "uniqueId": format!("ctx-{}", rec.frame_id),
                                "auxData": {
                                    "isDefault": true,
                                    "type": "default",
                                    "frameId": rec.frame_id
                                }
                            }
                        }),
                    )
                    .await;
                }
            }
            Ok(json!({}))
        }
        "Runtime.disable" => {
            conn.set_domain_enabled(session_id, "Runtime", false);
            Ok(json!({}))
        }
        "Runtime.evaluate" => {
            let expression = params
                .get("expression")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("Runtime.evaluate requires expression string")
                })?;
            let await_promise = params
                .get("awaitPromise")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tid = conn.resolve_target_id(state, session_id).await?;
            let outcome = state
                .engine
                .evaluate(&tid, expression, await_promise, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            drain_console_events(state, conn, &tid, session_id).await;
            Ok(eval_outcome_to_cdp(outcome, state.next_id()))
        }
        "Runtime.callFunctionOn" => {
            let fn_decl = params
                .get("functionDeclaration")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params(
                        "Runtime.callFunctionOn requires functionDeclaration string",
                    )
                })?;
            let await_promise = params
                .get("awaitPromise")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let object_id = params.get("objectId").and_then(Value::as_str);
            let raw_args = params
                .get("arguments")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let tid = conn.resolve_target_id(state, session_id).await?;
            let expr = build_call_function_expr(fn_decl, object_id, &raw_args)?;
            let outcome = state
                .engine
                .evaluate(&tid, &expr, await_promise, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            drain_console_events(state, conn, &tid, session_id).await;
            Ok(eval_outcome_to_cdp(outcome, state.next_id()))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_dom(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "DOM.enable" => {
            conn.set_domain_enabled(session_id, "DOM", true);
            Ok(json!({}))
        }
        "DOM.disable" => {
            conn.set_domain_enabled(session_id, "DOM", false);
            Ok(json!({}))
        }
        "DOM.getDocument" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let depth = params.get("depth").and_then(Value::as_i64);
            dom_get_document(state, &tid, depth).await
        }
        "DOM.getFlattenedDocument" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let depth = params.get("depth").and_then(Value::as_i64);
            let doc = dom_get_document(state, &tid, depth).await?;
            let root = doc.get("root").cloned().unwrap_or(Value::Null);
            Ok(json!({ "nodes": [root] }))
        }
        "DOM.querySelector" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = params.get("nodeId").and_then(Value::as_i64).unwrap_or(1);
            let selector = params
                .get("selector")
                .and_then(Value::as_str)
                .ok_or_else(|| CdpError::invalid_params("DOM.querySelector requires selector"))?;
            dom_query_selector(state, &tid, node_id, selector).await
        }
        "DOM.querySelectorAll" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = params.get("nodeId").and_then(Value::as_i64).unwrap_or(1);
            let selector = params
                .get("selector")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("DOM.querySelectorAll requires selector")
                })?;
            dom_query_selector_all(state, &tid, node_id, selector).await
        }
        "DOM.getOuterHTML" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = extract_node_id(&params);
            dom_get_outer_html(state, &tid, node_id).await
        }
        "DOM.getBoxModel" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = extract_node_id(&params).ok_or_else(|| {
                CdpError::invalid_params("DOM.getBoxModel requires nodeId or backendNodeId")
            })?;
            dom_get_box_model(state, &tid, node_id).await
        }
        "DOM.describeNode" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = extract_node_id(&params).unwrap_or(1);
            dom_describe_node(state, &tid, node_id).await
        }
        "DOM.resolveNode" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = extract_node_id(&params).ok_or_else(|| {
                CdpError::invalid_params("DOM.resolveNode requires nodeId or backendNodeId")
            })?;
            dom_resolve_node(state, &tid, node_id).await
        }
        "DOM.requestNode" => {
            let obj_id = params.get("objectId").and_then(Value::as_str).unwrap_or("");
            let nid = parse_node_object_id(obj_id).unwrap_or(0);
            Ok(json!({ "nodeId": nid }))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_css(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "CSS.enable" => {
            conn.set_domain_enabled(session_id, "CSS", true);
            Ok(json!({}))
        }
        "CSS.disable" => {
            conn.set_domain_enabled(session_id, "CSS", false);
            Ok(json!({}))
        }
        "CSS.getComputedStyleForNode" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let node_id = params
                .get("nodeId")
                .and_then(Value::as_i64)
                .ok_or_else(|| {
                    CdpError::invalid_params("CSS.getComputedStyleForNode requires nodeId")
                })?;
            css_get_computed_style(state, &tid, node_id).await
        }
        _ => Ok(json!({})),
    }
}

async fn handle_accessibility(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "Accessibility.enable" => {
            conn.set_domain_enabled(session_id, "Accessibility", true);
            if let Ok(tid) = conn.resolve_target_id(state, session_id).await {
                let frame_id = target_frame_id(state, &tid).await;
                if let Ok(tree) = accessibility_get_full_tree(state, &tid, &frame_id, Some(1)).await
                {
                    if let Some(root) = tree.pointer("/nodes/0").cloned() {
                        conn.emit(
                            session_id,
                            "Accessibility.loadComplete",
                            json!({ "root": root }),
                        )
                        .await;
                    }
                }
            }
            Ok(json!({}))
        }
        "Accessibility.disable" => {
            conn.set_domain_enabled(session_id, "Accessibility", false);
            Ok(json!({}))
        }
        "Accessibility.getFullAXTree" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let frame_id = target_frame_id(state, &tid).await;
            let depth = params
                .get("depth")
                .and_then(Value::as_u64)
                .map(|d| d as usize);
            accessibility_get_full_tree(state, &tid, &frame_id, depth).await
        }
        "Accessibility.getPartialAXTree" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let frame_id = target_frame_id(state, &tid).await;
            let node_id = extract_node_id(&params);
            let fetch_relatives = params
                .get("fetchRelatives")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            accessibility_get_partial_tree(state, &tid, &frame_id, node_id, fetch_relatives).await
        }
        "Accessibility.queryAXTree" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let frame_id = target_frame_id(state, &tid).await;
            let role = params
                .get("role")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let accessible_name = params
                .get("accessibleName")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            accessibility_query_tree(state, &tid, &frame_id, role, accessible_name).await
        }
        _ => Ok(json!({})),
    }
}

async fn handle_input(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    let tid = conn.resolve_target_id(state, session_id).await?;
    match method {
        "Input.dispatchMouseEvent" => {
            let kind_str = params
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("Input.dispatchMouseEvent requires type")
                })?;
            let kind = match kind_str {
                "mouseMoved" => MouseEventType::Moved,
                "mousePressed" => MouseEventType::Pressed,
                "mouseReleased" => MouseEventType::Released,
                "mouseWheel" => MouseEventType::Wheel,
                other => {
                    return Err(CdpError::invalid_params(format!(
                        "unsupported mouse event type '{other}'"
                    )));
                }
            };
            let ev = MouseEvent {
                kind,
                x: params.get("x").and_then(Value::as_f64).unwrap_or(0.0),
                y: params.get("y").and_then(Value::as_f64).unwrap_or(0.0),
                button: params
                    .get("button")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                buttons: params
                    .get("buttons")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                click_count: params
                    .get("clickCount")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                modifiers: params
                    .get("modifiers")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
                delta_x: params.get("deltaX").and_then(Value::as_f64),
                delta_y: params.get("deltaY").and_then(Value::as_f64),
            };
            state
                .engine
                .dispatch_mouse(&tid, ev, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        "Input.dispatchKeyEvent" => {
            let kind_str = params
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CdpError::invalid_params("Input.dispatchKeyEvent requires type")
                })?;
            let kind = match kind_str {
                "rawKeyDown" => KeyEventType::RawKeyDown,
                "keyDown" => KeyEventType::KeyDown,
                "keyUp" => KeyEventType::KeyUp,
                "char" => KeyEventType::Char,
                other => {
                    return Err(CdpError::invalid_params(format!(
                        "unsupported key event type '{other}'"
                    )));
                }
            };
            let ev = KeyEvent {
                kind,
                key: params
                    .get("key")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                code: params
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                text: params
                    .get("text")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                modifiers: params
                    .get("modifiers")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
                windows_vk: params
                    .get("windowsVirtualKeyCode")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32,
            };
            state
                .engine
                .dispatch_key(&tid, ev, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        "Input.insertText" => {
            let text = params
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| CdpError::invalid_params("Input.insertText requires text"))?;
            state
                .engine
                .insert_text(&tid, text, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_emulation(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    let tid = conn.resolve_target_id(state, session_id).await?;
    match method {
        "Emulation.setDeviceMetricsOverride" => {
            let width = params
                .get("width")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    CdpError::invalid_params("Emulation.setDeviceMetricsOverride requires width")
                })?;
            let height = params
                .get("height")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    CdpError::invalid_params("Emulation.setDeviceMetricsOverride requires height")
                })?;
            let clamped_w = (width as u32).clamp(64, 16_384);
            let clamped_h = (height as u32).clamp(64, 16_384);
            let scale = params
                .get("deviceScaleFactor")
                .and_then(Value::as_f64)
                .filter(|s| s.is_finite() && *s > 0.0)
                .unwrap_or(1.0);
            let mobile = params
                .get("mobile")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            state
                .engine
                .set_viewport(&tid, clamped_w, clamped_h, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            {
                let mut reg = state.registry.lock().await;
                if let Some(rec) = reg.get_mut(&tid) {
                    rec.viewport_width = clamped_w;
                    rec.viewport_height = clamped_h;
                    rec.device_scale_factor = scale;
                    rec.mobile = mobile;
                }
            }
            Ok(json!({}))
        }
        "Emulation.setEmulatedMedia" => {
            let mut req = MediaEmulationRequest {
                media: params
                    .get("media")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                ..MediaEmulationRequest::default()
            };
            if let Some(features) = params.get("features").and_then(Value::as_array) {
                for f in features {
                    let name = f.get("name").and_then(Value::as_str).unwrap_or("");
                    let val = f.get("value").and_then(Value::as_str).map(ToOwned::to_owned);
                    match name {
                        "prefers-color-scheme" => req.color_scheme = val,
                        "prefers-reduced-motion" => req.reduced_motion = val,
                        "forced-colors" => req.forced_colors = val,
                        "prefers-contrast" => req.contrast = val,
                        _ => {}
                    }
                }
            }
            state
                .engine
                .emulate_media(&tid, req, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_network(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "Network.enable" => {
            conn.set_domain_enabled(session_id, "Network", true);
            Ok(json!({}))
        }
        "Network.disable" => {
            conn.set_domain_enabled(session_id, "Network", false);
            Ok(json!({}))
        }
        "Network.getCookies" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            let mut cookies = state
                .engine
                .get_cookies(&tid, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            if let Some(urls) = params
                .get("urls")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
            {
                let hosts: Vec<String> = urls
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(crate::security::extract_url_hostname)
                    .collect();
                if !hosts.is_empty() {
                    cookies.retain(|c| {
                        let dom = c
                            .get("domain")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim_start_matches('.')
                            .to_ascii_lowercase();
                        hosts.iter().any(|h| h == &dom || h.ends_with(&format!(".{dom}")))
                    });
                }
            }
            Ok(json!({ "cookies": cookies }))
        }
        "Network.setCookie" => {
            if params
                .get("name")
                .and_then(Value::as_str)
                .is_none_or(|s| s.is_empty())
            {
                return Err(CdpError::invalid_params("Network.setCookie requires name"));
            }
            let tid = conn.resolve_target_id(state, session_id).await?;
            let ok = state
                .engine
                .set_cookie(&tid, params, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({ "success": ok }))
        }
        "Network.setCookies" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            if let Some(arr) = params.get("cookies").and_then(Value::as_array) {
                for c in arr {
                    let _ = state
                        .engine
                        .set_cookie(&tid, c.clone(), state.config.action_timeout)
                        .await;
                }
            }
            Ok(json!({}))
        }
        "Network.deleteCookies" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| CdpError::invalid_params("Network.deleteCookies requires name"))?;
            let domain = params.get("domain").and_then(Value::as_str);
            let path = params.get("path").and_then(Value::as_str);
            let tid = conn.resolve_target_id(state, session_id).await?;
            state
                .engine
                .delete_cookies(&tid, name, domain, path, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        "Network.clearBrowserCookies" => {
            let tid = conn.resolve_target_id(state, session_id).await?;
            state
                .engine
                .clear_cookies(&tid, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        "Network.emulateNetworkConditions" => {
            let offline = params
                .get("offline")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let tid = conn.resolve_target_id(state, session_id).await?;
            state
                .engine
                .set_offline(&tid, offline, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;
            Ok(json!({}))
        }
        _ => Ok(json!({})),
    }
}

async fn handle_webmcp(
    state: &CdpServerState,
    conn: &mut ClientConnection,
    method: &str,
    params: Value,
    session_id: Option<&str>,
) -> Result<Value, CdpError> {
    match method {
        "WebMCP.enable" => {
            conn.set_domain_enabled(session_id, "WebMCP", true);
            let tid = conn.resolve_target_id(state, session_id).await?;
            let frame_id = target_frame_id(state, &tid).await;
            let list_expr = r#"(async () => {
                const mc = typeof navigator !== 'undefined' ? navigator.modelContext : null;
                const raw = [];
                const seen = new Set();
                let mcTools = [];
                if (mc && typeof mc.getTools === 'function') mcTools = await mc.getTools();
                else if (mc && typeof mc.listTools === 'function') mcTools = await mc.listTools();
                for (const t of (mcTools || [])) {
                    if (t && t.name && !seen.has(String(t.name))) {
                        seen.add(String(t.name));
                        raw.push(t);
                    }
                }
                if (Array.isArray(globalThis.__webmcpTools)) {
                    for (const t of globalThis.__webmcpTools) {
                        if (t && t.name && !seen.has(String(t.name))) {
                            seen.add(String(t.name));
                            raw.push(t);
                        }
                    }
                }
                return raw.map(t => ({
                    name: String(t.name),
                    description: String(t.description || ''),
                    inputSchema: t.inputSchema ?? undefined,
                    annotations: t.annotations ?? undefined
                }));
            })()"#;
            if let Ok(out) = state
                .engine
                .evaluate(&tid, list_expr, true, state.config.action_timeout)
                .await
            {
                if let Some(arr) = out.value.and_then(|v| v.as_array().cloned()) {
                    if !arr.is_empty() {
                        let tools: Vec<Value> = arr
                            .into_iter()
                            .map(|mut t| {
                                if let Some(obj) = t.as_object_mut() {
                                    obj.insert("frameId".to_string(), json!(frame_id));
                                }
                                t
                            })
                            .collect();
                        conn.emit(session_id, "WebMCP.toolsAdded", json!({ "tools": tools }))
                            .await;
                    }
                }
            }
            Ok(json!({}))
        }
        "WebMCP.disable" => {
            conn.set_domain_enabled(session_id, "WebMCP", false);
            Ok(json!({}))
        }
        "WebMCP.invokeTool" => {
            let tool_name = params
                .get("toolName")
                .or_else(|| params.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    CdpError::invalid_params("WebMCP.invokeTool requires toolName")
                })?;
            let input = params
                .get("input")
                .or_else(|| params.get("params"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            let tid = if let Some(fid) = params.get("frameId").and_then(Value::as_str) {
                let reg = state.registry.lock().await;
                if let Some(rec) = reg.targets.iter().find(|t| t.frame_id == fid) {
                    rec.target_id.clone()
                } else {
                    drop(reg);
                    conn.resolve_target_id(state, session_id).await?
                }
            } else {
                conn.resolve_target_id(state, session_id).await?
            };
            let frame_id = target_frame_id(state, &tid).await;
            let invocation_id = format!("webmcp-{}", state.next_id());
            let input_str = serde_json::to_string(&input).unwrap_or_else(|_| "{}".to_string());

            conn.emit(
                session_id,
                "WebMCP.toolInvoked",
                json!({
                    "toolName": tool_name,
                    "frameId": frame_id,
                    "invocationId": invocation_id,
                    "input": input_str,
                }),
            )
            .await;

            let req_json = serde_json::to_string(&json!({
                "name": tool_name,
                "input": input,
            }))
            .map_err(|e| CdpError::invalid_params(e.to_string()))?;

            let invoke_expr = format!(
                "(async (req) => {{ \
                    try {{ \
                        const mc = typeof navigator !== 'undefined' ? navigator.modelContext : null; \
                        const legacy = Array.isArray(globalThis.__webmcpTools) \
                            ? globalThis.__webmcpTools.find(t => t && t.name === req.name && typeof t.execute === 'function') \
                            : null; \
                        if (mc && (typeof mc.callTool === 'function' || typeof mc.executeTool === 'function')) {{ \
                            let registered = null; \
                            if (typeof mc.getTools === 'function') registered = await mc.getTools(); \
                            else if (typeof mc.listTools === 'function') registered = await mc.listTools(); \
                            const hasRegistered = !Array.isArray(registered) || registered.some(t => t && t.name === req.name); \
                            if (hasRegistered || !legacy) {{ \
                                const res = typeof mc.callTool === 'function' \
                                    ? await mc.callTool(req.name, req.input || {{}}) \
                                    : await mc.executeTool(req.name, req.input || {{}}); \
                                return {{ ok: true, output: res === undefined ? null : res }}; \
                            }} \
                        }} \
                        if (legacy) {{ \
                            const res = await legacy.execute(req.input || {{}}); \
                            return {{ ok: true, output: res === undefined ? null : res }}; \
                        }} \
                        return {{ ok: false, error: 'no such tool: ' + req.name }}; \
                    }} catch (e) {{ \
                        return {{ ok: false, error: String(e && e.message ? e.message : e) }}; \
                    }} \
                }})({req_json})"
            );

            let eval_res = state
                .engine
                .evaluate(&tid, &invoke_expr, true, state.config.action_timeout)
                .await
                .map_err(|e| CdpError::server_error(e.to_string()))?;

            let (status, output, error_text) = if let Some(exc) = eval_res.exception {
                ("Error", None, Some(exc))
            } else if let Some(val) = eval_res.value {
                if val.get("ok").and_then(Value::as_bool) == Some(true) {
                    ("Completed", val.get("output").cloned(), None)
                } else {
                    (
                        "Error",
                        None,
                        Some(
                            val.get("error")
                                .and_then(Value::as_str)
                                .unwrap_or("WebMCP tool invocation failed")
                                .to_string(),
                        ),
                    )
                }
            } else {
                ("Error", None, Some("empty WebMCP tool result".to_string()))
            };

            let mut responded = json!({
                "invocationId": invocation_id,
                "status": status,
            });
            if let Some(obj) = responded.as_object_mut() {
                if let Some(ref out_val) = output {
                    obj.insert("output".to_string(), out_val.clone());
                }
                if let Some(ref err_txt) = error_text {
                    obj.insert("errorText".to_string(), Value::String(err_txt.clone()));
                }
            }
            conn.emit(session_id, "WebMCP.toolResponded", responded.clone())
                .await;
            Ok(responded)
        }
        "WebMCP.cancelInvocation" => Ok(json!({})),
        _ => Err(CdpError::method_not_found(method)),
    }
}

async fn emit_page_navigated(
    conn: &ClientConnection,
    session_id: Option<&str>,
    frame_id: &str,
    loader_id: &str,
    url: &str,
) {
    conn.emit(
        session_id,
        "Page.frameNavigated",
        json!({ "frame": frame_info_json(frame_id, loader_id, url) }),
    )
    .await;
    conn.emit(
        session_id,
        "Page.domContentEventFired",
        json!({ "timestamp": monotonic_secs() }),
    )
    .await;
    conn.emit(
        session_id,
        "Page.loadEventFired",
        json!({ "timestamp": monotonic_secs() }),
    )
    .await;
}

fn frame_info_json(frame_id: &str, loader_id: &str, url: &str) -> Value {
    let domain = crate::security::extract_url_hostname(url).unwrap_or_default();
    let origin = url_security_origin(url);
    json!({
        "id": frame_id,
        "loaderId": loader_id,
        "url": url,
        "domainAndRegistry": domain,
        "securityOrigin": origin,
        "mimeType": "text/html",
    })
}

fn url_security_origin(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.is_empty() {
            return format!("{scheme}://{authority}");
        }
    }
    "null".to_string()
}

fn monotonic_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

async fn target_frame_id(state: &CdpServerState, target_id: &str) -> String {
    state
        .registry
        .lock()
        .await
        .get(target_id)
        .map(|r| r.frame_id.clone())
        .unwrap_or_else(|| "frame-1".to_string())
}

fn extract_node_id(params: &Value) -> Option<i64> {
    params
        .get("nodeId")
        .or_else(|| params.get("backendNodeId"))
        .and_then(Value::as_i64)
        .or_else(|| {
            params
                .get("objectId")
                .and_then(Value::as_str)
                .and_then(parse_node_object_id)
        })
}

fn parse_node_object_id(object_id: &str) -> Option<i64> {
    object_id.strip_prefix("node:")?.parse::<i64>().ok()
}

fn build_call_function_expr(
    fn_decl: &str,
    object_id: Option<&str>,
    raw_args: &[Value],
) -> Result<String, CdpError> {
    let this_expr = match object_id.and_then(parse_node_object_id) {
        Some(cdp_nid) => {
            let arena_nid = cdp_nid.saturating_sub(1).max(0);
            format!("findByNid({arena_nid})")
        }
        None => "globalThis".to_string(),
    };

    let mut arg_exprs = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        if let Some(obj_id) = arg.get("objectId").and_then(Value::as_str) {
            if let Some(cdp_nid) = parse_node_object_id(obj_id) {
                let arena_nid = cdp_nid.saturating_sub(1).max(0);
                arg_exprs.push(format!("findByNid({arena_nid})"));
                continue;
            }
        }
        if let Some(unser) = arg.get("unserializableValue").and_then(Value::as_str) {
            match unser {
                "undefined" => arg_exprs.push("undefined".to_string()),
                "NaN" => arg_exprs.push("NaN".to_string()),
                "Infinity" => arg_exprs.push("Infinity".to_string()),
                "-Infinity" => arg_exprs.push("-Infinity".to_string()),
                "-0" => arg_exprs.push("-0".to_string()),
                _ => arg_exprs.push("undefined".to_string()),
            }
            continue;
        }
        if let Some(val) = arg.get("value") {
            let lit = serde_json::to_string(val)
                .map_err(|e| CdpError::invalid_params(format!("invalid argument: {e}")))?;
            arg_exprs.push(lit);
        } else {
            arg_exprs.push("undefined".to_string());
        }
    }

    Ok(format!(
        r#"(() => {{
            const findByNid = (targetNid) => {{
                if (targetNid === 0) return document;
                const stack = [];
                if (document.documentElement) stack.push(document.documentElement);
                let visited = 0;
                while (stack.length > 0 && visited < 20000) {{
                    const cur = stack.pop();
                    visited++;
                    if (!cur) continue;
                    if (cur.__nid === targetNid) return cur;
                    const kids = cur.childNodes || [];
                    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
                }}
                return null;
            }};
            const __fn = ({fn_decl});
            const __this = {this_expr};
            return __fn.apply(__this, [{args}]);
        }})()"#,
        args = arg_exprs.join(", ")
    ))
}

fn eval_outcome_to_cdp(out: EvalOutcome, exception_id: u64) -> Value {
    if let Some(exc) = out.exception {
        return json!({
            "result": {
                "type": "object",
                "subtype": "error",
                "className": "Error",
                "description": exc,
            },
            "exceptionDetails": {
                "exceptionId": exception_id,
                "text": "Uncaught",
                "lineNumber": 0,
                "columnNumber": 0,
                "exception": {
                    "type": "object",
                    "subtype": "error",
                    "className": "Error",
                    "description": exc,
                }
            }
        });
    }
    if out.undefined {
        return json!({ "result": { "type": "undefined" } });
    }
    let result = match out.value {
        None => json!({
            "type": "object",
            "description": out.description.unwrap_or_else(|| "Object".to_string())
        }),
        Some(Value::Null) => json!({ "type": "object", "subtype": "null", "value": Value::Null }),
        Some(Value::Bool(b)) => json!({ "type": "boolean", "value": b }),
        Some(Value::Number(n)) => json!({
            "type": "number",
            "value": n,
            "description": n.to_string(),
        }),
        Some(Value::String(s)) => json!({ "type": "string", "value": s }),
        Some(Value::Array(arr)) => {
            let desc = format!("Array({})", arr.len());
            json!({
                "type": "object",
                "subtype": "array",
                "className": "Array",
                "description": desc,
                "value": Value::Array(arr),
            })
        }
        Some(Value::Object(map)) => json!({
            "type": "object",
            "className": "Object",
            "description": out.description.unwrap_or_else(|| "Object".to_string()),
            "value": Value::Object(map),
        }),
    };
    json!({ "result": result })
}

async fn drain_console_events(
    state: &CdpServerState,
    conn: &ClientConnection,
    target_id: &str,
    session_id: Option<&str>,
) {
    let telem = state.engine.drain_telemetry(target_id);
    if !conn.is_domain_enabled(session_id, "Runtime") {
        return;
    }
    for (level, text) in telem.console {
        conn.emit(
            session_id,
            "Runtime.consoleAPICalled",
            json!({
                "type": level,
                "args": [{ "type": "string", "value": text }],
                "executionContextId": 1,
                "timestamp": monotonic_secs(),
            }),
        )
        .await;
    }
}
