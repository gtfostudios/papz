//! Native W3C WebDriver BiDi WebSocket client and `FirefoxBidiEngine` backend.
//!
//! Independent Rust implementation speaking W3C WebDriver BiDi directly to stock
//! headless Firefox (`--remote-debugging-port=0`) — zero geckodriver, zero Node.js,
//! and zero custom-patched browser builds required.

use crate::engine::{
    BrowserEngine, BrowserKind, EngineFuture, EvalOutcome, KeyEvent, KeyEventType,
    MediaEmulationRequest, MouseEvent, MouseEventType, NavigateResult, ScreenshotRequest,
    TabMetadata,
};
use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

const EVENT_CHANNEL_CAPACITY: usize = 1024;
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
pub struct BidiEvent {
    pub method: String,
    pub params: Value,
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

/// Async W3C WebDriver BiDi JSON-RPC client over WebSocket.
pub struct BidiClient {
    next_id: AtomicU64,
    outbound_tx: mpsc::Sender<String>,
    pending: PendingMap,
    events_tx: broadcast::Sender<BidiEvent>,
    io_tasks: Vec<JoinHandle<()>>,
}

impl BidiClient {
    /// Connect to a WebDriver BiDi endpoint (e.g. `ws://127.0.0.1:<port>` -> `/session`).
    pub async fn connect(ws_base_url: &str) -> Result<Arc<Self>> {
        let trimmed = ws_base_url.trim_end_matches('/');
        let ws_url = if trimmed.ends_with("/session") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/session")
        };

        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .with_context(|| format!("failed to connect to WebDriver BiDi WebSocket {ws_url}"))?;

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAPACITY);
        let (events_tx, _) = broadcast::channel::<BidiEvent>(EVENT_CHANNEL_CAPACITY);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        // 1. Writer task: forwards serialized BiDi commands onto the WebSocket.
        let writer_task = tokio::spawn(async move {
            while let Some(payload) = outbound_rx.recv().await {
                if ws_sink.send(Message::Text(payload)).await.is_err() {
                    break;
                }
            }
            let _ = ws_sink.close().await;
        });

        // 2. Reader task: routes BiDi success/error responses and broadcasts BiDi events.
        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            while let Some(frame) = ws_source.next().await {
                let text = match frame {
                    Ok(Message::Text(t)) => t,
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => continue,
                };
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };

                let msg_type = val.get("type").and_then(Value::as_str).unwrap_or("");
                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    let tx = { pending_reader.lock().await.remove(&id) };
                    if let Some(tx) = tx {
                        let outcome = if msg_type == "error" {
                            let err = val
                                .get("error")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown error");
                            let msg = val
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("BiDi command failed");
                            Err(anyhow!("BiDi error ({err}): {msg}"))
                        } else {
                            Ok(val.get("result").cloned().unwrap_or_else(|| json!({})))
                        };
                        let _ = tx.send(outcome);
                    }
                } else if msg_type == "event" {
                    if let Some(method) = val.get("method").and_then(Value::as_str) {
                        let event = BidiEvent {
                            method: method.to_string(),
                            params: val.get("params").cloned().unwrap_or_else(|| json!({})),
                        };
                        let _ = events_reader.send(event);
                    }
                }
            }

            let mut map = pending_reader.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(anyhow!("WebDriver BiDi WebSocket connection closed")));
            }
        });

        Ok(Arc::new(Self {
            next_id: AtomicU64::new(1),
            outbound_tx,
            pending,
            events_tx,
            io_tasks: vec![writer_task, reader_task],
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BidiEvent> {
        self.events_tx.subscribe()
    }

    pub async fn call(&self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            self.pending.lock().await.insert(id, tx);
        }

        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let encoded = serde_json::to_string(&payload)?;
        if self.outbound_tx.send(encoded).await.is_err() {
            self.pending.lock().await.remove(&id);
            return Err(anyhow!(
                "BiDi writer channel closed before sending {method}"
            ));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow!("BiDi call {method} cancelled (socket closed)")),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(anyhow!(
                    "BiDi call {method} timed out after {}ms",
                    timeout.as_millis()
                ))
            }
        }
    }
}

impl Drop for BidiClient {
    fn drop(&mut self) {
        for task in &self.io_tasks {
            task.abort();
        }
    }
}

/// Extract Firefox's advertised `WebDriver BiDi listening on ws://...` URL from stderr.
pub fn extract_bidi_ws_url(line: &str) -> Option<String> {
    const MARKER: &str = "WebDriver BiDi listening on ";
    let idx = line.find(MARKER)?;
    let url = line[idx + MARKER.len()..].trim();
    if url.starts_with("ws://") || url.starts_with("wss://") {
        Some(url.to_string())
    } else {
        None
    }
}

/// Decode a W3C WebDriver BiDi `RemoteValue` into a standard `serde_json::Value`
/// matching CDP `Runtime.evaluate(returnByValue: true)` output shapes.
pub fn decode_bidi_remote_value(rv: &Value) -> Value {
    let ty = rv.get("type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "undefined" | "null" => Value::Null,
        "boolean" => rv.get("value").cloned().unwrap_or(Value::Bool(false)),
        "string" => rv
            .get("value")
            .cloned()
            .unwrap_or_else(|| Value::String(String::new())),
        "number" => match rv.get("value") {
            Some(Value::Number(n)) => Value::Number(n.clone()),
            Some(Value::String(s)) => match s.as_str() {
                "-0" => json!(0),
                "NaN" | "Infinity" | "-Infinity" => Value::Null,
                other => other
                    .parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map(Value::Number)
                    .unwrap_or(Value::Null),
            },
            _ => Value::Null,
        },
        "bigint" => rv
            .get("value")
            .and_then(Value::as_str)
            .map(|s| Value::String(s.to_string()))
            .unwrap_or(Value::Null),
        "array" | "set" | "nodelist" | "htmlcollection" => {
            let items = rv
                .get("value")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(decode_bidi_remote_value).collect())
                .unwrap_or_default();
            Value::Array(items)
        }
        "object" | "map" => {
            let mut map = Map::new();
            if let Some(entries) = rv.get("value").and_then(Value::as_array) {
                for pair in entries {
                    if let Some(pair_arr) = pair.as_array() {
                        if pair_arr.len() == 2 {
                            let key = match &pair_arr[0] {
                                Value::String(s) => s.clone(),
                                other => match decode_bidi_remote_value(other) {
                                    Value::String(s) => s,
                                    v => v.to_string(),
                                },
                            };
                            map.insert(key, decode_bidi_remote_value(&pair_arr[1]));
                        }
                    }
                }
            }
            Value::Object(map)
        }
        "date" => rv.get("value").cloned().unwrap_or(Value::Null),
        "regexp" => {
            let pattern = rv
                .pointer("/value/pattern")
                .and_then(Value::as_str)
                .unwrap_or("");
            let flags = rv
                .pointer("/value/flags")
                .and_then(Value::as_str)
                .unwrap_or("");
            Value::String(format!("/{pattern}/{flags}"))
        }
        _ => rv.get("value").cloned().unwrap_or(Value::Null),
    }
}

/// Map a DOM key name (e.g. `"Enter"`, `"Tab"`, `"Control"`, `"ArrowDown"`) to its
/// W3C WebDriver Private Use Area Unicode codepoint (or single-character string).
pub fn webdriver_key_value(key: &str) -> String {
    match key {
        "Cancel" => "\u{E001}".to_string(),
        "Help" => "\u{E002}".to_string(),
        "Backspace" => "\u{E003}".to_string(),
        "Tab" => "\u{E004}".to_string(),
        "Clear" => "\u{E005}".to_string(),
        "Return" => "\u{E006}".to_string(),
        "Enter" => "\u{E007}".to_string(),
        "Shift" => "\u{E008}".to_string(),
        "Control" | "ControlOrMeta" => "\u{E009}".to_string(),
        "Alt" => "\u{E00A}".to_string(),
        "Pause" => "\u{E00B}".to_string(),
        "Escape" => "\u{E00C}".to_string(),
        "Space" | " " => " ".to_string(),
        "PageUp" => "\u{E00E}".to_string(),
        "PageDown" => "\u{E00F}".to_string(),
        "End" => "\u{E010}".to_string(),
        "Home" => "\u{E011}".to_string(),
        "ArrowLeft" => "\u{E012}".to_string(),
        "ArrowUp" => "\u{E013}".to_string(),
        "ArrowRight" => "\u{E014}".to_string(),
        "ArrowDown" => "\u{E015}".to_string(),
        "Insert" => "\u{E016}".to_string(),
        "Delete" => "\u{E017}".to_string(),
        "F1" => "\u{E031}".to_string(),
        "F2" => "\u{E032}".to_string(),
        "F3" => "\u{E033}".to_string(),
        "F4" => "\u{E034}".to_string(),
        "F5" => "\u{E035}".to_string(),
        "F6" => "\u{E036}".to_string(),
        "F7" => "\u{E037}".to_string(),
        "F8" => "\u{E038}".to_string(),
        "F9" => "\u{E039}".to_string(),
        "F10" => "\u{E03A}".to_string(),
        "F11" => "\u{E03B}".to_string(),
        "F12" => "\u{E03C}".to_string(),
        "Meta" => "\u{E03D}".to_string(),
        other => other.to_string(),
    }
}

fn mouse_button_code(button: Option<&str>) -> u32 {
    match button.unwrap_or("left") {
        "middle" => 1,
        "right" => 2,
        "back" => 3,
        "forward" => 4,
        _ => 0,
    }
}

/// Normalize a BiDi `storage.getCookies` cookie object into our canonical JSON cookie shape.
pub fn normalize_bidi_cookie(raw: &Value) -> Value {
    let val_str = raw
        .pointer("/value/value")
        .and_then(Value::as_str)
        .or_else(|| raw.get("value").and_then(Value::as_str))
        .unwrap_or("");
    let same_site = match raw
        .get("sameSite")
        .and_then(Value::as_str)
        .unwrap_or("none")
    {
        "strict" => "Strict",
        "lax" => "Lax",
        "none" => "None",
        other => other,
    };
    json!({
        "name": raw.get("name").and_then(Value::as_str).unwrap_or(""),
        "value": val_str,
        "domain": raw.get("domain").and_then(Value::as_str).unwrap_or(""),
        "path": raw.get("path").and_then(Value::as_str).unwrap_or("/"),
        "expires": raw.get("expiry").and_then(Value::as_f64).unwrap_or(-1.0),
        "httpOnly": raw.get("httpOnly").and_then(Value::as_bool).unwrap_or(false),
        "secure": raw.get("secure").and_then(Value::as_bool).unwrap_or(false),
        "sameSite": same_site,
    })
}

/// Native Firefox `BrowserEngine` speaking W3C WebDriver BiDi directly over WebSockets.
pub struct FirefoxBidiEngine {
    bidi: Arc<BidiClient>,
    browser_version_str: String,
}

impl FirefoxBidiEngine {
    pub fn new(bidi: Arc<BidiClient>, browser_version_str: String) -> Self {
        Self {
            bidi,
            browser_version_str,
        }
    }

    pub fn client(&self) -> &Arc<BidiClient> {
        &self.bidi
    }
}

impl BrowserEngine for FirefoxBidiEngine {
    fn kind(&self) -> BrowserKind {
        BrowserKind::Firefox
    }

    fn browser_version(&self, _timeout: Duration) -> EngineFuture<'_, String> {
        let ver = self.browser_version_str.clone();
        Box::pin(async move { Ok(ver) })
    }

    fn navigate<'a>(
        &'a self,
        tab: &'a str,
        url: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, NavigateResult> {
        Box::pin(async move {
            match self
                .bidi
                .call(
                    "browsingContext.navigate",
                    json!({
                        "context": tab,
                        "url": url,
                        "wait": "complete"
                    }),
                    timeout,
                )
                .await
            {
                Ok(_) => Ok(NavigateResult {
                    error_text: None,
                    is_document_load: true,
                }),
                Err(e) => Ok(NavigateResult {
                    error_text: Some(e.to_string()),
                    is_document_load: false,
                }),
            }
        })
    }

    fn navigate_back<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            match self
                .bidi
                .call(
                    "browsingContext.traverseHistory",
                    json!({ "context": tab, "delta": -1 }),
                    timeout,
                )
                .await
            {
                Ok(_) => Ok(true),
                Err(_) => Ok(false),
            }
        })
    }

    fn navigate_forward<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            match self
                .bidi
                .call(
                    "browsingContext.traverseHistory",
                    json!({ "context": tab, "delta": 1 }),
                    timeout,
                )
                .await
            {
                Ok(_) => Ok(true),
                Err(_) => Ok(false),
            }
        })
    }

    fn reload<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.bidi
                .call(
                    "browsingContext.reload",
                    json!({ "context": tab, "wait": "complete" }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn evaluate<'a>(
        &'a self,
        tab: &'a str,
        expression: &'a str,
        await_promise: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, EvalOutcome> {
        Box::pin(async move {
            let res = self
                .bidi
                .call(
                    "script.evaluate",
                    json!({
                        "expression": expression,
                        "target": { "context": tab },
                        "awaitPromise": await_promise,
                        "resultOwnership": "none",
                        "serializationOptions": {
                            "maxDomDepth": 0,
                            "maxObjectDepth": 12
                        }
                    }),
                    timeout,
                )
                .await?;

            if res.get("type").and_then(Value::as_str) == Some("exception") {
                let desc = res
                    .pointer("/exceptionDetails/text")
                    .and_then(Value::as_str)
                    .unwrap_or("JavaScript evaluation threw an exception")
                    .to_string();
                return Ok(EvalOutcome {
                    value: None,
                    undefined: false,
                    description: None,
                    exception: Some(desc),
                });
            }

            let rv = res.get("result").cloned().unwrap_or_else(|| json!({}));
            let is_undef = rv.get("type").and_then(Value::as_str) == Some("undefined");
            if is_undef {
                return Ok(EvalOutcome {
                    value: None,
                    undefined: true,
                    description: Some("undefined".to_string()),
                    exception: None,
                });
            }
            let decoded = decode_bidi_remote_value(&rv);
            Ok(EvalOutcome {
                value: Some(decoded),
                undefined: false,
                description: None,
                exception: None,
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        tab: &'a str,
        req: ScreenshotRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let mime = match req.format.as_str() {
                "jpeg" | "jpg" => "image/jpeg",
                "webp" => "image/webp",
                _ => "image/png",
            };
            let mut fmt_obj = json!({ "type": mime });
            if let (Some(q), Some(obj)) = (req.quality, fmt_obj.as_object_mut()) {
                if mime != "image/png" {
                    obj.insert("quality".to_string(), json!(f64::from(q) / 100.0));
                }
            }
            let mut params = json!({
                "context": tab,
                "origin": if req.full_page { "document" } else { "viewport" },
                "format": fmt_obj,
            });
            if let (Some(c), Some(obj)) = (req.clip, params.as_object_mut()) {
                obj.insert(
                    "clip".to_string(),
                    json!({
                        "type": "box",
                        "x": c.x,
                        "y": c.y,
                        "width": c.width,
                        "height": c.height
                    }),
                );
            }

            let shot = self
                .bidi
                .call("browsingContext.captureScreenshot", params, timeout)
                .await?;
            let b64 = shot
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("browsingContext.captureScreenshot returned no data"))?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode base64 screenshot from Firefox BiDi")
        })
    }

    fn set_viewport<'a>(
        &'a self,
        tab: &'a str,
        width: u32,
        height: u32,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.bidi
                .call(
                    "browsingContext.setViewport",
                    json!({
                        "context": tab,
                        "viewport": {
                            "width": width,
                            "height": height
                        },
                        "devicePixelRatio": 1.0
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn emulate_media<'a>(
        &'a self,
        tab: &'a str,
        req: MediaEmulationRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            if let Some(ref scheme) = req.color_scheme {
                let _ = self
                    .bidi
                    .call(
                        "emulation.setColorSchemeOverride",
                        json!({
                            "contexts": [tab],
                            "colorScheme": scheme
                        }),
                        timeout,
                    )
                    .await;
            }
            if let Some(ref fc) = req.forced_colors {
                let theme = if fc == "active" {
                    Value::String("dark".to_string())
                } else {
                    Value::Null
                };
                let _ = self
                    .bidi
                    .call(
                        "emulation.setForcedColorsModeThemeOverride",
                        json!({
                            "contexts": [tab],
                            "theme": theme
                        }),
                        timeout,
                    )
                    .await;
            }
            Ok(())
        })
    }

    fn dispatch_mouse<'a>(
        &'a self,
        tab: &'a str,
        ev: MouseEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let x = ev.x.round() as i64;
            let y = ev.y.round() as i64;
            let actions = match ev.kind {
                MouseEventType::Moved => json!([{
                    "type": "pointer",
                    "id": "mouse",
                    "parameters": { "pointerType": "mouse" },
                    "actions": [{ "type": "pointerMove", "x": x, "y": y, "duration": 0 }]
                }]),
                MouseEventType::Pressed => json!([{
                    "type": "pointer",
                    "id": "mouse",
                    "parameters": { "pointerType": "mouse" },
                    "actions": [
                        { "type": "pointerMove", "x": x, "y": y, "duration": 0 },
                        { "type": "pointerDown", "button": mouse_button_code(ev.button.as_deref()) }
                    ]
                }]),
                MouseEventType::Released => json!([{
                    "type": "pointer",
                    "id": "mouse",
                    "parameters": { "pointerType": "mouse" },
                    "actions": [
                        { "type": "pointerMove", "x": x, "y": y, "duration": 0 },
                        { "type": "pointerUp", "button": mouse_button_code(ev.button.as_deref()) }
                    ]
                }]),
                MouseEventType::Wheel => json!([{
                    "type": "wheel",
                    "id": "wheel",
                    "actions": [{
                        "type": "scroll",
                        "x": x,
                        "y": y,
                        "deltaX": ev.delta_x.unwrap_or(0.0).round() as i64,
                        "deltaY": ev.delta_y.unwrap_or(0.0).round() as i64,
                        "duration": 0
                    }]
                }]),
            };

            self.bidi
                .call(
                    "input.performActions",
                    json!({ "context": tab, "actions": actions }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn dispatch_key<'a>(
        &'a self,
        tab: &'a str,
        ev: KeyEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let val = webdriver_key_value(&ev.key);
            let action_type = match ev.kind {
                KeyEventType::KeyUp => "keyUp",
                KeyEventType::RawKeyDown | KeyEventType::KeyDown | KeyEventType::Char => "keyDown",
            };
            let actions = json!([{
                "type": "key",
                "id": "keyboard",
                "actions": [{ "type": action_type, "value": val }]
            }]);
            self.bidi
                .call(
                    "input.performActions",
                    json!({ "context": tab, "actions": actions }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn insert_text<'a>(
        &'a self,
        tab: &'a str,
        text: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut key_actions = Vec::with_capacity(text.chars().count() * 2);
            for ch in text.chars() {
                let s = ch.to_string();
                key_actions.push(json!({ "type": "keyDown", "value": s }));
                key_actions.push(json!({ "type": "keyUp", "value": s }));
            }
            if key_actions.is_empty() {
                return Ok(());
            }
            self.bidi
                .call(
                    "input.performActions",
                    json!({
                        "context": tab,
                        "actions": [{
                            "type": "key",
                            "id": "keyboard",
                            "actions": key_actions
                        }]
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn handle_dialog<'a>(
        &'a self,
        tab: &'a str,
        accept: bool,
        prompt_text: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut params = json!({
                "context": tab,
                "accept": accept,
            });
            if let (Some(txt), Some(obj)) = (prompt_text, params.as_object_mut()) {
                obj.insert("userText".to_string(), json!(txt));
            }
            self.bidi
                .call("browsingContext.handleUserPrompt", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn get_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let params = if tab.is_empty() {
                json!({})
            } else {
                json!({ "partition": { "type": "context", "context": tab } })
            };
            let res = self
                .bidi
                .call("storage.getCookies", params, timeout)
                .await?;
            let cookies = res
                .get("cookies")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(normalize_bidi_cookie).collect())
                .unwrap_or_default();
            Ok(cookies)
        })
    }

    fn set_cookie<'a>(
        &'a self,
        tab: &'a str,
        cookie: Value,
        timeout: Duration,
    ) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            let name = cookie.get("name").and_then(Value::as_str).unwrap_or("");
            let value = cookie.get("value").and_then(Value::as_str).unwrap_or("");
            let domain = cookie.get("domain").and_then(Value::as_str).unwrap_or("");
            let path = cookie.get("path").and_then(Value::as_str).unwrap_or("/");
            let mut bidi_cookie = json!({
                "name": name,
                "value": { "type": "string", "value": value },
                "domain": domain,
                "path": path,
            });
            if let Some(obj) = bidi_cookie.as_object_mut() {
                if let Some(ho) = cookie.get("httpOnly").and_then(Value::as_bool) {
                    obj.insert("httpOnly".to_string(), json!(ho));
                }
                if let Some(sec) = cookie.get("secure").and_then(Value::as_bool) {
                    obj.insert("secure".to_string(), json!(sec));
                }
                if let Some(ss) = cookie.get("sameSite").and_then(Value::as_str) {
                    obj.insert("sameSite".to_string(), json!(ss.to_ascii_lowercase()));
                }
                if let Some(exp) = cookie.get("expires").and_then(Value::as_f64) {
                    if exp > 0.0 {
                        obj.insert("expiry".to_string(), json!(exp.round() as i64));
                    }
                }
            }

            let mut params = json!({ "cookie": bidi_cookie });
            if let Some(obj) = params.as_object_mut() {
                if let Some(uc) = cookie.get("userContext").and_then(Value::as_str) {
                    obj.insert(
                        "partition".to_string(),
                        json!({ "type": "storageKey", "userContext": uc }),
                    );
                } else if !tab.is_empty() {
                    obj.insert(
                        "partition".to_string(),
                        json!({ "type": "context", "context": tab }),
                    );
                }
            }
            let res = self.bidi.call("storage.setCookie", params, timeout).await;
            Ok(res.is_ok())
        })
    }

    fn delete_cookies<'a>(
        &'a self,
        tab: &'a str,
        name: &'a str,
        domain: Option<&'a str>,
        path: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let mut filter = json!({ "name": name });
            if let Some(obj) = filter.as_object_mut() {
                if let Some(d) = domain {
                    obj.insert("domain".to_string(), json!(d));
                }
                if let Some(p) = path {
                    obj.insert("path".to_string(), json!(p));
                }
            }
            let mut params = json!({ "filter": filter });
            if !tab.is_empty() {
                if let Some(obj) = params.as_object_mut() {
                    obj.insert(
                        "partition".to_string(),
                        json!({ "type": "context", "context": tab }),
                    );
                }
            }
            self.bidi
                .call("storage.deleteCookies", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn clear_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let params = if tab.is_empty() {
                json!({})
            } else {
                json!({ "partition": { "type": "context", "context": tab } })
            };
            self.bidi
                .call("storage.deleteCookies", params, timeout)
                .await?;
            Ok(())
        })
    }

    fn set_offline<'a>(
        &'a self,
        tab: &'a str,
        offline: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let conditions = if offline {
                json!({ "type": "offline" })
            } else {
                Value::Null
            };
            self.bidi
                .call(
                    "emulation.setNetworkConditions",
                    json!({
                        "contexts": [tab],
                        "networkConditions": conditions
                    }),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn print_to_pdf<'a>(
        &'a self,
        tab: &'a str,
        print_background: bool,
        prefer_css_page_size: bool,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let res = self
                .bidi
                .call(
                    "browsingContext.print",
                    json!({
                        "context": tab,
                        "background": print_background,
                        "shrinkToFit": !prefer_css_page_size
                    }),
                    timeout,
                )
                .await?;
            let b64 = res
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("browsingContext.print returned no PDF data"))?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode base64 PDF from Firefox BiDi")
        })
    }

    fn get_tab_metadata<'a>(
        &'a self,
        tab: &'a str,
        timeout: Duration,
    ) -> EngineFuture<'a, TabMetadata> {
        Box::pin(async move {
            let out = self
                .evaluate(
                    tab,
                    "({ url: window.location.href, title: document.title })",
                    false,
                    timeout,
                )
                .await?;
            let val = out.value.unwrap_or_else(|| json!({}));
            Ok(TabMetadata {
                url: val
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                title: val
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bidi_ws_url_from_firefox_stderr() {
        assert_eq!(
            extract_bidi_ws_url("WebDriver BiDi listening on ws://127.0.0.1:42179").as_deref(),
            Some("ws://127.0.0.1:42179")
        );
        assert!(extract_bidi_ws_url("*** You are running in headless mode.").is_none());
    }

    #[test]
    fn decodes_nested_bidi_remote_values() {
        let rv = json!({
            "type": "object",
            "value": [
                ["title", { "type": "string", "value": "Firefox Test" }],
                ["count", { "type": "number", "value": 42 }],
                ["ok", { "type": "boolean", "value": true }],
                ["items", { "type": "array", "value": [
                    { "type": "string", "value": "a" },
                    { "type": "null" }
                ] }]
            ]
        });
        assert_eq!(
            decode_bidi_remote_value(&rv),
            json!({
                "title": "Firefox Test",
                "count": 42,
                "ok": true,
                "items": ["a", null]
            })
        );
    }

    #[test]
    fn normalizes_bidi_cookies_and_maps_webdriver_keys() {
        let raw = json!({
            "name": "sid",
            "value": { "type": "string", "value": "xyz123" },
            "domain": "127.0.0.1",
            "path": "/",
            "httpOnly": true,
            "secure": false,
            "sameSite": "lax"
        });
        let norm = normalize_bidi_cookie(&raw);
        assert_eq!(norm["name"], "sid");
        assert_eq!(norm["value"], "xyz123");
        assert_eq!(norm["sameSite"], "Lax");
        assert_eq!(webdriver_key_value("Enter"), "\u{E007}");
        assert_eq!(webdriver_key_value("Shift"), "\u{E008}");
    }
}
