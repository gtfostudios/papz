//! Lean async W3C WebDriver HTTP/1.1 client and `WebKitEngine` backend.
//!
//! Zero external HTTP crates: speaks standard W3C WebDriver over loopback TCP (`127.0.0.1`)
//! to `WebKitWebDriver` / `WPEWebDriver` (Linux), `/usr/bin/safaridriver` (macOS Safari),
//! or any W3C WebDriver-compliant WebKit host — and also serves as a reusable W3C WebDriver
//! transport for future Rust-native Linux engines (e.g. `servo --webdriver`).

use crate::bidi::webdriver_key_value;
use crate::engine::{
    BrowserEngine, BrowserKind, EngineCapabilities, EngineFuture, EvalOutcome, KeyEvent,
    KeyEventType, MediaEmulationRequest, MouseEvent, MouseEventType, NavigateResult,
    ScreenshotRequest, TabMetadata,
};
use anyhow::{anyhow, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Pure-Tokio async HTTP/1.1 JSON client targeting a local W3C WebDriver daemon.
pub struct WebDriverClient {
    port: u16,
    session_id: tokio::sync::RwLock<Option<String>>,
}

impl WebDriverClient {
    pub fn new(port: u16) -> Arc<Self> {
        Arc::new(Self {
            port,
            session_id: tokio::sync::RwLock::new(None),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Poll `GET /status` until the local WebDriver HTTP listener accepts requests.
    pub async fn wait_until_ready(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Ok((status, _)) = self
                .raw_request("GET", "/status", None, Duration::from_secs(2))
                .await
            {
                if (200..300).contains(&status) {
                    return Ok(());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "timed out waiting for WebDriver HTTP endpoint on 127.0.0.1:{}",
                    self.port
                ));
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    }

    /// Start a W3C WebDriver session (`POST /session`) and return `(session_id, browser_version)`.
    pub async fn new_session(
        &self,
        capabilities: Value,
        timeout: Duration,
    ) -> Result<(String, String)> {
        let val = self
            .request(
                "POST",
                "/session",
                Some(json!({ "capabilities": capabilities })),
                timeout,
            )
            .await?;
        let sid = val
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("WebDriver POST /session returned no sessionId"))?
            .to_string();
        let b_name = val
            .pointer("/capabilities/browserName")
            .and_then(Value::as_str)
            .unwrap_or("webkit");
        let b_ver = val
            .pointer("/capabilities/browserVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        *self.session_id.write().await = Some(sid.clone());
        Ok((sid, format!("{b_name}/{b_ver}")))
    }

    pub async fn session_id(&self) -> Result<String> {
        self.session_id
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow!("WebDriver session not initialized"))
    }

    pub async fn delete_session(&self, timeout: Duration) {
        let sid = self.session_id.write().await.take();
        if let Some(id) = sid {
            let _ = self
                .raw_request("DELETE", &format!("/session/{id}"), None, timeout)
                .await;
        }
    }

    pub async fn current_window_handle(&self, timeout: Duration) -> Result<String> {
        let sid = self.session_id().await?;
        let val = self
            .request("GET", &format!("/session/{sid}/window"), None, timeout)
            .await?;
        val.as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| anyhow!("WebDriver GET /window returned non-string handle"))
    }

    pub async fn create_window(&self, timeout: Duration) -> Result<String> {
        let sid = self.session_id().await?;
        let val = self
            .request(
                "POST",
                &format!("/session/{sid}/window/new"),
                Some(json!({ "type": "tab" })),
                timeout,
            )
            .await?;
        val.get("handle")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| anyhow!("WebDriver POST /window/new returned no handle"))
    }

    pub async fn switch_to_window(&self, handle: &str, timeout: Duration) -> Result<()> {
        let sid = self.session_id().await?;
        let _ = self
            .request(
                "POST",
                &format!("/session/{sid}/window"),
                Some(json!({ "handle": handle })),
                timeout,
            )
            .await?;
        Ok(())
    }

    pub async fn close_window(&self, handle: &str, timeout: Duration) -> Result<()> {
        let _ = self.switch_to_window(handle, timeout).await;
        let sid = self.session_id().await?;
        let _ = self
            .request("DELETE", &format!("/session/{sid}/window"), None, timeout)
            .await?;
        Ok(())
    }

    /// Execute a W3C WebDriver JSON request and unwrap the standard `{ "value": ... }` envelope.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value> {
        let (status, raw_body) = self.raw_request(method, path, body, timeout).await?;
        let parsed: Value = serde_json::from_slice(&raw_body).with_context(|| {
            format!(
                "invalid JSON from WebDriver {method} {path} (HTTP {status}): {}",
                String::from_utf8_lossy(&raw_body)
            )
        })?;
        let value = parsed.get("value").cloned().unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            let err = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("webdriver error");
            let msg = value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("request failed");
            return Err(anyhow!("WebDriver error ({status} {err}): {msg}"));
        }
        Ok(value)
    }

    async fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>)> {
        let addr = format!("127.0.0.1:{}", self.port);
        let payload = match body {
            Some(v) => serde_json::to_vec(&v)?,
            None => Vec::new(),
        };

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: application/json\r\nConnection: close\r\n",
            self.port
        );
        if !payload.is_empty() || method == "POST" {
            req.push_str("Content-Type: application/json; charset=utf-8\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        req.push_str("\r\n");

        tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(&addr)
                .await
                .with_context(|| format!("failed to connect to WebDriver at {addr}"))?;
            stream.write_all(req.as_bytes()).await?;
            if !payload.is_empty() {
                stream.write_all(&payload).await?;
            }
            stream.flush().await?;

            let mut buf = Vec::with_capacity(4096);
            stream.read_to_end(&mut buf).await?;
            parse_http_response(&buf)
        })
        .await
        .map_err(|_| {
            anyhow!(
                "WebDriver {method} {path} timed out after {}ms",
                timeout.as_millis()
            )
        })?
    }
}

/// Parse a raw HTTP/1.1 response supporting both `Content-Length` and `Transfer-Encoding: chunked`.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            anyhow!("malformed HTTP response from WebDriver (missing header terminator)")
        })?;
    let header_str =
        std::str::from_utf8(&raw[..split]).context("non-UTF-8 HTTP headers from WebDriver")?;
    let body_raw = &raw[split + 4..];

    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from WebDriver"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line: {status_line}"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&input[..pos])
            .context("invalid chunk size header")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("invalid hex chunk size '{size_str}'"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            return Err(anyhow!("truncated chunked HTTP body from WebDriver"));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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

/// W3C WebDriver HTTP/1.1 `BrowserEngine` powering both WebKit (`WebKitWebDriver` /
/// `WPEWebDriver` / `safaridriver`) and Rust-native Servo (`servoshell --webdriver=<port>`).
pub struct WebKitEngine {
    kind: BrowserKind,
    client: Arc<WebDriverClient>,
    browser_version_str: String,
}

impl WebKitEngine {
    pub fn new(client: Arc<WebDriverClient>, browser_version_str: String) -> Self {
        Self::with_kind(BrowserKind::WebKit, client, browser_version_str)
    }

    pub fn new_servo(client: Arc<WebDriverClient>, browser_version_str: String) -> Self {
        Self::with_kind(BrowserKind::Servo, client, browser_version_str)
    }

    pub fn with_kind(
        kind: BrowserKind,
        client: Arc<WebDriverClient>,
        browser_version_str: String,
    ) -> Self {
        Self {
            kind,
            client,
            browser_version_str,
        }
    }

    async fn ensure_tab(&self, tab: &str, timeout: Duration) -> Result<String> {
        let sid = self.client.session_id().await?;
        if !tab.is_empty() {
            let _ = self.client.switch_to_window(tab, timeout).await;
        }
        Ok(sid)
    }
}

impl BrowserEngine for WebKitEngine {
    fn kind(&self) -> BrowserKind {
        self.kind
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
            let sid = self.ensure_tab(tab, timeout).await?;
            match self
                .client
                .request(
                    "POST",
                    &format!("/session/{sid}/url"),
                    Some(json!({ "url": url })),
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
            let sid = self.ensure_tab(tab, timeout).await?;
            Ok(self
                .client
                .request(
                    "POST",
                    &format!("/session/{sid}/back"),
                    Some(json!({})),
                    timeout,
                )
                .await
                .is_ok())
        })
    }

    fn navigate_forward<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            Ok(self
                .client
                .request(
                    "POST",
                    &format!("/session/{sid}/forward"),
                    Some(json!({})),
                    timeout,
                )
                .await
                .is_ok())
        })
    }

    fn reload<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/refresh"),
                    Some(json!({})),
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
            let sid = self.ensure_tab(tab, timeout).await?;
            let (endpoint, script) = if await_promise {
                (
                    format!("/session/{sid}/execute/async"),
                    format!(
                        "const __done = arguments[arguments.length - 1]; \
                         Promise.resolve().then(() => ({expression})).then(\
                           (v) => __done({{ __ok: true, __undef: v === undefined, __val: v }}),\
                           (e) => __done({{ __ok: false, __err: String(e && e.message ? e.message : e) }})\
                         );"
                    ),
                )
            } else {
                (
                    format!("/session/{sid}/execute/sync"),
                    format!(
                        "try {{ \
                           const __v = ({expression}); \
                           return {{ __ok: true, __undef: __v === undefined, __val: __v }}; \
                         }} catch (e) {{ \
                           return {{ __ok: false, __err: String(e && e.message ? e.message : e) }}; \
                         }}"
                    ),
                )
            };

            let res = self
                .client
                .request(
                    "POST",
                    &endpoint,
                    Some(json!({ "script": script, "args": [] })),
                    timeout,
                )
                .await?;

            if res.get("__ok").and_then(Value::as_bool) == Some(false) {
                let desc = res
                    .get("__err")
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
            let undef = res.get("__undef").and_then(Value::as_bool).unwrap_or(false);
            if undef {
                return Ok(EvalOutcome {
                    value: None,
                    undefined: true,
                    description: Some("undefined".to_string()),
                    exception: None,
                });
            }
            Ok(EvalOutcome {
                value: res.get("__val").cloned(),
                undefined: false,
                description: None,
                exception: None,
            })
        })
    }

    fn capture_screenshot<'a>(
        &'a self,
        tab: &'a str,
        _req: ScreenshotRequest,
        timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            let val = self
                .client
                .request("GET", &format!("/session/{sid}/screenshot"), None, timeout)
                .await?;
            let b64 = val
                .as_str()
                .ok_or_else(|| anyhow!("WebDriver GET /screenshot returned non-string data"))?;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode base64 screenshot from WebKit WebDriver")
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
            let sid = self.ensure_tab(tab, timeout).await?;
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/window/rect"),
                    Some(json!({ "width": width, "height": height })),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn emulate_media<'a>(
        &'a self,
        _tab: &'a str,
        _req: MediaEmulationRequest,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        let kind = self.kind;
        Box::pin(async move { EngineCapabilities::require(false, "media emulation", kind) })
    }

    fn dispatch_mouse<'a>(
        &'a self,
        tab: &'a str,
        ev: MouseEvent,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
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
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/actions"),
                    Some(json!({ "actions": actions })),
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
            let sid = self.ensure_tab(tab, timeout).await?;
            let val = webdriver_key_value(&ev.key);
            let action_type = match ev.kind {
                KeyEventType::KeyUp => "keyUp",
                KeyEventType::RawKeyDown | KeyEventType::KeyDown | KeyEventType::Char => "keyDown",
            };
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/actions"),
                    Some(json!({
                        "actions": [{
                            "type": "key",
                            "id": "keyboard",
                            "actions": [{ "type": action_type, "value": val }]
                        }]
                    })),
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
            let sid = self.ensure_tab(tab, timeout).await?;
            let mut key_actions = Vec::with_capacity(text.chars().count() * 2);
            for ch in text.chars() {
                let s = ch.to_string();
                key_actions.push(json!({ "type": "keyDown", "value": s }));
                key_actions.push(json!({ "type": "keyUp", "value": s }));
            }
            if key_actions.is_empty() {
                return Ok(());
            }
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/actions"),
                    Some(json!({
                        "actions": [{
                            "type": "key",
                            "id": "keyboard",
                            "actions": key_actions
                        }]
                    })),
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
            let sid = self.ensure_tab(tab, timeout).await?;
            if let Some(txt) = prompt_text {
                self.client
                    .request(
                        "POST",
                        &format!("/session/{sid}/alert/text"),
                        Some(json!({ "text": txt })),
                        timeout,
                    )
                    .await?;
            }
            let action = if accept { "accept" } else { "dismiss" };
            self.client
                .request(
                    "POST",
                    &format!("/session/{sid}/alert/{action}"),
                    Some(json!({})),
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn get_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            let val = self
                .client
                .request("GET", &format!("/session/{sid}/cookie"), None, timeout)
                .await?;
            Ok(val.as_array().cloned().unwrap_or_default())
        })
    }

    fn set_cookie<'a>(
        &'a self,
        tab: &'a str,
        cookie: Value,
        timeout: Duration,
    ) -> EngineFuture<'a, bool> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            let res = self
                .client
                .request(
                    "POST",
                    &format!("/session/{sid}/cookie"),
                    Some(json!({ "cookie": cookie })),
                    timeout,
                )
                .await;
            Ok(res.is_ok())
        })
    }

    fn delete_cookies<'a>(
        &'a self,
        tab: &'a str,
        name: &'a str,
        _domain: Option<&'a str>,
        _path: Option<&'a str>,
        timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            let encoded = url_encode_segment(name);
            self.client
                .request(
                    "DELETE",
                    &format!("/session/{sid}/cookie/{encoded}"),
                    None,
                    timeout,
                )
                .await?;
            Ok(())
        })
    }

    fn clear_cookies<'a>(&'a self, tab: &'a str, timeout: Duration) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            let sid = self.ensure_tab(tab, timeout).await?;
            self.client
                .request("DELETE", &format!("/session/{sid}/cookie"), None, timeout)
                .await?;
            Ok(())
        })
    }

    fn set_offline<'a>(
        &'a self,
        _tab: &'a str,
        _offline: bool,
        _timeout: Duration,
    ) -> EngineFuture<'a, ()> {
        let kind = self.kind;
        Box::pin(
            async move { EngineCapabilities::require(false, "offline network emulation", kind) },
        )
    }

    fn print_to_pdf<'a>(
        &'a self,
        _tab: &'a str,
        _print_background: bool,
        _prefer_css_page_size: bool,
        _timeout: Duration,
    ) -> EngineFuture<'a, Vec<u8>> {
        let kind = self.kind;
        Box::pin(async move {
            EngineCapabilities::require(false, "PDF export", kind)?;
            unreachable!()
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
    fn parses_content_length_and_chunked_http_responses() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"value\":\"hola\"}";
        let (st, body) = parse_http_response(plain).expect("plain");
        assert_eq!(st, 200);
        assert_eq!(body, br#"{"value":"hola"}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n{\"value\"\r\n8\r\n:\"ok12\"}\r\n0\r\n\r\n";
        let (st2, body2) = parse_http_response(chunked).expect("chunked");
        assert_eq!(st2, 200);
        assert_eq!(body2, br#"{"value":"ok12"}"#);
        assert_eq!(url_encode_segment("my cookie/1"), "my%20cookie%2F1");
    }
}
