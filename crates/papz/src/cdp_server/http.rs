//! HTTP/1.1 discovery endpoints (`/json/version`, `/json/list`, `/json`, `/health`),
//! constant-time Bearer auth, CSWSH Origin guard, and safe `RewindStream` for WebSocket upgrades.

#![forbid(unsafe_code)]

use crate::cdp_server::state::CdpServerState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, Cursor};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// Hard cap on HTTP request header size (16 KiB) to prevent memory exhaustion.
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed HTTP/1.1 request head used to route plain HTTP vs WebSocket upgrade connections.
#[derive(Debug)]
pub struct ParsedHttpHead {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub raw_bytes: Vec<u8>,
}

impl ParsedHttpHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        let upgrade_ws = self
            .header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let conn_upgrade = self
            .header("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"));
        let has_key = self
            .header("sec-websocket-key")
            .is_some_and(|v| !v.trim().is_empty());
        upgrade_ws && conn_upgrade && has_key
    }

    /// Return a sanitized `host:port` string from the `Host` header, falling back to `default_host`.
    pub fn effective_host(&self, default_host: &str) -> String {
        if let Some(h) = self.header("host").map(str::trim).filter(|s| !s.is_empty()) {
            if h.len() <= 128
                && h.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']')
                })
            {
                return h.to_string();
            }
        }
        default_host.to_string()
    }
}

/// Safe `AsyncRead + AsyncWrite` wrapper that replays already-buffered HTTP upgrade bytes
/// into `tokio_tungstenite::accept_async` before reading directly from the underlying `TcpStream`.
pub struct RewindStream {
    prefix: Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl RewindStream {
    pub fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }
}

impl AsyncRead for RewindStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let slice = self.prefix.get_ref();
        if pos < slice.len() {
            let to_copy = buf.remaining().min(slice.len() - pos);
            buf.put_slice(&slice[pos..pos + to_copy]);
            self.prefix.set_position((pos + to_copy) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RewindStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read and parse an HTTP/1.1 request head (`...\r\n\r\n`) from `stream`.
pub async fn read_http_head(stream: &mut TcpStream) -> Result<Option<ParsedHttpHead>> {
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];

    let header_end = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok::<Option<usize>, io::Error>(None);
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos + 4));
            }
            if raw.len() > MAX_HTTP_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP request headers exceeded 16 KiB limit",
                ));
            }
        }
    })
    .await
    .map_err(|_| anyhow!("timed out reading HTTP request headers"))??;

    let Some(header_end) = header_end else {
        return Ok(None);
    };
    let head_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| anyhow!("non-UTF-8 HTTP request headers"))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP request target"))?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_target.to_string(), None),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    Ok(Some(ParsedHttpHead {
        method,
        path,
        query,
        headers,
        raw_bytes: raw,
    }))
}

/// Constant-time Bearer token verification (`Authorization: Bearer <secret>`).
pub fn verify_bearer_auth(expected: Option<&str>, head: &ParsedHttpHead) -> bool {
    let Some(secret) = expected else {
        return true;
    };
    let Some(auth) = head.header("authorization") else {
        return false;
    };
    let provided = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .unwrap_or("");
    papz_sec::ct_eq(provided.as_bytes(), secret.as_bytes())
}

/// Reject cross-site WebSocket hijacking (CSWSH) from arbitrary web origins while allowing
/// CLI/Playwright/Puppeteer (empty Origin), DevTools (`devtools://`), browser extensions,
/// and local loopback origins.
pub fn is_allowed_ws_origin(origin: Option<&str>) -> bool {
    let Some(raw) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("devtools://")
        || lower.starts_with("chrome-extension://")
        || lower.starts_with("moz-extension://")
    {
        return true;
    }
    if let Some(host) = crate::security::extract_url_hostname(&lower) {
        return matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    }
    false
}

/// Write a complete HTTP/1.1 JSON response and close the TCP stream cleanly.
pub async fn write_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut head = format!(
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn write_unauthorized(stream: &mut TcpStream) -> io::Result<()> {
    write_json_response(
        stream,
        401,
        "Unauthorized",
        &json!({ "error": "Unauthorized: missing or invalid Bearer token" }),
        &[("WWW-Authenticate", "Bearer")],
    )
    .await
}

pub async fn write_forbidden(stream: &mut TcpStream, reason: &str) -> io::Result<()> {
    write_json_response(stream, 403, "Forbidden", &json!({ "error": reason }), &[]).await
}

/// Handle non-WebSocket HTTP discovery & health endpoints.
pub async fn handle_http_request(
    stream: &mut TcpStream,
    head: &ParsedHttpHead,
    state: &CdpServerState,
) -> Result<()> {
    // `/health` stays accessible as a minimal liveness probe without leaking target URLs or tokens.
    if head.path == "/health" {
        if head.method != "GET" && head.method != "HEAD" {
            write_json_response(
                stream,
                405,
                "Method Not Allowed",
                &json!({ "error": "Method not allowed" }),
                &[("Allow", "GET, HEAD")],
            )
            .await?;
            return Ok(());
        }
        let body = json!({
            "status": "ok",
            "engine": state.engine.kind().as_str(),
            "version": env!("CARGO_PKG_VERSION"),
        });
        write_json_response(stream, 200, "OK", &body, &[]).await?;
        return Ok(());
    }

    if !verify_bearer_auth(state.auth_token.as_deref(), head) {
        write_unauthorized(stream).await?;
        return Ok(());
    }

    let default_host = state.bind_addr.to_string();
    let host = head.effective_host(&default_host);

    match head.path.as_str() {
        "/json/version" => {
            let product = state
                .engine
                .browser_version(state.config.action_timeout)
                .await
                .unwrap_or_else(|_| format!("papz-builtin/{}", env!("CARGO_PKG_VERSION")));
            let body = json!({
                "Browser": product,
                "Protocol-Version": "1.3",
                "User-Agent": state.user_agent,
                "V8-Version": "quickjs-ng",
                "WebKit-Version": "papz-builtin",
                "webSocketDebuggerUrl": format!("ws://{host}/devtools/browser/{}", state.browser_id),
            });
            write_json_response(stream, 200, "OK", &body, &[]).await?;
        }
        "/json/list" | "/json" => {
            let targets = state.snapshot_all_targets().await;
            let list: Vec<Value> = targets
                .into_iter()
                .map(|t| {
                    json!({
                        "description": "",
                        "devtoolsFrontendUrl": "",
                        "id": t.target_id,
                        "title": t.title,
                        "type": "page",
                        "url": t.url,
                        "webSocketDebuggerUrl": format!("ws://{host}/devtools/page/{}", t.target_id),
                    })
                })
                .collect();
            write_json_response(stream, 200, "OK", &Value::Array(list), &[]).await?;
        }
        "/json/protocol" => {
            write_json_response(
                stream,
                200,
                "OK",
                &json!({
                    "version": { "major": "1", "minor": "3" },
                    "domains": [
                        { "domain": "Browser" },
                        { "domain": "Target" },
                        { "domain": "Page" },
                        { "domain": "Runtime" },
                        { "domain": "DOM" },
                        { "domain": "CSS" },
                        { "domain": "Accessibility" },
                        { "domain": "Input" },
                        { "domain": "Emulation" },
                        { "domain": "Network" },
                        { "domain": "WebMCP" }
                    ]
                }),
                &[],
            )
            .await?;
        }
        "/json/new" => {
            if !matches!(head.method.as_str(), "PUT" | "GET" | "POST") {
                write_json_response(
                    stream,
                    405,
                    "Method Not Allowed",
                    &json!({ "error": "Method not allowed" }),
                    &[],
                )
                .await?;
                return Ok(());
            }
            let url = head
                .query
                .as_deref()
                .filter(|q| !q.trim().is_empty())
                .map(percent_decode_basic);
            match state.create_page_target(url.as_deref(), None).await {
                Ok(t) => {
                    let body = json!({
                        "description": "",
                        "devtoolsFrontendUrl": "",
                        "id": t.target_id,
                        "title": t.title,
                        "type": "page",
                        "url": t.url,
                        "webSocketDebuggerUrl": format!("ws://{host}/devtools/page/{}", t.target_id),
                    });
                    write_json_response(stream, 200, "OK", &body, &[]).await?;
                }
                Err(err) => {
                    write_json_response(
                        stream,
                        400,
                        "Bad Request",
                        &json!({ "error": err.message }),
                        &[],
                    )
                    .await?;
                }
            }
        }
        path if path.starts_with("/json/close/") => {
            let tid = path.trim_start_matches("/json/close/");
            let removed = state.registry.lock().await.remove(tid);
            if removed.is_some() {
                if let Some(fut) = state
                    .engine
                    .close_engine_tab(tid, state.config.action_timeout)
                {
                    let _ = fut.await;
                }
                write_json_response(stream, 200, "OK", &json!({ "closed": true }), &[]).await?;
            } else {
                write_json_response(
                    stream,
                    404,
                    "Not Found",
                    &json!({ "error": format!("No such target id: {tid}") }),
                    &[],
                )
                .await?;
            }
        }
        _ => {
            write_json_response(
                stream,
                404,
                "Not Found",
                &json!({ "error": format!("Not found: {}", head.path) }),
                &[],
            )
            .await?;
        }
    }
    Ok(())
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
