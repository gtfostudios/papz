//! WebKit W3C WebDriver protocol integration test suite.
//! Verifies the full async TCP HTTP/1.1 `WebDriverClient` + `WebKitEngine` stack
//! against a local W3C WebDriver HTTP server (including chunked responses, session
//! lifecycle, navigation, sync/async JS evaluation, viewport resize, PNG screenshot,
//! cookie CRUD, alert handling, and honest PDF capability refusal).

use base64::Engine as _;
use papz::engine::{BrowserEngine, BrowserKind, ScreenshotRequest};
use papz::webdriver::{WebDriverClient, WebKitEngine};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Default)]
struct MockWebKitState {
    url: String,
    width: u32,
    height: u32,
    cookies: Vec<Value>,
    alert_accepted: bool,
    deleted: bool,
}

async fn spawn_mock_webdriver() -> (
    u16,
    Arc<Mutex<MockWebKitState>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let state = Arc::new(Mutex::new(MockWebKitState::default()));
    let state_bg = Arc::clone(&state);

    let handle = tokio::spawn(async move {
        // Minimal 1x1 valid PNG bytes.
        let png_b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nMOCKPNG");
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_bg);
            let png = png_b64.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let mut lines = raw.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let body_json: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);

                let (status, resp_val, use_chunked) = match (method, path) {
                    ("GET", "/status") => (200, json!({ "ready": true, "message": "ok" }), false),
                    ("POST", "/session") => (
                        200,
                        json!({
                            "sessionId": "wk-sess-1",
                            "capabilities": {
                                "browserName": "MiniBrowser",
                                "browserVersion": "2.52.6"
                            }
                        }),
                        false,
                    ),
                    ("DELETE", "/session/wk-sess-1") => {
                        st.lock().await.deleted = true;
                        (200, Value::Null, false)
                    }
                    ("GET", "/session/wk-sess-1/window") => (200, json!("win-1"), false),
                    ("POST", "/session/wk-sess-1/window") => (200, Value::Null, false),
                    ("POST", "/session/wk-sess-1/url") => {
                        st.lock().await.url = body_json
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        (200, Value::Null, false)
                    }
                    ("POST", "/session/wk-sess-1/window/rect") => {
                        let mut g = st.lock().await;
                        g.width =
                            body_json.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
                        g.height =
                            body_json.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
                        (200, json!({ "width": g.width, "height": g.height }), false)
                    }
                    ("POST", "/session/wk-sess-1/execute/sync") => {
                        let url = st.lock().await.url.clone();
                        // Exercise chunked transfer encoding on JS evaluation response.
                        (
                            200,
                            json!({
                                "__ok": true,
                                "__undef": false,
                                "__val": { "url": url, "title": "WebKit Mock Page" }
                            }),
                            true,
                        )
                    }
                    ("POST", "/session/wk-sess-1/execute/async") => (
                        200,
                        json!({ "__ok": true, "__undef": false, "__val": 42 }),
                        false,
                    ),
                    ("GET", "/session/wk-sess-1/screenshot") => (200, json!(png), false),
                    ("POST", "/session/wk-sess-1/cookie") => {
                        if let Some(c) = body_json.get("cookie") {
                            st.lock().await.cookies.push(c.clone());
                        }
                        (200, Value::Null, false)
                    }
                    ("GET", "/session/wk-sess-1/cookie") => {
                        let c = st.lock().await.cookies.clone();
                        (200, Value::Array(c), false)
                    }
                    ("DELETE", "/session/wk-sess-1/cookie") => {
                        st.lock().await.cookies.clear();
                        (200, Value::Null, false)
                    }
                    ("POST", "/session/wk-sess-1/alert/accept") => {
                        st.lock().await.alert_accepted = true;
                        (200, Value::Null, false)
                    }
                    ("POST", "/session/wk-sess-1/back")
                    | ("POST", "/session/wk-sess-1/forward")
                    | ("POST", "/session/wk-sess-1/refresh") => (200, Value::Null, false),
                    _ => (
                        404,
                        json!({ "error": "unknown command", "message": path }),
                        false,
                    ),
                };

                let payload = json!({ "value": resp_val }).to_string();
                let wire = if use_chunked {
                    format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
                        payload.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    )
                };
                let _ = sock.write_all(wire.as_bytes()).await;
            });
        }
    });

    (port, state, handle)
}

#[tokio::test]
async fn webkit_webdriver_engine_protocol_roundtrip() {
    let (port, state, srv) = spawn_mock_webdriver().await;
    let timeout = Duration::from_secs(5);

    let wd = WebDriverClient::new(port);
    wd.wait_until_ready(timeout)
        .await
        .expect("WebDriver /status ready");

    let (sid, ver) = wd
        .new_session(json!({ "alwaysMatch": {} }), timeout)
        .await
        .expect("new_session");
    assert_eq!(sid, "wk-sess-1");
    assert_eq!(ver, "MiniBrowser/2.52.6");

    let engine: Arc<dyn BrowserEngine> = Arc::new(WebKitEngine::new(Arc::clone(&wd), ver));
    assert_eq!(engine.kind(), BrowserKind::WebKit);
    assert_eq!(engine.protocol_name(), "W3C WebDriver");
    assert!(!engine.capabilities().pdf);

    let tab = wd.current_window_handle(timeout).await.expect("window");
    let nav = engine
        .navigate(&tab, "http://localhost:3000/test", timeout)
        .await
        .expect("navigate");
    assert!(nav.error_text.is_none());

    engine
        .set_viewport(&tab, 390, 844, timeout)
        .await
        .expect("set_viewport");
    {
        let g = state.lock().await;
        assert_eq!((g.width, g.height), (390, 844));
    }

    // Sync evaluate (tests chunked HTTP response parsing) + tab metadata.
    let meta = engine
        .get_tab_metadata(&tab, timeout)
        .await
        .expect("metadata");
    assert_eq!(meta.url, "http://localhost:3000/test");
    assert_eq!(meta.title, "WebKit Mock Page");

    // Async evaluate.
    let ev = engine
        .evaluate(&tab, "Promise.resolve(42)", true, timeout)
        .await
        .expect("async eval");
    assert_eq!(ev.value, Some(json!(42)));

    // Screenshot PNG bytes.
    let png = engine
        .capture_screenshot(
            &tab,
            ScreenshotRequest {
                format: "png".to_string(),
                quality: None,
                full_page: false,
                omit_background: false,
                clip: None,
            },
            timeout,
        )
        .await
        .expect("screenshot");
    assert!(png.starts_with(b"\x89PNG"));

    // Cookies roundtrip.
    assert!(engine
        .set_cookie(
            &tab,
            json!({ "name": "wk", "value": "1", "domain": "localhost", "path": "/" }),
            timeout
        )
        .await
        .expect("set_cookie"));
    let cookies = engine
        .get_cookies(&tab, timeout)
        .await
        .expect("get_cookies");
    assert_eq!(cookies.len(), 1);
    engine
        .clear_cookies(&tab, timeout)
        .await
        .expect("clear_cookies");
    assert!(engine
        .get_cookies(&tab, timeout)
        .await
        .expect("empty")
        .is_empty());

    // Alert handling & honest PDF capability refusal.
    engine
        .handle_dialog(&tab, true, None, timeout)
        .await
        .expect("alert");
    assert!(state.lock().await.alert_accepted);
    let pdf_err = engine
        .print_to_pdf(&tab, true, true, timeout)
        .await
        .expect_err("PDF unsupported on WebKit");
    assert!(pdf_err.to_string().contains("not supported"));

    // Navigation history & clean DELETE /session.
    assert!(engine.navigate_back(&tab, timeout).await.expect("back"));
    assert!(engine.navigate_forward(&tab, timeout).await.expect("fwd"));
    engine.reload(&tab, timeout).await.expect("reload");

    wd.delete_session(timeout).await;
    assert!(state.lock().await.deleted);
    srv.abort();
}
