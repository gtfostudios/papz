//! Phase 0 live integration & local HTTP fixture harness.
//! Runs full headless Chromium + CDP lifecycle checks whenever Chromium is available.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FIXTURE_HTML: &str = r#"<!doctype html>
<html>
<head><meta charset="utf-8"><title>papz Phase 0 Fixture</title></head>
<body>
  <h1>Phase 0 Ready</h1>
  <button id="go">Click me</button>
  <script>
    console.log("hello from fixture");
    fetch("/api/ping").then(r => r.json()).then(d => { window.__ping = d; });
  </script>
</body>
</html>"#;

/// Spawn a minimal local HTTP server on `127.0.0.1:0` serving the fixture HTML and `/api/ping`.
async fn spawn_fixture_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, ctype, body) = match path {
                    "/" => ("200 OK", "text/html; charset=utf-8", FIXTURE_HTML),
                    "/api/ping" => ("200 OK", "application/json", r#"{"ok":true,"phase":0}"#),
                    _ => ("404 Not Found", "text/plain", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (base_url, handle)
}

#[tokio::test]
async fn live_chromium_launch_events_and_shutdown() {
    let cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP live_chromium_launch_events_and_shutdown: no Chromium binary on this host");
        return;
    }

    let (base_url, server_handle) = spawn_fixture_server().await;
    let mut mgr = BrowserContextManager::new(cfg);

    // 1. Lazy: browser must not be running before first request.
    assert!(!mgr.is_browser_running());

    // 2. Acquire active tab (launches Chromium lazily) and navigate to local fixture.
    let (cdp, sid) = mgr.active_session().await.expect("launch Chromium + tab");
    assert!(mgr.is_browser_running());

    let target_url = format!("{base_url}/");
    cdp.call(
        Some(&sid),
        "Page.navigate",
        json!({ "url": target_url }),
        Duration::from_secs(10),
    )
    .await
    .expect("Page.navigate");

    // 3. Wait briefly for DOM + script fetch + CDP events to settle.
    tokio::time::sleep(Duration::from_millis(600)).await;
    mgr.sync_active_tab_metadata().await.expect("sync metadata");

    {
        let st = mgr.shared_tabs.lock().await;
        let tab = st.current().expect("current tab");
        assert_eq!(tab.title, "papz Phase 0 Fixture");
        assert!(tab.url.starts_with(&base_url));
        assert!(
            tab.console
                .iter()
                .any(|c| c.text.contains("hello from fixture")),
            "expected fixture console log, got: {:?}",
            tab.console
        );
        assert!(
            tab.network
                .iter()
                .any(|n| n.url.ends_with("/api/ping") && n.status == Some(200)),
            "expected /api/ping 200 in network buffer, got: {:?}",
            tab.network
        );
    }

    // 4. Clean teardown.
    mgr.close_browser().await;
    assert!(!mgr.is_browser_running());
    server_handle.abort();
}
