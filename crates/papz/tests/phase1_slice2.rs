//! Phase 1 Slice 2 integration test:
//! `browser_take_screenshot`, `browser_evaluate`, `browser_console_messages`, `browser_network_requests`.

use base64::Engine as _;
use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const SLICE2_HTML: &str = r##"<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Slice 2 Observation</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body style="height: 2000px; background: #1e293b; color: #f8fafc;">
  <h1>Slice 2 Page</h1>
  <script src="/missing.js"></script>
  <script>
    console.info("slice2-info");
    console.warn("slice2-warn");
    console.error("slice2-error");
    fetch("/api/data").then(r => r.json()).then(d => { window.__api = d; });
  </script>
</body>
</html>"##;

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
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
                    "/" => ("200 OK", "text/html; charset=utf-8", SLICE2_HTML),
                    "/style.css" => ("200 OK", "text/css", "body { margin: 0; }"),
                    "/api/data" => ("200 OK", "application/json", r#"{"count":7}"#),
                    _ => ("404 Not Found", "text/plain", "missing"),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

async fn call_tool(
    id: u64,
    name: &str,
    arguments: Value,
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &ToolRegistry,
) -> Value {
    let frame = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
    .to_string();
    handle_raw_frame(&frame, ctx, reg)
        .await
        .expect("JSON-RPC response")
}

#[tokio::test]
async fn slice2_observation_tools_end_to_end() {
    let out_dir = tempfile::tempdir().expect("temp out dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP slice2_observation_tools_end_to_end: no Chromium on host");
        return;
    }
    cfg.output_dir = out_dir.path().to_path_buf();

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate to fixture and let async fetch settle.
    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    assert!(nav["result"].get("isError").is_none(), "nav failed: {nav}");
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    // 2. browser_evaluate: sync arrow, async promise, and exception handling.
    let ev_ok = call_tool(
        2,
        "browser_evaluate",
        json!({ "function": "() => ({ title: document.title, count: window.__api?.count ?? 0 })" }),
        &ctx,
        &reg,
    )
    .await;
    let ev_text = ev_ok["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        ev_text.contains("\"title\": \"Slice 2 Observation\""),
        "got: {ev_text}"
    );
    assert!(ev_text.contains("\"count\": 7"), "got: {ev_text}");

    let ev_async = call_tool(
        3,
        "browser_evaluate",
        json!({ "function": "async () => await Promise.resolve(42)" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_async["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("42"));

    let ev_err = call_tool(
        4,
        "browser_evaluate",
        json!({ "function": "() => { throw new Error('boom-slice2'); }" }),
        &ctx,
        &reg,
    )
    .await;
    assert_eq!(ev_err["result"]["isError"], Value::Bool(true));
    assert!(ev_err["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("boom-slice2"));

    // 3. browser_console_messages: level filtering.
    let c_err = call_tool(
        5,
        "browser_console_messages",
        json!({ "level": "error" }),
        &ctx,
        &reg,
    )
    .await;
    let c_err_text = c_err["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(c_err_text.contains("slice2-error"), "got: {c_err_text}");
    assert!(
        !c_err_text.contains("slice2-info"),
        "should filter info: {c_err_text}"
    );

    let c_info = call_tool(
        6,
        "browser_console_messages",
        json!({ "level": "info" }),
        &ctx,
        &reg,
    )
    .await;
    let c_info_text = c_info["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(c_info_text.contains("slice2-info"), "got: {c_info_text}");
    assert!(c_info_text.contains("slice2-warn"), "got: {c_info_text}");
    assert!(c_info_text.contains("slice2-error"), "got: {c_info_text}");

    // 4. browser_network_requests: static filtering + regex filter.
    let n_default = call_tool(7, "browser_network_requests", json!({}), &ctx, &reg).await;
    let n_def_text = n_default["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        n_def_text.contains("/api/data"),
        "expected fetch: {n_def_text}"
    );
    assert!(
        n_def_text.contains("/missing.js"),
        "expected 404 asset: {n_def_text}"
    );
    assert!(
        !n_def_text.contains("/style.css"),
        "static 200 css should hide: {n_def_text}"
    );

    let n_static = call_tool(
        8,
        "browser_network_requests",
        json!({ "static": true }),
        &ctx,
        &reg,
    )
    .await;
    assert!(n_static["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("/style.css"));

    let n_filt = call_tool(
        9,
        "browser_network_requests",
        json!({ "filter": "/api/data$" }),
        &ctx,
        &reg,
    )
    .await;
    let n_filt_text = n_filt["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(n_filt_text.contains("/api/data"));
    assert!(!n_filt_text.contains("/missing.js"));

    // 5. browser_take_screenshot: inline base64 PNG + explicit filename fullPage.
    let shot = call_tool(10, "browser_take_screenshot", json!({}), &ctx, &reg).await;
    assert!(shot["result"].get("isError").is_none(), "shot err: {shot}");
    let img_block = &shot["result"]["content"][1];
    assert_eq!(img_block["type"], "image");
    assert_eq!(img_block["mimeType"], "image/png");
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(img_block["data"].as_str().unwrap_or(""))
        .expect("decode png");
    assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");

    let full_path = out_dir.path().join("full.png");
    let shot_full = call_tool(
        11,
        "browser_take_screenshot",
        json!({ "fullPage": true, "filename": full_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(shot_full["result"].get("isError").is_none());
    let saved = std::fs::read(&full_path).expect("saved full.png");
    assert_eq!(&saved[..8], b"\x89PNG\r\n\x1a\n");
    assert!(
        saved.len() > png_bytes.len(),
        "fullPage screenshot should be taller/larger"
    );

    // 6. Clean teardown.
    let _ = call_tool(12, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
