//! Phase 1 Slice 1 integration test: `browser_navigate`, `browser_resize`, `browser_close`.
//! Exercises full MCP JSON-RPC `tools/call` framing against real headless Chromium.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const PAGE_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Slice 1 Page</title></head>
<body><h1>Navigate + Resize + Close</h1><a id="sec" href="#bottom">Jump</a></body>
</html>"##;

async fn spawn_test_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE_HTML}",
                    PAGE_HTML.len()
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
async fn mcp_navigate_resize_and_close_end_to_end() {
    let cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP mcp_navigate_resize_and_close_end_to_end: no Chromium on host");
        return;
    }

    let (base_url, srv) = spawn_test_server().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate with scheme omitted (loopback auto-prefixes http://).
    let no_scheme = base_url.trim_start_matches("http://");
    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": no_scheme }),
        &ctx,
        &reg,
    )
    .await;
    let nav_text = nav["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        nav["result"].get("isError").is_none(),
        "unexpected error: {nav}"
    );
    assert!(
        nav_text.contains("- Page Title: Slice 1 Page"),
        "got: {nav_text}"
    );
    assert!(
        nav_text.contains(&format!("- Page URL: {base_url}/")),
        "got: {nav_text}"
    );

    // 2. Hash-only navigation must return immediately without hanging.
    let hash_nav = call_tool(
        2,
        "browser_navigate",
        json!({ "url": format!("{base_url}/#bottom") }),
        &ctx,
        &reg,
    )
    .await;
    let hash_text = hash_nav["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(hash_text.contains("#bottom"), "got: {hash_text}");

    // 3. Resize to mobile 390x844 and verify real DOM `innerWidth`/`innerHeight`.
    let res = call_tool(
        3,
        "browser_resize",
        json!({ "width": 390, "height": 844 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(res["result"].get("isError").is_none(), "resize err: {res}");
    {
        let (cdp, sid) = {
            let mut mgr = ctx.lock().await;
            mgr.active_session().await.expect("session")
        };
        let dims = cdp
            .call(
                Some(&sid),
                "Runtime.evaluate",
                json!({
                    "expression": "({ w: window.innerWidth, h: window.innerHeight })",
                    "returnByValue": true
                }),
                Duration::from_secs(5),
            )
            .await
            .expect("eval dims");
        assert_eq!(
            dims.pointer("/result/value/w").and_then(Value::as_i64),
            Some(390)
        );
        assert_eq!(
            dims.pointer("/result/value/h").and_then(Value::as_i64),
            Some(844)
        );
    }

    // 4. Connection-refused navigation must return structured MCP isError=true.
    let bad = call_tool(
        4,
        "browser_navigate",
        json!({ "url": "http://127.0.0.1:1/" }),
        &ctx,
        &reg,
    )
    .await;
    assert_eq!(
        bad["result"]["isError"],
        Value::Bool(true),
        "expected isError: {bad}"
    );

    // 5. Close browser cleanly and verify process stopped.
    let closed = call_tool(5, "browser_close", json!({}), &ctx, &reg).await;
    let close_text = closed["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(close_text.contains("No open tabs."), "got: {close_text}");
    assert!(!ctx.lock().await.is_browser_running());

    srv.abort();
}
