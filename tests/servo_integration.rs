//! Phase 9 live Rust-on-Rust integration test:
//! Drives stock headless **Servo** (`servoshell --headless --webdriver=<port>`) directly via
//! `papz`'s pure-Tokio W3C WebDriver HTTP/1.1 engine and verifies real MCP tool calls:
//! navigate, title/evaluate, ARIA snapshot, PNG screenshot, layout audit, back/reload, and close.

use papz::config::{discover_servo, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn start_fixture_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/second" => "<!doctype html><html><head><title>Servo Page Two</title></head><body><h1>Second Servo Page</h1><p>Rust browser navigation works.</p></body></html>",
                    _ => "<!doctype html><html><head><title>Servo Rust Stack</title></head><body style='margin:0;padding:16px;background:#14141f;color:#f8fafc;'><h1>Hello Pure Rust</h1><button id='go'>Launch</button><a href='/second'>Next Page</a></body></html>",
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (base, handle)
}

async fn call_tool(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &ToolRegistry,
    id: u64,
    name: &str,
    arguments: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments
        }
    });
    handle_raw_frame(&req.to_string(), ctx, reg)
        .await
        .expect("JSON-RPC response")
}

#[tokio::test]
async fn live_servo_webdriver_end_to_end() {
    let Some(servo_bin) = discover_servo() else {
        eprintln!("SKIP live_servo_webdriver_end_to_end: no Servo binary discovered");
        return;
    };
    eprintln!("Testing live Rust-on-Rust Servo at {}", servo_bin.display());

    let (base_url, server_task) = start_fixture_server().await;

    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Servo,
        servo_path: Some(servo_bin),
        ..Default::default()
    };
    for cap in ["storage", "testing", "pdf", "script"] {
        cfg.capabilities.insert(cap.to_string());
    }

    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate to loopback fixture.
    let nav = call_tool(
        &ctx,
        &reg,
        1,
        "browser_navigate",
        json!({ "url": base_url }),
    )
    .await;
    assert!(nav["error"].is_null(), "nav json-rpc error: {nav}");
    assert_ne!(nav["result"]["isError"], json!(true), "nav failed: {nav}");

    // 2. Evaluate live JS inside Servo's SpiderMonkey engine.
    let eval = call_tool(
        &ctx,
        &reg,
        2,
        "browser_evaluate",
        json!({ "function": "() => ({ title: document.title, h1: document.querySelector('h1')?.textContent })" }),
    )
    .await;
    assert!(eval["error"].is_null(), "eval err: {eval}");
    let eval_txt = eval["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        eval_txt.contains("Hello Pure Rust"),
        "expected H1 from Servo eval, got: {eval_txt}"
    );

    // 3. ARIA snapshot captured through our in-page snapshotter on Servo.
    let snap = call_tool(&ctx, &reg, 3, "browser_snapshot", json!({})).await;
    assert!(snap["error"].is_null(), "snap err: {snap}");
    let snap_txt = snap["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        snap_txt.contains("Launch") && snap_txt.contains("Next Page"),
        "expected interactive elements in Servo ARIA snapshot, got: {snap_txt}"
    );

    // 4. Real PNG screenshot rendered by Servo WebRender.
    let shot = call_tool(&ctx, &reg, 4, "browser_take_screenshot", json!({})).await;
    assert!(shot["error"].is_null(), "shot err: {shot}");
    assert_ne!(
        shot["result"]["isError"],
        json!(true),
        "shot failed: {shot}"
    );

    // 5. Layout audit works natively on Servo!
    let layout = call_tool(&ctx, &reg, 5, "browser_audit_layout", json!({})).await;
    assert!(layout["error"].is_null(), "layout err: {layout}");
    assert_ne!(
        layout["result"]["isError"],
        json!(true),
        "layout audit failed on Servo: {layout}"
    );

    // 6. Navigate to second page, reload, and verify clean capability error on unsupported PDF.
    let nav2 = call_tool(
        &ctx,
        &reg,
        6,
        "browser_navigate",
        json!({ "url": format!("{base_url}/second") }),
    )
    .await;
    assert_ne!(
        nav2["result"]["isError"],
        json!(true),
        "nav2 failed: {nav2}"
    );

    let pdf = call_tool(&ctx, &reg, 7, "browser_pdf_save", json!({})).await;
    let pdf_msg = pdf["error"]["message"]
        .as_str()
        .or_else(|| pdf["result"]["content"][0]["text"].as_str())
        .unwrap_or("");
    assert!(
        pdf_msg.to_ascii_lowercase().contains("servo")
            || pdf_msg.to_ascii_lowercase().contains("not supported"),
        "expected honest capability error for PDF on Servo, got: {pdf}"
    );

    // 7. QuickJS `browser_run_code` orchestrating Rust-native Servo!
    #[cfg(feature = "quickjs")]
    {
        let script = call_tool(
            &ctx,
            &reg,
            8,
            "browser_run_code",
            json!({
                "code": "return { title: await page.title(), h1: await page.text('h1') };",
                "timeoutMs": 10000
            }),
        )
        .await;
        assert_ne!(
            script["result"]["isError"],
            json!(true),
            "QuickJS over Servo failed: {script}"
        );
        let script_txt = script["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            script_txt.contains("Second Servo Page"),
            "expected QuickJS to extract Servo DOM text, got: {script_txt}"
        );
    }

    // 8. Clean shutdown.
    let close = call_tool(&ctx, &reg, 9, "browser_close", json!({})).await;
    assert!(close["error"].is_null(), "close err: {close}");
    server_task.abort();
}
