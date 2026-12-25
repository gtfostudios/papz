//! Live headless Firefox W3C WebDriver BiDi end-to-end integration suite.
//! Verifies stock Firefox launch, navigation, ARIA snapshot, JS evaluation, viewport resize,
//! PNG screenshot, PDF export, cookies, localStorage, WCAG a11y/layout audits, history back,
//! reload, and clean teardown without geckodriver or Node.js.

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

const PAGE1_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Firefox BiDi Fixture</title>
  <style>
    body { margin: 0; padding: 20px; background: #ffffff; color: #111827; font-family: sans-serif; }
    button { padding: 10px 16px; min-height: 44px; background: #1d4ed8; color: #ffffff; border: none; }
  </style>
</head>
<body>
  <main>
    <h1>Firefox BiDi Fixture</h1>
    <p id="status">Ready on Gecko</p>
    <button id="go-btn" type="button">Launch Action</button>
  </main>
</body>
</html>"#;

const PAGE2_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Firefox Page Two</title></head>
<body><main><h1>Page Two</h1></main></body>
</html>"#;

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /page2") {
                    PAGE2_HTML
                } else {
                    PAGE1_HTML
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

async fn call_tool(
    id: u64,
    name: &str,
    arguments: Value,
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &Arc<ToolRegistry>,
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

fn first_text(resp: &Value) -> &str {
    resp.pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn is_error(resp: &Value) -> bool {
    resp.pointer("/result/isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || resp.get("error").is_some()
}

#[tokio::test]
async fn live_firefox_bidi_end_to_end() {
    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Firefox,
        output_dir: tmp_dir.path().to_path_buf(),
        ..ResolvedConfig::default()
    };
    if cfg.firefox_path.is_none() {
        eprintln!("Skipping Firefox BiDi test: no local Firefox binary discovered");
        return;
    }
    for cap in ["storage", "pdf", "testing"] {
        cfg.capabilities.insert(cap.to_string());
    }

    let (base_url, srv) = spawn_fixture().await;
    let reg = Arc::new(ToolRegistry::for_config(&cfg));
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate & verify ARIA snapshot + Firefox User-Agent.
    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&nav), "Firefox navigate failed: {nav}");
    let nav_txt = first_text(&nav);
    assert!(
        nav_txt.contains("Firefox BiDi Fixture") && nav_txt.contains("Launch Action"),
        "expected ARIA snapshot from Firefox: {nav_txt}"
    );

    // 2. Resize viewport & verify via JS evaluation.
    let rsz = call_tool(
        2,
        "browser_resize",
        json!({ "width": 840, "height": 620 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&rsz), "Firefox resize failed: {rsz}");

    let ev = call_tool(
        3,
        "browser_evaluate",
        json!({ "function": "() => ({ w: window.innerWidth, h: window.innerHeight, ua: navigator.userAgent })" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&ev), "Firefox evaluate failed: {ev}");
    let ev_txt = first_text(&ev);
    assert!(
        ev_txt.contains("Firefox") && ev_txt.contains("840"),
        "expected Firefox UA & 840px width: {ev_txt}"
    );

    // 3. Explicit snapshot + diff mode.
    let snap = call_tool(4, "browser_snapshot", json!({}), &ctx, &reg).await;
    assert!(!is_error(&snap) && first_text(&snap).contains("Ready on Gecko"));

    // 4. Screenshot PNG verification.
    let shot_path = tmp_dir.path().join("ff-shot.png");
    let shot = call_tool(
        5,
        "browser_take_screenshot",
        json!({ "filename": shot_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&shot), "Firefox screenshot failed: {shot}");
    let png_bytes = std::fs::read(&shot_path).expect("read Firefox PNG");
    assert!(
        png_bytes.starts_with(b"\x89PNG"),
        "Firefox screenshot missing PNG magic"
    );

    // 5. PDF export via browsingContext.print.
    let pdf_path = tmp_dir.path().join("ff-page.pdf");
    let pdf = call_tool(
        6,
        "browser_pdf_save",
        json!({ "filename": pdf_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&pdf), "Firefox PDF failed: {pdf}");
    let pdf_bytes = std::fs::read(&pdf_path).expect("read Firefox PDF");
    assert!(
        pdf_bytes.starts_with(b"%PDF-"),
        "Firefox PDF missing %PDF- magic"
    );

    // 6. Cookies & localStorage roundtrip.
    let cs = call_tool(
        7,
        "browser_cookie_set",
        json!({ "name": "ff_tok", "value": "rust_bidi_ok" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&cs), "Firefox cookie_set failed: {cs}");
    let cl = call_tool(8, "browser_cookie_list", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&cl) && first_text(&cl).contains("ff_tok=rust_bidi_ok"),
        "Firefox cookie_list missing cookie: {cl}"
    );

    let ls_set = call_tool(
        9,
        "browser_localstorage_set",
        json!({ "key": "engine", "value": "gecko" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&ls_set),
        "Firefox localstorage_set failed: {ls_set}"
    );
    let ls_get = call_tool(
        10,
        "browser_localstorage_get",
        json!({ "key": "engine" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&ls_get) && first_text(&ls_get).contains("gecko"),
        "Firefox localstorage_get failed: {ls_get}"
    );

    // 7. Native WCAG a11y + layout audits on Firefox.
    let a11y = call_tool(11, "browser_audit_a11y", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&a11y) && first_text(&a11y).contains("PASS:"),
        "Firefox a11y audit failed: {a11y}"
    );
    let layout = call_tool(12, "browser_audit_layout", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&layout) && first_text(&layout).contains("PASS:"),
        "Firefox layout audit failed: {layout}"
    );

    // 8. Navigate to /page2, traverse back, reload, and close cleanly.
    let p2 = call_tool(
        13,
        "browser_navigate",
        json!({ "url": format!("{base_url}/page2") }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&p2) && first_text(&p2).contains("Page Two"),
        "Firefox /page2 navigate failed: {p2}"
    );
    let back = call_tool(14, "browser_navigate_back", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&back) && first_text(&back).contains("Firefox BiDi Fixture"),
        "Firefox navigate_back failed: {back}"
    );
    let rel = call_tool(15, "browser_reload", json!({}), &ctx, &reg).await;
    assert!(!is_error(&rel), "Firefox reload failed: {rel}");

    let close = call_tool(16, "browser_close", json!({}), &ctx, &reg).await;
    assert!(!is_error(&close), "Firefox close failed: {close}");

    srv.abort();
}
