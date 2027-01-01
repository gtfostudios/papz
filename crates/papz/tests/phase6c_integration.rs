//! Phase 6C integration test:
//! `browser_annotate` (Set-of-Mark), `browser_resume`, `browser_start_recording`,
//! `browser_stop_recording`, `browser_webmcp_list`, `browser_webmcp_call` (82 total tools).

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

const PHASE6C_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 6C Recorder, WebMCP & SoM Annotate</title></head>
<body>
  <h1>Phase 6C Complete</h1>
  <label for="user-email">Email</label>
  <input id="user-email" type="text" />
  <label><input id="opt-in" type="checkbox" /> Subscribe</label>
  <button id="submit-btn" data-testid="go-submit">Submit Form</button>
  <a href="#details">Details Link</a>
  <script>
    window.__webmcpTools = [
      {
        name: 'add_numbers',
        description: 'Add two numbers on the page',
        annotations: { readOnly: true },
        inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } } },
        execute: async ({ a, b }) => ({ sum: a + b })
      }
    ];
  </script>
</body>
</html>"##;

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PHASE6C_HTML}",
                    PHASE6C_HTML.len()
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

fn first_text(res: &Value) -> &str {
    res.pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn is_error(res: &Value) -> bool {
    res.pointer("/result/isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[tokio::test]
async fn phase6c_annotate_recorder_webmcp_and_resume_end_to_end() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!(
            "SKIP phase6c_annotate_recorder_webmcp_and_resume_end_to_end: no Chromium on host"
        );
        return;
    }
    for cap in [
        "storage", "config", "pdf", "network", "vision", "testing", "devtools",
    ] {
        cfg.capabilities.insert(cap.to_string());
    }
    cfg.output_dir = tmp_dir.path().to_path_buf();

    let reg = ToolRegistry::for_config(&cfg);
    assert!(
        reg.list_schemas().len() >= 82,
        "Expected >=82 tools across Phases 0–6C"
    );

    let (base_url, server) = spawn_fixture().await;
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&nav), "navigate failed: {nav}");

    // 1. Set-of-Mark headless browser_annotate (auto-detects interactive elements + saves PNG).
    let ann_png = tmp_dir.path().join("som.png");
    let ann = call_tool(
        2,
        "browser_annotate",
        json!({ "filename": ann_png.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&ann), "annotate failed: {ann}");
    assert!(
        first_text(&ann).contains("Annotated 4 element(s)"),
        "expected 4 interactive marks (input, checkbox, button, link): {}",
        first_text(&ann)
    );
    assert!(ann_png.exists(), "annotated PNG missing");
    assert_eq!(
        ann.pointer("/result/content/1/type")
            .and_then(Value::as_str),
        Some("image"),
        "expected inline base64 annotated image block"
    );

    // 2. Action recorder (start -> fill + check + click -> stop -> verify TypeScript locator code).
    let rs = call_tool(3, "browser_start_recording", json!({}), &ctx, &reg).await;
    assert!(!is_error(&rs), "start_recording failed: {rs}");

    let _ = call_tool(
        4,
        "browser_fill_form",
        json!({
            "fields": [
                { "name": "Email", "type": "textbox", "target": "#user-email", "value": "alice@example.com" },
                { "name": "Subscribe", "type": "checkbox", "target": "#opt-in", "value": "true" }
            ]
        }),
        &ctx,
        &reg,
    )
    .await;
    let _ = call_tool(
        5,
        "browser_click",
        json!({ "target": "#submit-btn" }),
        &ctx,
        &reg,
    )
    .await;

    let re = call_tool(6, "browser_stop_recording", json!({}), &ctx, &reg).await;
    let rec_txt = first_text(&re);
    assert!(!is_error(&re), "stop_recording failed: {re}");
    assert!(
        rec_txt.contains("getByRole('textbox', { name: 'Email' }).fill('alice@example.com')"),
        "expected recorded fill: {rec_txt}"
    );
    assert!(
        rec_txt.contains("getByRole('checkbox', { name: 'Subscribe' }).check()"),
        "expected recorded check: {rec_txt}"
    );
    assert!(
        rec_txt.contains("getByTestId('go-submit').click()"),
        "expected recorded click: {rec_txt}"
    );

    // 3. WebMCP list & call.
    let wl = call_tool(7, "browser_webmcp_list", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&wl) && first_text(&wl).contains("add_numbers [readOnly]"),
        "webmcp_list failed: {wl}"
    );

    let wc = call_tool(
        8,
        "browser_webmcp_call",
        json!({ "name": "add_numbers", "params": { "a": 19, "b": 23 } }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&wc)
            && first_text(&wc).contains("page-provided and untrusted")
            && first_text(&wc).contains("\"sum\": 42"),
        "webmcp_call failed: {wc}"
    );

    // 4. Debugger resume (graceful when not paused).
    let res = call_tool(
        9,
        "browser_resume",
        json!({ "location": "app.js:10" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&res), "browser_resume failed: {res}");

    let _ = call_tool(10, "browser_close", json!({}), &ctx, &reg).await;
    server.abort();
}
