//! Phase 6A integration test:
//! `browser_highlight`, `browser_hide_highlight`, `browser_start_tracing`, `browser_stop_tracing`.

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

const PHASE6A_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 6A DevTools & Tracing</title></head>
<body>
  <h1 id="title">Phase 6A Overlays & Perf</h1>
  <button id="primary-btn">Run Work</button>
  <button id="secondary-btn">Secondary</button>
  <div id="out">idle</div>
  <script>
    document.getElementById('primary-btn').addEventListener('click', () => {
      let sum = 0;
      for (let i = 0; i < 50000; i++) sum += i;
      document.getElementById('out').textContent = 'done:' + sum;
    });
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PHASE6A_HTML}",
                    PHASE6A_HTML.len()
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
async fn phase6a_highlights_and_native_tracing_end_to_end() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase6a_highlights_and_native_tracing_end_to_end: no Chromium on host");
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
        reg.list_schemas().len() >= 71,
        "Expected >=71 tools with Phase 6A"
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

    // 1. Add two simultaneous labelled highlights.
    let h1 = call_tool(
        2,
        "browser_highlight",
        json!({ "target": "#primary-btn", "label": "Primary CTA", "color": "#22c55e" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&h1) && first_text(&h1).contains("1 active"),
        "h1 failed: {h1}"
    );

    let h2 = call_tool(
        3,
        "browser_highlight",
        json!({ "target": "#secondary-btn", "label": "Secondary", "style": "outline: 2px dashed blue" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&h2) && first_text(&h2).contains("2 active"),
        "h2 failed: {h2}"
    );

    // Verify overlays exist in DOM.
    let check_dom = call_tool(
        4,
        "browser_evaluate",
        json!({ "function": "() => document.querySelectorAll('#__cdpMcpHighlightLayer > div').length" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        first_text(&check_dom).contains('2'),
        "expected 2 overlay boxes: {check_dom}"
    );

    // 2. Remove one highlight selectively, then clear remaining.
    let hide1 = call_tool(
        5,
        "browser_hide_highlight",
        json!({ "target": "#primary-btn" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&hide1) && first_text(&hide1).contains("1 remaining"),
        "hide1 failed: {hide1}"
    );

    let hide_all = call_tool(6, "browser_hide_highlight", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&hide_all) && first_text(&hide_all).contains("removed 1"),
        "hide_all failed: {hide_all}"
    );

    let check_gone = call_tool(
        7,
        "browser_evaluate",
        json!({ "function": "() => document.getElementById('__cdpMcpHighlightLayer') === null" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        first_text(&check_gone).contains("true"),
        "layer should be cleaned up: {check_gone}"
    );

    // 3. Native Chrome DevTools performance tracing (start -> click -> stop -> verify JSON + network).
    let trace_path = tmp_dir.path().join("phase6a-trace.json");
    let ts = call_tool(
        8,
        "browser_start_tracing",
        json!({ "filename": trace_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&ts), "start_tracing failed: {ts}");

    let _ = call_tool(
        9,
        "browser_click",
        json!({ "target": "#primary-btn" }),
        &ctx,
        &reg,
    )
    .await;

    let te = call_tool(10, "browser_stop_tracing", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&te) && first_text(&te).contains("Trace recording stopped"),
        "stop_tracing failed: {te}"
    );
    assert!(trace_path.exists(), "trace JSON file missing");
    let net_path = trace_path.with_extension("network.json");
    assert!(net_path.exists(), "companion network.json missing");

    let raw = std::fs::read_to_string(&trace_path).expect("read trace");
    let parsed: Value = serde_json::from_str(&raw).expect("valid Chrome trace JSON");
    let events = parsed
        .get("traceEvents")
        .and_then(Value::as_array)
        .expect("traceEvents array");
    assert!(!events.is_empty(), "expected non-empty traceEvents");

    let _ = call_tool(11, "browser_close", json!({}), &ctx, &reg).await;
    server.abort();
}
