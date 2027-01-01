//! Phase 8 integration test ("Better Than Microsoft's" superpowers):
//! - 8.1 Snapshot diff mode (`diff: true`) & `maxChars` token budget
//! - 8.2 Open Shadow-DOM deep selector click
//! - 8.4 Built-in `browser_audit_a11y` (ARIA + WCAG AA contrast) & `browser_audit_layout` (overflow + broken img)
//! - 8.5 Standard W3C HAR 1.2 network export (`browser_network_export_har`)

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

const PHASE8_HTML: &str = r##"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Phase 8 Superpowers</title>
<style>
  body { background: #ffffff; color: #111827; font-family: sans-serif; }
  .bad-contrast { color: #b8b8b8; background: #ffffff; font-size: 14px; }
  .wide-leak { width: 2200px; height: 10px; background: #e2e8f0; }
</style>
</head>
<body>
  <main>
    <h1>Phase 8 Superpowers</h1>
    <div id="status">Initial State</div>
    <p class="bad-contrast">Hard to read low contrast text</p>
    <button id="unlabelled-btn" style="width:20px;height:20px;"></button>
    <img src="/missing-photo.png">
    <div class="wide-leak"></div>
    <div id="shadow-host"></div>
  </main>
  <script>
    const host = document.getElementById('shadow-host');
    const root = host.attachShadow({ mode: 'open' });
    root.innerHTML = '<button id="shadow-btn">Shadow Action</button>';
    root.getElementById('shadow-btn').addEventListener('click', () => {
      document.getElementById('status').textContent = 'Shadow Clicked!';
    });
    fetch('/api/har-test').then(r => r.json()).catch(() => {});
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
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = match path {
                    "/api/har-test" => {
                        let body = r#"{"ok":true,"phase":8}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/missing-photo.png" => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    _ => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PHASE8_HTML}",
                        PHASE8_HTML.len()
                    ),
                };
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
async fn phase8_diff_shadow_audit_and_har_superpowers() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase8_diff_shadow_audit_and_har_superpowers: no Chromium on host");
        return;
    }
    for cap in [
        "storage", "config", "pdf", "network", "vision", "testing", "devtools",
    ] {
        cfg.capabilities.insert(cap.to_string());
    }
    cfg.output_dir = tmp_dir.path().to_path_buf();

    let reg = ToolRegistry::for_config(&cfg);
    assert_eq!(
        reg.list_schemas().len(),
        87,
        "Expected 87 non-script tools with Phase 8 + Wave 1/2 additions"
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

    // 1. Snapshot baseline + diff mode (unchanged -> "No changes").
    let s1 = call_tool(2, "browser_snapshot", json!({}), &ctx, &reg).await;
    assert!(!is_error(&s1), "snapshot 1 failed: {s1}");

    let s2_diff = call_tool(3, "browser_snapshot", json!({ "diff": true }), &ctx, &reg).await;
    assert!(
        first_text(&s2_diff).contains("No changes since previous snapshot."),
        "expected empty diff on unchanged page: {s2_diff}"
    );

    // 2. Open Shadow-DOM deep selector click (#shadow-btn inside shadowRoot) + diff captures change!
    let clk = call_tool(
        4,
        "browser_click",
        json!({ "target": "#shadow-btn" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&clk), "shadow DOM click failed: {clk}");

    let s3_diff = call_tool(5, "browser_snapshot", json!({ "diff": true }), &ctx, &reg).await;
    let d3 = first_text(&s3_diff);
    assert!(
        d3.contains("Shadow Clicked!"),
        "diff snapshot must surface changed text: {d3}"
    );
    assert!(
        !d3.contains("Hard to read low contrast text"),
        "diff snapshot should omit unchanged sibling lines: {d3}"
    );

    // 3. Snapshot maxChars token budget truncation.
    let s4_trunc = call_tool(
        6,
        "browser_snapshot",
        json!({ "maxChars": 200 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        first_text(&s4_trunc).contains("truncated"),
        "expected maxChars truncation marker: {s4_trunc}"
    );

    // 4. Built-in browser_audit_a11y catches unlabelled button, missing img alt, and WCAG AA low contrast.
    let a11y = call_tool(7, "browser_audit_a11y", json!({}), &ctx, &reg).await;
    let a11y_txt = first_text(&a11y);
    assert!(!is_error(&a11y), "audit_a11y failed: {a11y}");
    assert!(
        a11y_txt.contains("BUTTON_NO_NAME"),
        "expected BUTTON_NO_NAME: {a11y_txt}"
    );
    assert!(
        a11y_txt.contains("IMG_NO_ALT"),
        "expected IMG_NO_ALT: {a11y_txt}"
    );
    assert!(
        a11y_txt.contains("LOW_CONTRAST"),
        "expected LOW_CONTRAST: {a11y_txt}"
    );

    // 5. Built-in browser_audit_layout catches horizontal overflow + broken image.
    let layout = call_tool(8, "browser_audit_layout", json!({}), &ctx, &reg).await;
    let lay_txt = first_text(&layout);
    assert!(!is_error(&layout), "audit_layout failed: {layout}");
    assert!(lay_txt.contains("OVERFLOW"), "expected OVERFLOW: {lay_txt}");
    assert!(
        lay_txt.contains("BROKEN_IMAGE"),
        "expected BROKEN_IMAGE: {lay_txt}"
    );

    // 6. W3C HAR 1.2 export (`browser_network_export_har`).
    let har_path = tmp_dir.path().join("phase8.har");
    let har_res = call_tool(
        9,
        "browser_network_export_har",
        json!({ "filename": har_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&har_res), "export_har failed: {har_res}");
    assert!(har_path.exists(), "HAR file missing");
    let har_raw = std::fs::read_to_string(&har_path).expect("read har");
    let har_json: Value = serde_json::from_str(&har_raw).expect("valid HAR JSON");
    assert_eq!(
        har_json.pointer("/log/version").and_then(Value::as_str),
        Some("1.2")
    );
    assert!(
        har_raw.contains("/api/har-test"),
        "HAR missing /api/har-test request"
    );

    let _ = call_tool(10, "browser_close", json!({}), &ctx, &reg).await;
    server.abort();
}
