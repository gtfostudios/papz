//! Phase 6B integration test:
//! `browser_start_video`, `browser_stop_video`, `browser_video_chapter`,
//! `browser_video_show_actions`, `browser_video_hide_actions` (76 total tools).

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

const PHASE6B_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 6B Video & Action Overlays</title></head>
<body style="background:#0f172a;color:#f8fafc;font-family:sans-serif;padding:32px;">
  <h1>Phase 6B Video Recording</h1>
  <button id="go-btn" style="padding:12px 20px;font-size:16px;">Trigger Paint</button>
  <div id="box" style="margin-top:16px;width:240px;height:80px;background:#2563eb;">Initial</div>
  <script>
    document.getElementById('go-btn').addEventListener('click', () => {
      const b = document.getElementById('box');
      b.style.background = '#16a34a';
      b.textContent = 'Painted!';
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PHASE6B_HTML}",
                    PHASE6B_HTML.len()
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
async fn phase6b_video_screencast_chapter_and_action_overlays() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase6b_video_screencast_chapter_and_action_overlays: no Chromium on host");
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
        reg.list_schemas().len() >= 76,
        "Expected >=76 tools with Phase 6B"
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

    // 1. Start MP4 video recording with cursor overlay.
    let mp4_path = tmp_dir.path().join("phase6b-demo.mp4");
    let vs = call_tool(
        2,
        "browser_start_video",
        json!({ "filename": mp4_path.to_string_lossy(), "fps": 15, "cursor": true }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&vs), "start_video failed: {vs}");

    // 2. Enable live action callout overlays, show a short chapter card, click button, hide actions.
    let sa = call_tool(
        3,
        "browser_video_show_actions",
        json!({ "duration": 300, "position": "top-right", "cursor": "pointer" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&sa), "show_actions failed: {sa}");

    let ch = call_tool(
        4,
        "browser_video_chapter",
        json!({ "title": "Step 1: Paint", "description": "Clicking trigger button", "duration": 150 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&ch), "video_chapter failed: {ch}");

    let clk = call_tool(
        5,
        "browser_click",
        json!({ "target": "#go-btn" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&clk), "click failed: {clk}");

    let ha = call_tool(6, "browser_video_hide_actions", json!({}), &ctx, &reg).await;
    assert!(!is_error(&ha), "hide_actions failed: {ha}");

    // 3. Stop video recording and verify real non-empty MP4 output (`ftyp` ISO BMFF header).
    let ve = call_tool(7, "browser_stop_video", json!({}), &ctx, &reg).await;
    assert!(
        !is_error(&ve) && first_text(&ve).contains("Video recording saved"),
        "stop_video failed: {ve}"
    );
    assert!(mp4_path.exists(), "MP4 file missing");
    let bytes = std::fs::read(&mp4_path).expect("read mp4");
    assert!(
        bytes.len() > 1024,
        "MP4 unexpectedly small: {} bytes",
        bytes.len()
    );
    assert!(
        bytes.windows(4).any(|w| w == b"ftyp"),
        "MP4 missing ISO BMFF ftyp box"
    );

    let _ = call_tool(8, "browser_close", json!({}), &ctx, &reg).await;
    server.abort();
}
