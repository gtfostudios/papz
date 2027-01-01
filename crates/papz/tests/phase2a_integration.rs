//! Phase 2A integration test:
//! `browser_navigate_back`, `browser_tabs`, `browser_emulate_media`,
//! `browser_network_request`, `browser_file_upload`, `browser_drag`, `browser_drop`.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use regex::Regex;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const PAGE1_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 2A Page 1</title></head>
<body style="padding:16px;font-family:sans-serif;">
  <h1>Page One</h1>
  <input id="file-in" type="file" />
  <div id="file-out">no-file</div>
  <div id="drag-src" style="width:80px;height:40px;background:#3b82f6;" tabindex="0">Source</div>
  <div id="drag-dst" style="width:120px;height:60px;background:#10b981;margin-top:20px;" tabindex="0">Target</div>
  <div id="drag-out">no-drag</div>
  <div id="drop-zone" style="width:160px;height:60px;background:#f59e0b;margin-top:20px;" tabindex="0">Drop Zone</div>
  <div id="drop-out">no-drop</div>
  <script>
    fetch("/api/secret").then(r => r.json()).then(d => { window.__secret = d; });
    document.getElementById('file-in').addEventListener('change', (e) => {
      const names = Array.from(e.target.files).map(f => f.name).join(',');
      document.getElementById('file-out').textContent = 'uploaded:' + names;
    });
    let dragging = false;
    document.getElementById('drag-src').addEventListener('mousedown', () => { dragging = true; });
    document.getElementById('drag-dst').addEventListener('mouseup', () => {
      if (dragging) { dragging = false; document.getElementById('drag-out').textContent = 'dragged-ok'; }
    });
    const dz = document.getElementById('drop-zone');
    dz.addEventListener('dragover', (e) => e.preventDefault());
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      const txt = e.dataTransfer.getData('text/plain');
      const fnames = Array.from(e.dataTransfer.files).map(f => f.name).join(',');
      document.getElementById('drop-out').textContent = 'dropped:' + txt + '|' + fnames;
    });
  </script>
</body>
</html>"##;

const PAGE2_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 2A Page 2</title></head>
<body><h1>Page Two</h1></body>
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
                let (ctype, body) = match path {
                    "/page2" => ("text/html; charset=utf-8", PAGE2_HTML),
                    "/api/secret" => ("application/json", r#"{"secret":"payload-2a"}"#),
                    _ => ("text/html; charset=utf-8", PAGE1_HTML),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nX-Custom-Test: papz\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
async fn phase2a_tabs_back_media_network_files_drag_drop() {
    let cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase2a_tabs_back_media_network_files_drag_drop: no Chromium on host");
        return;
    }

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate Page 1 -> Page 2 -> browser_navigate_back -> back on Page 1.
    let _ = call_tool(
        1,
        "browser_navigate",
        json!({ "url": format!("{base_url}/") }),
        &ctx,
        &reg,
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // 2. browser_network_requests + browser_network_request (headers + response-body).
    let net_list = call_tool(2, "browser_network_requests", json!({}), &ctx, &reg).await;
    let net_txt = net_list["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    let re_idx = Regex::new(r"(\d+)\. \[GET\] [^\n]*/api/secret").expect("re");
    let secret_idx: u64 = re_idx
        .captures(net_txt)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or_else(|| panic!("missing /api/secret in:\n{net_txt}"));

    let net_det = call_tool(
        3,
        "browser_network_request",
        json!({ "index": secret_idx }),
        &ctx,
        &reg,
    )
    .await;
    let det_txt = net_det["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        det_txt.contains("papz"),
        "expected custom response header: {det_txt}"
    );

    let net_body = call_tool(
        4,
        "browser_network_request",
        json!({ "index": secret_idx, "part": "response-body" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(net_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("payload-2a"));

    // Navigate to Page 2 then navigate_back to Page 1.
    let _ = call_tool(
        5,
        "browser_navigate",
        json!({ "url": format!("{base_url}/page2") }),
        &ctx,
        &reg,
    )
    .await;
    let back = call_tool(6, "browser_navigate_back", json!({}), &ctx, &reg).await;
    assert!(back["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Phase 2A Page 1"));

    // 3. browser_tabs: new(url=/page2), list, select(0), close(1).
    let new_tab = call_tool(
        7,
        "browser_tabs",
        json!({ "action": "new", "url": format!("{base_url}/page2") }),
        &ctx,
        &reg,
    )
    .await;
    let nt_txt = new_tab["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        nt_txt.contains("1: (current)"),
        "expected tab 1 current: {nt_txt}"
    );
    assert!(nt_txt.contains("Page Two"));

    let sel0 = call_tool(
        8,
        "browser_tabs",
        json!({ "action": "select", "index": 0 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(sel0["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("0: (current)"));

    let cls1 = call_tool(
        9,
        "browser_tabs",
        json!({ "action": "close", "index": 1 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!cls1["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("- 1:"));

    // 4. browser_emulate_media: dark + reduced-motion, then clear dark.
    let em = call_tool(
        10,
        "browser_emulate_media",
        json!({ "colorScheme": "dark", "reducedMotion": "reduce" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(em["result"].get("isError").is_none());
    let mq = call_tool(
        11,
        "browser_evaluate",
        json!({ "function": "() => ({ dark: matchMedia('(prefers-color-scheme: dark)').matches, rm: matchMedia('(prefers-reduced-motion: reduce)').matches })" }),
        &ctx,
        &reg,
    )
    .await;
    let mq_txt = mq["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        mq_txt.contains("\"dark\": true") && mq_txt.contains("\"rm\": true"),
        "got: {mq_txt}"
    );

    // 5. browser_file_upload: click file input -> File chooser modal -> upload temp file.
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let sample_path = tmp_dir.path().join("hello-upload.txt");
    let mut f = std::fs::File::create(&sample_path).expect("create sample");
    writeln!(f, "gtfo upload test").expect("write");

    let clk_file = call_tool(
        12,
        "browser_click",
        json!({ "target": "#file-in" }),
        &ctx,
        &reg,
    )
    .await;
    let cf_txt = clk_file["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        cf_txt.contains("File chooser"),
        "expected file chooser modal: {cf_txt}"
    );

    let up = call_tool(
        13,
        "browser_file_upload",
        json!({ "paths": [sample_path.to_string_lossy()] }),
        &ctx,
        &reg,
    )
    .await;
    assert!(up["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("uploaded:hello-upload.txt"));

    // 6. browser_drag: #drag-src -> #drag-dst.
    let drag = call_tool(
        14,
        "browser_drag",
        json!({ "startTarget": "#drag-src", "endTarget": "#drag-dst" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(drag["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("dragged-ok"));

    // 7. browser_drop: drop local file + text/plain onto #drop-zone.
    let drop = call_tool(
        15,
        "browser_drop",
        json!({
            "target": "#drop-zone",
            "paths": [sample_path.to_string_lossy()],
            "data": { "text/plain": "hello-drop" }
        }),
        &ctx,
        &reg,
    )
    .await;
    assert!(drop["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("dropped:hello-drop|hello-upload.txt"));

    let _ = call_tool(16, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
