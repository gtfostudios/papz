//! Phase 1 Slice 3 integration test:
//! `browser_snapshot`, `browser_click`, and element `ref` integration in `screenshot` & `evaluate`.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const SLICE3_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Slice 3 Snapshot & Click</title></head>
<body style="font-family: sans-serif; padding: 16px;">
  <h1>Dashboard</h1>
  <div id="status">idle</div>
  <button id="inc-btn" style="cursor:pointer;">Increment</button>
  <button id="dbl-btn">Double Me</button>
  <button id="disabled-btn" disabled>Locked</button>
  <div id="shadow-host"></div>
  <div style="height: 1400px;"></div>
  <button id="far-btn">Far Away Button</button>
  <script>
    let count = 0;
    document.getElementById('inc-btn').addEventListener('click', (e) => {
      count += e.shiftKey ? 10 : 1;
      document.getElementById('status').textContent = 'count=' + count;
    });
    document.getElementById('dbl-btn').addEventListener('dblclick', () => {
      document.getElementById('status').textContent = 'double-clicked';
    });
    document.getElementById('far-btn').addEventListener('click', () => {
      document.getElementById('status').textContent = 'scrolled-and-clicked';
    });
    const sr = document.getElementById('shadow-host').attachShadow({ mode: 'open' });
    sr.innerHTML = '<button id="inner-shadow">Shadow Action</button>';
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SLICE3_HTML}",
                    SLICE3_HTML.len()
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

fn find_ref(yaml: &str, label: &str) -> String {
    let pat = format!(r#"button "{}"[^\n]*\[ref=(e\d+)\]"#, regex::escape(label));
    let re = Regex::new(&pat).expect("valid regex");
    re.captures(yaml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("failed to find ref for button '{label}' in:\n{yaml}"))
}

#[tokio::test]
async fn slice3_snapshot_click_and_element_refs_end_to_end() {
    let out_dir = tempfile::tempdir().expect("temp out dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP slice3_snapshot_click_and_element_refs_end_to_end: no Chromium on host");
        return;
    }
    cfg.output_dir = out_dir.path().to_path_buf();
    cfg.action_timeout = Duration::from_millis(800);

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate now includes automatic ### Snapshot!
    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    let nav_text = nav["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        nav_text.contains("### Snapshot"),
        "navigate should include snapshot: {nav_text}"
    );
    assert!(nav_text.contains("heading \"Dashboard\" [level=1]"));
    assert!(
        nav_text.contains("button \"Shadow Action\""),
        "shadow DOM missing: {nav_text}"
    );
    assert!(nav_text.contains("button \"Locked\" [disabled]"));

    let inc_ref = find_ref(nav_text, "Increment");

    // 2. Normal click by ref -> status becomes count=1 in returned snapshot.
    let c1 = call_tool(2, "browser_click", json!({ "ref": inc_ref }), &ctx, &reg).await;
    let c1_text = c1["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        c1_text.contains("count=1"),
        "expected count=1 after click: {c1_text}"
    );

    // 3. Shift+click by ref -> count += 10 => count=11.
    let inc_ref2 = find_ref(c1_text, "Increment");
    let c2 = call_tool(
        3,
        "browser_click",
        json!({ "ref": inc_ref2, "modifiers": ["Shift"] }),
        &ctx,
        &reg,
    )
    .await;
    assert!(c2["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("count=11"));

    // 4. Double-click by ref.
    let dbl_ref2 = find_ref(
        c2["result"]["content"][0]["text"].as_str().unwrap_or(""),
        "Double Me",
    );
    let c3 = call_tool(
        4,
        "browser_click",
        json!({ "ref": dbl_ref2, "doubleClick": true }),
        &ctx,
        &reg,
    )
    .await;
    assert!(c3["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("double-clicked"));

    // 5. Off-screen button (1400px down) scrolls into view and clicks cleanly.
    let far_ref2 = find_ref(
        c3["result"]["content"][0]["text"].as_str().unwrap_or(""),
        "Far Away Button",
    );
    let c4 = call_tool(5, "browser_click", json!({ "ref": far_ref2 }), &ctx, &reg).await;
    assert!(c4["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("scrolled-and-clicked"));

    // 6. Disabled button returns structured isError=true within action_timeout.
    let locked_ref2 = find_ref(
        c4["result"]["content"][0]["text"].as_str().unwrap_or(""),
        "Locked",
    );
    let c5 = call_tool(
        6,
        "browser_click",
        json!({ "ref": locked_ref2 }),
        &ctx,
        &reg,
    )
    .await;
    assert_eq!(c5["result"]["isError"], Value::Bool(true));

    // 7. Explicit browser_snapshot with boxes=true + element evaluate + element screenshot.
    let snap_boxes = call_tool(7, "browser_snapshot", json!({ "boxes": true }), &ctx, &reg).await;
    let box_text = snap_boxes["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        box_text.contains("[box="),
        "expected bounding boxes: {box_text}"
    );

    let inc_ref3 = find_ref(box_text, "Increment");
    let ev_el = call_tool(
        8,
        "browser_evaluate",
        json!({ "ref": inc_ref3, "function": "(el) => el.id" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_el["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("inc-btn"));

    let el_shot = call_tool(
        9,
        "browser_take_screenshot",
        json!({ "ref": inc_ref3, "element": "Increment button" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(el_shot["result"].get("isError").is_none());
    assert_eq!(el_shot["result"]["content"][1]["type"], "image");

    let _ = call_tool(10, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
