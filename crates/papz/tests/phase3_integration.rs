//! Phase 3 integration test:
//! `browser_find`, `browser_console_clear`, `browser_network_clear`,
//! `browser_navigate_forward`, `browser_reload`, `browser_check`, `browser_uncheck`,
//! `browser_keydown`, `browser_keyup`, `browser_press_sequentially`, `browser_get_config`.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let visits = Arc::new(AtomicUsize::new(0));
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let visits = Arc::clone(&visits);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ctype, body) = match path {
                    "/p2" => (
                        "text/html; charset=utf-8",
                        "<!doctype html><html><head><title>P3 Second</title></head><body><h1>Second Page</h1></body></html>".to_string(),
                    ),
                    "/api/p3" => ("application/json", r#"{"ok":true}"#.to_string()),
                    _ => {
                        let v = visits.fetch_add(1, Ordering::Relaxed) + 1;
                        (
                            "text/html; charset=utf-8",
                            format!(
                                r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>P3 Visit {v}</title></head>
<body>
  <main>
    <h1>Phase 3 Workbench</h1>
    <label><input id="cb" type="checkbox" /> Enable Alerts</label>
    <input id="box" type="text" placeholder="Type here" />
    <div id="held">keys=</div>
    <button id="secret-btn">Launch Rocket</button>
  </main>
  <script>
    console.info("p3-log-{v}");
    fetch("/api/p3");
    const log = [];
    document.addEventListener('keydown', e => {{ log.push('D:' + e.key); document.getElementById('held').textContent = 'keys=' + log.join(','); }});
    document.addEventListener('keyup', e => {{ log.push('U:' + e.key); document.getElementById('held').textContent = 'keys=' + log.join(','); }});
  </script>
</body>
</html>"##
                            ),
                        )
                    }
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
async fn phase3_all_eleven_tools_end_to_end() {
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase3_all_eleven_tools_end_to_end: no Chromium on host");
        return;
    }
    cfg.capabilities.insert("storage".to_string());
    cfg.capabilities.insert("config".to_string());

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    assert_eq!(
        reg.list_schemas().len(),
        52,
        "Phase 3 total with storage+config = 52 tools"
    );
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. browser_get_config (works even before launching Chromium!).
    let gc = call_tool(1, "browser_get_config", json!({}), &ctx, &reg).await;
    let gc_txt = gc["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        gc_txt.contains("\"browserName\": \"chromium\""),
        "got: {gc_txt}"
    );

    // 2. Navigate -> /p2 -> back -> forward -> back -> reload (visit increments!).
    let _ = call_tool(
        2,
        "browser_navigate",
        json!({ "url": format!("{base_url}/") }),
        &ctx,
        &reg,
    )
    .await;
    let _ = call_tool(
        3,
        "browser_navigate",
        json!({ "url": format!("{base_url}/p2") }),
        &ctx,
        &reg,
    )
    .await;
    let back = call_tool(4, "browser_navigate_back", json!({}), &ctx, &reg).await;
    assert!(back["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("P3 Visit"));

    let fwd = call_tool(5, "browser_navigate_forward", json!({}), &ctx, &reg).await;
    assert!(fwd["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("P3 Second"));

    let _ = call_tool(6, "browser_navigate_back", json!({}), &ctx, &reg).await;
    let rel = call_tool(7, "browser_reload", json!({}), &ctx, &reg).await;
    let rel_txt = rel["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        rel_txt.contains("P3 Visit 2") || rel_txt.contains("P3 Visit 3"),
        "expected reload visit increment: {rel_txt}"
    );

    // 3. browser_find (text + slash-flag regex).
    let found = call_tool(
        8,
        "browser_find",
        json!({ "regex": "/launch rocket/i" }),
        &ctx,
        &reg,
    )
    .await;
    let f_txt = found["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        f_txt.contains("Found 1 match") && f_txt.contains("Launch Rocket"),
        "got: {f_txt}"
    );

    // 4. browser_check + browser_uncheck.
    let _ = call_tool(9, "browser_check", json!({ "target": "#cb" }), &ctx, &reg).await;
    let chk1 = call_tool(
        10,
        "browser_evaluate",
        json!({ "function": "() => document.getElementById('cb').checked" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(chk1["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("true"));
    let _ = call_tool(
        11,
        "browser_uncheck",
        json!({ "target": "#cb" }),
        &ctx,
        &reg,
    )
    .await;
    let chk2 = call_tool(
        12,
        "browser_evaluate",
        json!({ "function": "() => document.getElementById('cb').checked" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(chk2["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("false"));

    // 5. browser_keydown / browser_keyup + browser_press_sequentially.
    let _ = call_tool(13, "browser_keydown", json!({ "key": "Shift" }), &ctx, &reg).await;
    let _ = call_tool(14, "browser_keyup", json!({ "key": "Shift" }), &ctx, &reg).await;
    let held = call_tool(
        15,
        "browser_evaluate",
        json!({ "function": "() => document.getElementById('held').textContent" }),
        &ctx,
        &reg,
    )
    .await;
    let held_txt = held["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(held_txt.contains("D:Shift,U:Shift"), "got: {held_txt}");

    let _ = call_tool(16, "browser_click", json!({ "target": "#box" }), &ctx, &reg).await;
    let _ = call_tool(
        17,
        "browser_press_sequentially",
        json!({ "text": "rust!" }),
        &ctx,
        &reg,
    )
    .await;
    let box_val = call_tool(
        18,
        "browser_evaluate",
        json!({ "function": "() => document.getElementById('box').value" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(box_val["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("rust!"));

    // 6. browser_console_clear + browser_network_clear.
    let _ = call_tool(19, "browser_console_clear", json!({}), &ctx, &reg).await;
    let c_after = call_tool(
        20,
        "browser_console_messages",
        json!({ "all": true }),
        &ctx,
        &reg,
    )
    .await;
    assert!(c_after["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Total messages: 0"));

    let _ = call_tool(21, "browser_network_clear", json!({}), &ctx, &reg).await;
    let n_after = call_tool(
        22,
        "browser_network_requests",
        json!({ "all": true, "static": true }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!n_after["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("/api/p3"));

    let _ = call_tool(23, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
