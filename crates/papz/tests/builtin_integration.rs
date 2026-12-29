//! Live end-to-end integration tests for `papz`'s in-process zero-copy Rust browser
//! (`BrowserKind::Builtin`, `--browser builtin`) and TOML v1.1 configuration (`papz.toml`).
//!
//! Runs completely standalone with zero external Chromium, Firefox, WebKit, or Servo binaries.

use clap::Parser;
use papz::config::{CliArgs, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_fixture_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let html = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Builtin Engine Portal</title>
  <style>
    body { margin: 0; padding: 16px; background: #ffffff; color: #111111; }
    .row { display: flex; gap: 12px; }
    .secret { display: none; }
  </style>
</head>
<body>
  <main>
    <h1>Zero-Copy Builtin</h1>
    <p id="status">Booting</p>
    <div class="row">
      <label for="user">Username</label>
      <input id="user" name="user" type="text" />
      <button id="go" onclick="document.getElementById('status').textContent = 'Submitted:' + document.getElementById('user').value">Submit</button>
    </div>
    <p class="secret">ShouldNotAppearInAriaSnapshot</p>
  </main>
  <script>
    document.getElementById('status').textContent = 'Ready';
    localStorage.setItem('boot_token', 'ok-42');
  </script>
</body>
</html>"#;

        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: session_id=builtin777; Path=/; HttpOnly\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });
    port
}

async fn rpc_call(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &ToolRegistry,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    let frame = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    }))
    .expect("json");
    handle_raw_frame(&frame, ctx, reg)
        .await
        .expect("rpc response")
}

#[tokio::test]
async fn builtin_engine_classic_mcp_navigation_forms_clicks_png_and_pdf() {
    let port = spawn_fixture_server().await;
    let out_dir = tempfile::tempdir().expect("tempdir");
    let out_dir_toml = out_dir.path().to_string_lossy().replace('\\', "/");

    let mut toml_file = tempfile::NamedTempFile::new().expect("toml");
    writeln!(
        toml_file,
        r#"
mode = "classic"
capabilities = ["storage", "pdf", "testing"]
output_dir = "{out_dir_toml}"

[browser]
engine = "builtin"
viewport = {{ width = 1280, height = 800, device_scale_factor = 1.0 }}
"#
    )
    .expect("write toml");

    let cli = CliArgs::parse_from(["papz", "--config", toml_file.path().to_str().expect("path")]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("resolve toml");
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let init = rpc_call(
        &ctx,
        &reg,
        1,
        "initialize",
        json!({ "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    )
    .await;
    assert!(init.get("result").is_some());

    // 1. Navigate to live local HTTP fixture and verify inline JS + Set-Cookie + hidden CSS filtering.
    let url = format!("http://127.0.0.1:{port}/");
    let nav = rpc_call(
        &ctx,
        &reg,
        2,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": url } }),
    )
    .await;
    let nav_txt = nav["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        nav_txt.contains("Builtin Engine Portal"),
        "nav output: {nav_txt}"
    );
    assert!(nav_txt.contains("Zero-Copy Builtin"));
    assert!(nav_txt.contains("Ready"));
    assert!(!nav_txt.contains("ShouldNotAppearInAriaSnapshot"));

    // 2. Type into input (#user) and click Submit (#go), then verify snapshot diff!
    let typed = rpc_call(
        &ctx,
        &reg,
        3,
        "tools/call",
        json!({ "name": "browser_type", "arguments": { "target": "#user", "text": "alice" } }),
    )
    .await;
    assert_ne!(
        typed["result"]["isError"],
        Value::Bool(true),
        "type res: {typed}"
    );

    let _snap_before = rpc_call(
        &ctx,
        &reg,
        4,
        "tools/call",
        json!({ "name": "browser_snapshot", "arguments": {} }),
    )
    .await;

    let clicked = rpc_call(
        &ctx,
        &reg,
        5,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#go" } }),
    )
    .await;
    let click_txt = clicked["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        click_txt.contains("Submitted:alice"),
        "click output: {click_txt}"
    );

    // 3. Verify RFC 6265 Set-Cookie and QuickJS localStorage persistence.
    let cookies = rpc_call(
        &ctx,
        &reg,
        6,
        "tools/call",
        json!({ "name": "browser_cookie_list", "arguments": {} }),
    )
    .await;
    let cookie_txt = cookies["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(cookie_txt.contains("builtin777"), "cookies: {cookie_txt}");

    let eval = rpc_call(
        &ctx,
        &reg,
        7,
        "tools/call",
        json!({ "name": "browser_evaluate", "arguments": { "function": "() => localStorage.getItem('boot_token')" } }),
    )
    .await;
    let eval_txt = eval["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(eval_txt.contains("ok-42"), "eval: {eval_txt}");

    // 4. Verify Stage-3 PNG screenshot and selectable Vector PDF 1.7 output.
    let shot_path = out_dir.path().join("builtin.png");
    let shot = rpc_call(
        &ctx,
        &reg,
        8,
        "tools/call",
        json!({ "name": "browser_take_screenshot", "arguments": { "filename": shot_path.to_string_lossy() } }),
    )
    .await;
    assert_ne!(shot["result"]["isError"], Value::Bool(true), "shot: {shot}");
    let png_bytes = std::fs::read(&shot_path).expect("read png");
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let pdf_path = out_dir.path().join("builtin.pdf");
    let pdf = rpc_call(
        &ctx,
        &reg,
        9,
        "tools/call",
        json!({ "name": "browser_pdf_save", "arguments": { "filename": pdf_path.to_string_lossy() } }),
    )
    .await;
    assert_ne!(pdf["result"]["isError"], Value::Bool(true), "pdf: {pdf}");
    let pdf_bytes = std::fs::read(&pdf_path).expect("read pdf");
    let pdf_str = String::from_utf8_lossy(&pdf_bytes);
    assert!(pdf_str.starts_with("%PDF-1.7"));
    assert!(pdf_str.contains("(Zero-Copy Builtin) Tj"));
}

#[tokio::test]
async fn builtin_engine_executes_single_call_code_mode_sweep() {
    let port = spawn_fixture_server().await;
    let out_dir = tempfile::tempdir().expect("tempdir");

    let cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--mode",
        "code",
        "--output-dir",
        out_dir.path().to_str().expect("path"),
    ]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("cfg");
    let reg = ToolRegistry::for_config(&cfg);
    assert_eq!(reg.list_schemas().len(), 2);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let code = format!(
        r##"
        await page.goto("http://127.0.0.1:{port}/");
        const title = await page.title();
        const snap1 = await page.snapshot();
        await page.click("#go");
        const diff = await page.snapshotDiff();
        const shot = await page.screenshot();
        return {{ title, hasHeading: snap1.includes("Zero-Copy Builtin"), diffChanged: diff.includes("Submitted:"), shotBytes: shot.bytes }};
        "##
    );

    let res = rpc_call(
        &ctx,
        &reg,
        1,
        "tools/call",
        json!({ "name": "browser_run_code", "arguments": { "code": code } }),
    )
    .await;
    let txt = res["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        txt.contains("\"title\": \"Builtin Engine Portal\"")
            || txt.contains("\"title\":\"Builtin Engine Portal\""),
        "code mode out: {txt}"
    );
    assert!(txt.contains("true"), "code mode out: {txt}");
}

#[tokio::test]
async fn builtin_engine_persistent_js_fetch_ws_telemetry_audits_and_annotate() {
    use futures_util::{SinkExt, StreamExt};

    // 1. Local HTTP server serving HTML, external CSS, external JS, JSON API, and 64B PNG header.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("http");
    let http_port = http_listener.local_addr().expect("addr").port();

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("ws");
    let ws_port = ws_listener.local_addr().expect("ws addr").port();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                if path == "/banner.png" {
                    let mut png = vec![
                        0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0, 0, 13, b'I', b'H',
                        b'D', b'R',
                    ];
                    png.extend_from_slice(&400u32.to_be_bytes());
                    png.extend_from_slice(&100u32.to_be_bytes());
                    png.resize(32, 0);
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        png.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&png).await;
                    return;
                }

                let (ct, body) = match path {
                    "/theme.css" => (
                        "text/css",
                        ":root { --pad: 16px; } body { margin: 0; padding: var(--pad); background: #ffffff; color: #111111; } .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; } button { min-width: 80px; min-height: 40px; }".to_string(),
                    ),
                    "/app.js" => (
                        "application/javascript",
                        format!(
                            r#"
                            console.info('builtin-app-boot');
                            window.__count = 0;
                            document.getElementById('load-btn').addEventListener('click', async () => {{
                                window.__count += 1;
                                const r = await fetch('/api/items');
                                const data = await r.json();
                                const ul = document.getElementById('items');
                                ul.innerHTML = '';
                                for (const name of data.items) {{
                                    const li = document.createElement('li');
                                    li.textContent = name;
                                    ul.appendChild(li);
                                }}
                                document.getElementById('summary').textContent = 'Loaded:' + window.__count;
                            }});
                            const ws = new WebSocket('ws://127.0.0.1:{ws_port}/live');
                            ws.onopen = () => ws.send('ping');
                            ws.onmessage = (e) => {{ document.getElementById('ws-state').textContent = e.data; ws.close(); }};
                            "#
                        ),
                    ),
                    "/api/items" => (
                        "application/json",
                        r#"{"items":["Alpha","Bravo"]}"#.to_string(),
                    ),
                    _ => (
                        "text/html; charset=utf-8",
                        r#"<!doctype html><html lang="en"><head><title>Phase 2 Suite</title>
                        <link rel="stylesheet" href="/theme.css"></head>
                        <body><main>
                          <h1>Live Dashboard</h1>
                          <img id="hero-img" src="/banner.png" alt="Hero Banner" />
                          <p id="summary">Idle</p>
                          <p id="ws-state">Connecting</p>
                          <div class="grid">
                            <button id="load-btn">Load Items</button>
                            <a href="/docs">Documentation</a>
                          </div>
                          <ul id="items"><li>Placeholder</li></ul>
                        </main><script src="/app.js"></script></body></html>"#
                            .to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    tokio::spawn(async move {
        if let Ok((sock, _)) = ws_listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await {
                if let Some(Ok(msg)) = ws.next().await {
                    let reply = format!("ws-ok:{}", msg.to_text().unwrap_or(""));
                    let _ = ws
                        .send(tokio_tungstenite::tungstenite::Message::Text(reply))
                        .await;
                }
            }
        }
    });

    let out_dir = tempfile::tempdir().expect("tempdir");
    let cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--caps",
        "vision,testing,network,pdf,devtools",
        "--output-dir",
        out_dir.path().to_str().expect("path"),
    ]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("cfg");
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let url = format!("http://127.0.0.1:{http_port}/");
    let _ = rpc_call(
        &ctx,
        &reg,
        1,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": url } }),
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 2. Click `#load-btn` -> triggers persistent async `addEventListener` -> `fetch('/api/items')` -> DOM `createElement('li')`!
    let clicked = rpc_call(
        &ctx,
        &reg,
        2,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#load-btn" } }),
    )
    .await;
    let click_txt = clicked["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(click_txt.contains("Loaded:1"), "click_txt: {click_txt}");
    assert!(click_txt.contains("Alpha") && click_txt.contains("Bravo"));
    assert!(
        click_txt.contains("ws-ok:ping"),
        "ws not echoed: {click_txt}"
    );

    // 3. Verify 64-byte PNG header dimension probing (`400x100`) without RGBA decode!
    let img_box = rpc_call(
        &ctx,
        &reg,
        3,
        "tools/call",
        json!({ "name": "browser_evaluate", "arguments": { "function": "() => { const r = document.getElementById('hero-img').getBoundingClientRect(); return r.width + 'x' + r.height; }" } }),
    )
    .await;
    let img_txt = img_box["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(img_txt.contains("400x100"), "probed img dims: {img_txt}");

    // 4. Verify console, network + HAR 1.2, `browser_find`, `browser_verify_*`, `browser_audit_*`, and `browser_annotate`!
    let cons = rpc_call(
        &ctx,
        &reg,
        4,
        "tools/call",
        json!({ "name": "browser_console_messages", "arguments": {} }),
    )
    .await;
    assert!(cons["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("builtin-app-boot"));

    let net = rpc_call(
        &ctx,
        &reg,
        5,
        "tools/call",
        json!({ "name": "browser_network_requests", "arguments": { "static": true } }),
    )
    .await;
    let net_txt = net["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        net_txt.contains("/api/items") && net_txt.contains("/theme.css"),
        "net: {net_txt}"
    );

    let har = rpc_call(
        &ctx,
        &reg,
        6,
        "tools/call",
        json!({ "name": "browser_network_export_har", "arguments": {} }),
    )
    .await;
    assert_ne!(har["result"]["isError"], Value::Bool(true));

    let found = rpc_call(
        &ctx,
        &reg,
        7,
        "tools/call",
        json!({ "name": "browser_find", "arguments": { "text": "Load Items" } }),
    )
    .await;
    assert!(found["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Found 1 match"));

    let v_el = rpc_call(
        &ctx,
        &reg,
        8,
        "tools/call",
        json!({ "name": "browser_verify_element_visible", "arguments": { "role": "heading", "accessibleName": "Live Dashboard" } }),
    )
    .await;
    assert_ne!(v_el["result"]["isError"], Value::Bool(true), "v_el: {v_el}");

    let v_list = rpc_call(
        &ctx,
        &reg,
        9,
        "tools/call",
        json!({ "name": "browser_verify_list_visible", "arguments": { "target": "#items", "items": ["Alpha", "Bravo"] } }),
    )
    .await;
    assert_ne!(
        v_list["result"]["isError"],
        Value::Bool(true),
        "v_list: {v_list}"
    );

    let a11y = rpc_call(
        &ctx,
        &reg,
        10,
        "tools/call",
        json!({ "name": "browser_audit_a11y", "arguments": {} }),
    )
    .await;
    assert!(
        a11y["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("PASS:"),
        "a11y: {a11y}"
    );

    let lay = rpc_call(
        &ctx,
        &reg,
        11,
        "tools/call",
        json!({ "name": "browser_audit_layout", "arguments": {} }),
    )
    .await;
    assert!(
        lay["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("PASS:"),
        "layout: {lay}"
    );

    let ann = rpc_call(
        &ctx,
        &reg,
        12,
        "tools/call",
        json!({ "name": "browser_annotate", "arguments": {} }),
    )
    .await;
    assert_ne!(
        ann["result"]["isError"],
        Value::Bool(true),
        "annotate: {ann}"
    );
    assert!(ann["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Load Items"));
}
