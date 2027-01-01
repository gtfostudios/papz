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

#[tokio::test]
async fn builtin_engine_multi_route_spa_pushstate_popstate_forms_fsst_storage_and_cp1252() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let req_body = req.split("\r\n\r\n").nth(1).unwrap_or("");

                if path == "/legacy-cp1252" {
                    // Raw Windows-1252 bytes: 0x80 = '€', 0xE9 = 'é'
                    let raw: &[u8] = b"<!doctype html><html><head><title>Caf\xE9 \x8099</title></head><body><h1>Caf\xE9 \x8099</h1></body></html>";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        raw.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(raw).await;
                    return;
                }

                if path == "/api/echo-form" && method == "POST" {
                    let reply = format!(r#"{{"received":"{req_body}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                if path.starts_with("/classic-result") {
                    let html = format!(
                        "<!doctype html><html><head><title>Classic Post</title></head><body><h1>Posted:{req_body}</h1></body></html>"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }

                let spa_html = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>SPA Router</title></head>
<body>
  <main>
    <h1 id="view-title">Home View</h1>
    <p id="route-meta">/</p>
    <p id="form-echo">none</p>
    <p id="custom-ev">waiting</p>
    <button id="nav-settings">Settings</button>
    <button id="nav-billing">Billing</button>
    <form id="spa-form" action="/api/echo-form" method="post">
      <label for="plan-in">Plan</label>
      <input id="plan-in" name="plan" value="enterprise" />
      <input type="checkbox" name="annual" value="true" checked />
      <button id="spa-submit" type="submit">Save Plan</button>
    </form>
    <form id="classic-form" action="/classic-result" method="post">
      <input name="ticket" value="T-900" />
      <button id="classic-submit" type="submit">Send Classic</button>
    </form>
  </main>
  <script>
    const renderRoute = (state) => {
      const u = new URL(window.location.href);
      const tab = u.searchParams.get('tab') || 'overview';
      document.getElementById('route-meta').textContent = u.pathname + '|tab=' + tab + '|state=' + (state && state.section || 'root');
      if (u.pathname === '/settings') document.getElementById('view-title').textContent = 'Settings View';
      else if (u.pathname === '/billing') document.getElementById('view-title').textContent = 'Billing View';
      else document.getElementById('view-title').textContent = 'Home View';
    };
    window.addEventListener('popstate', (ev) => renderRoute(ev.state));
    window.addEventListener('spa:notify', (ev) => {
      document.getElementById('custom-ev').textContent = 'custom:' + ev.detail.msg;
    });
    document.getElementById('nav-settings').addEventListener('click', () => {
      history.pushState({ section: 'sec-settings' }, '', '/settings?tab=security');
      renderRoute(history.state);
      window.dispatchEvent(new CustomEvent('spa:notify', { detail: { msg: 'entered-settings' } }));
    });
    document.getElementById('nav-billing').addEventListener('click', () => {
      history.pushState({ section: 'sec-billing' }, '', '/billing?tab=invoices');
      renderRoute(history.state);
    });
    document.getElementById('spa-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      fd.append('origin_path', window.location.pathname);
      const resp = await fetch('/api/echo-form', { method: 'POST', body: fd });
      const data = await resp.json();
      document.getElementById('form-echo').textContent = data.received;
      localStorage.setItem('persisted_plan', fd.get('plan'));
      sessionStorage.setItem('ephemeral_tab_note', 'tab-1-only');
    });
  </script>
</body>
</html>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{spa_html}",
                    spa_html.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let out_dir = tempfile::tempdir().expect("tempdir");
    let fsst_path = out_dir.path().join("ls_cache.fsst");
    let out_dir_toml = out_dir.path().to_string_lossy().replace('\\', "/");
    let fsst_toml = fsst_path.to_string_lossy().replace('\\', "/");

    let mut toml_file = tempfile::NamedTempFile::new().expect("toml");
    writeln!(
        toml_file,
        r#"
mode = "classic"
capabilities = ["storage", "testing"]
output_dir = "{out_dir_toml}"

[browser]
engine = "builtin"

[builtin]
storage_snapshot_path = "{fsst_toml}"
"#
    )
    .expect("write toml");

    let cli = CliArgs::parse_from(["papz", "--config", toml_file.path().to_str().expect("path")]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("resolve toml");
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate to SPA root (`/`), click `#nav-settings` -> `pushState('/settings?tab=security')` + `CustomEvent`, then `#nav-billing` -> `pushState('/billing?tab=invoices')`!
    let base = format!("http://127.0.0.1:{port}/");
    let _ = rpc_call(
        &ctx,
        &reg,
        1,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": base } }),
    )
    .await;

    let c1 = rpc_call(
        &ctx,
        &reg,
        2,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#nav-settings" } }),
    )
    .await;
    let c1_txt = c1["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(c1_txt.contains("Settings View"), "c1: {c1_txt}");
    assert!(c1_txt.contains("/settings|tab=security|state=sec-settings"));
    assert!(c1_txt.contains("custom:entered-settings"));

    let c2 = rpc_call(
        &ctx,
        &reg,
        3,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#nav-billing" } }),
    )
    .await;
    let c2_txt = c2["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(c2_txt.contains("Billing View"), "c2: {c2_txt}");
    assert!(c2_txt.contains("/billing|tab=invoices|state=sec-billing"));

    // 2. `browser_navigate_back` fires in-document `popstate` (`0` page reload!) back to `/settings`!
    let back = rpc_call(
        &ctx,
        &reg,
        4,
        "tools/call",
        json!({ "name": "browser_navigate_back", "arguments": {} }),
    )
    .await;
    let back_txt = back["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(back_txt.contains("Settings View"), "back: {back_txt}");
    assert!(back_txt.contains("/settings|tab=security|state=sec-settings"));

    // 3. Submit intercepted SPA `<form>` (`new FormData(ev.target)` + `fetch()` + `FsstDiskCacheBackend` `localStorage` vs per-tab `sessionStorage`)!
    let sub_spa = rpc_call(
        &ctx,
        &reg,
        5,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#spa-submit" } }),
    )
    .await;
    let sub_txt = sub_spa["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        sub_txt.contains("plan=enterprise&annual=true&origin_path=%2Fsettings"),
        "spa form echo: {sub_txt}"
    );
    assert!(
        fsst_path.exists(),
        "FsstDiskCacheBackend snapshot must exist"
    );

    // Open second tab to same origin: `localStorage` persists across tabs, `sessionStorage` is isolated!
    let _ = rpc_call(
        &ctx,
        &reg,
        6,
        "tools/call",
        json!({ "name": "browser_tabs", "arguments": { "action": "new" } }),
    )
    .await;
    let _ = rpc_call(
        &ctx,
        &reg,
        7,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": format!("http://127.0.0.1:{port}/") } }),
    )
    .await;
    let storage_check = rpc_call(
        &ctx,
        &reg,
        8,
        "tools/call",
        json!({ "name": "browser_evaluate", "arguments": { "function": "() => localStorage.getItem('persisted_plan') + '|' + String(sessionStorage.getItem('ephemeral_tab_note'))" } }),
    )
    .await;
    assert!(
        storage_check["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("enterprise|null"),
        "storage isolation: {storage_check}"
    );

    // 4. Native non-prevented HTML `<form method="post">` submission!
    let classic_sub = rpc_call(
        &ctx,
        &reg,
        9,
        "tools/call",
        json!({ "name": "browser_click", "arguments": { "target": "#classic-submit" } }),
    )
    .await;
    assert!(
        classic_sub["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("Posted:ticket=T-900"),
        "classic post: {classic_sub}"
    );

    // 5. Legacy `charset=iso-8859-1` / `windows-1252` fallback (`Café €99`)!
    let cp1252_nav = rpc_call(
        &ctx,
        &reg,
        10,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": format!("http://127.0.0.1:{port}/legacy-cp1252") } }),
    )
    .await;
    assert!(
        cp1252_nav["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("Café €99"),
        "cp1252: {cp1252_nav}"
    );
}

#[tokio::test]
async fn builtin_engine_visual_regression_baseline_ssim_heatmap_and_html_report() {
    use papz::qa::{run_qa_command, QaCommand, VisualRegressionArgs};
    use std::sync::atomic::{AtomicBool, Ordering};

    let mutated = Arc::new(AtomicBool::new(false));
    let mutated_srv = Arc::clone(&mutated);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let m_flag = Arc::clone(&mutated_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let hero_bg = if m_flag.load(Ordering::Relaxed) {
                    "#dc2626"
                } else {
                    "#0f172a"
                };
                let html = format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Visual Suite</title>\
                    <style>body{{margin:0;padding:16px;background:#ffffff;color:#111111}}\
                    .hero{{width:280px;height:180px;background:{hero_bg};color:#ffffff;padding:16px}}</style></head>\
                    <body><main><div class=\"hero\"><h1>Visual Baseline</h1></div></main></body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let out_dir = tempfile::tempdir().expect("tempdir");
    let base_url = format!("http://127.0.0.1:{port}");
    let cli = CliArgs::parse_from(["papz", "--browser", "builtin"]);
    let base_cfg = ResolvedConfig::from_cli(&cli).expect("cfg");

    // 1. Capture baseline snapshots (`--update-baseline`).
    let code_base = run_qa_command(
        QaCommand::VisualRegression(VisualRegressionArgs {
            routes: vec!["/".to_string()],
            base_url: Some(base_url.clone()),
            out_dir: Some(out_dir.path().to_path_buf()),
            baseline_dir: None,
            update_baseline: true,
            sheet: false,
            ssim_threshold: 0.99,
            concurrency: 3,
            no_auth: true,
            root: Some(out_dir.path().to_path_buf()),
            qa_config: None,
            top: None,
        }),
        base_cfg.clone(),
    )
    .await
    .expect("baseline run");
    assert_eq!(code_base, 0);
    assert!(out_dir.path().join("baseline/root_desktop.png").exists());

    // 2. Identical page passes `8x8` SSIM >= 0.99 and emits HTML report.
    let code_same = run_qa_command(
        QaCommand::VisualRegression(VisualRegressionArgs {
            routes: vec!["/".to_string()],
            base_url: Some(base_url.clone()),
            out_dir: Some(out_dir.path().to_path_buf()),
            baseline_dir: None,
            update_baseline: false,
            sheet: false,
            ssim_threshold: 0.99,
            concurrency: 3,
            no_auth: true,
            root: Some(out_dir.path().to_path_buf()),
            qa_config: None,
            top: None,
        }),
        base_cfg.clone(),
    )
    .await
    .expect("same run");
    assert_eq!(code_same, 0);
    assert!(out_dir.path().join("root_desktop_diff.png").exists());
    assert!(out_dir
        .path()
        .join("visual-regression-report.html")
        .exists());

    // 3. Mutate hero background color -> detected as visual regression (`exit code 1`) with SSIM heatmap!
    mutated.store(true, Ordering::Relaxed);
    let code_diff = run_qa_command(
        QaCommand::VisualRegression(VisualRegressionArgs {
            routes: vec!["/".to_string()],
            base_url: Some(base_url),
            out_dir: Some(out_dir.path().to_path_buf()),
            baseline_dir: None,
            update_baseline: false,
            sheet: true,
            ssim_threshold: 0.999,
            concurrency: 3,
            no_auth: true,
            root: Some(out_dir.path().to_path_buf()),
            qa_config: None,
            top: None,
        }),
        base_cfg,
    )
    .await
    .expect("diff run");
    assert_eq!(code_diff, 1);
    let html_report = std::fs::read_to_string(out_dir.path().join("visual-regression-report.html"))
        .expect("html");
    assert!(html_report.contains("DIFF"));
    assert!(html_report.contains("root_mobile_diff.png"));
    let overview_sheet =
        std::fs::read(out_dir.path().join("visual_sheet.png")).expect("visual_sheet.png");
    let (ow, oh, _) = papz_paint::decode_png_rgba(&overview_sheet).expect("decode visual_sheet");
    assert!(ow > 0 && oh > 0);
    let diff_strip =
        std::fs::read(out_dir.path().join("root_desktop_sheet.png")).expect("root_desktop_sheet");
    let (sw, sh, _) = papz_paint::decode_png_rgba(&diff_strip).expect("decode diff strip");
    assert!(sw > sh, "3-up horizontal strip should be wider than tall");
}

#[tokio::test]
async fn builtin_cli_ai_mode_doctor_a11y_responsive_and_errors() {
    use std::process::Command;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let bin = env!("CARGO_BIN_EXE_papz");

    // 1. `papz doctor --no-launch --ai` defaults to `builtin` even without `--browser builtin`
    let doc_out = Command::new(bin)
        .env_remove("PAPZ_BROWSER")
        .args(["doctor", "--no-launch", "--ai"])
        .output()
        .expect("spawn papz doctor --ai");
    assert!(
        doc_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8(doc_out.stdout).expect("utf8");
    assert!(doc_stdout.starts_with("@papz cmd=doctor ok=true "));
    assert!(
        doc_stdout.contains("engine=builtin "),
        "expected default engine=builtin, got: {doc_stdout}"
    );
    assert!(doc_stdout.contains("#engines[5/5]\tengine\tstatus\tversion\tpath\n"));
    assert!(!doc_stdout.contains('\x1b'));

    // 2. `--ai --json` conflict emits single-line `!err papz:` on stderr
    let conflict = Command::new(bin)
        .args(["doctor", "--no-launch", "--ai", "--json"])
        .output()
        .expect("spawn papz conflict");
    assert!(!conflict.status.success());
    let conflict_err = String::from_utf8(conflict.stderr).expect("utf8");
    assert_eq!(conflict_err.lines().count(), 1);
    assert!(conflict_err.starts_with("!err papz: --ai and --json cannot be combined"));

    // 3. Spin up tiny local HTTP server with 2 WCAG issues for `a11y --ai --top 1` & `responsive-audit --ai`
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let html = concat!(
        "<!doctype html><html><head><title>AI Audit</title></head><body>",
        "<main><h1>Audit Page</h1>",
        "<button></button><img src=\"/pic.png\">",
        "</main></body></html>"
    );
    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let base_url = format!("http://127.0.0.1:{port}");
    let base_url_a11y = base_url.clone();
    let a11y_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "--browser",
                "builtin",
                "--no-sandbox",
                "a11y",
                "--no-auth",
                "--ai",
                "--top",
                "1",
                "--base-url",
                &base_url_a11y,
                "/",
            ])
            .output()
            .expect("spawn papz a11y --ai")
    })
    .await
    .expect("join a11y");
    assert_eq!(a11y_out.status.code(), Some(1));
    let a11y_stdout = String::from_utf8(a11y_out.stdout).expect("utf8");
    assert!(a11y_stdout.starts_with("@papz cmd=a11y status=warn routes=1 "));
    assert!(a11y_stdout.contains("#routes[1/1]\troute\tstatus\tissues\n"));
    assert!(a11y_stdout.contains("#issues[1/2]\troute\tkind\telement\tmessage\n"));
    assert!(a11y_stdout.contains("> omitted=1 next=\"papz a11y --ai --top 2\"\n"));
    assert!(!a11y_stdout.contains('\x1b'));

    let resp_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "--browser",
                "builtin",
                "--no-sandbox",
                "responsive-audit",
                "--ai",
                "--viewports",
                "phone",
                "--base-url",
                &base_url,
                "/",
            ])
            .output()
            .expect("spawn papz responsive-audit --ai")
    })
    .await
    .expect("join responsive");
    let resp_stdout = String::from_utf8(resp_out.stdout).expect("utf8");
    assert!(resp_stdout.starts_with("@papz cmd=responsive-audit "));
    assert!(resp_stdout.contains("#checks[1/1]\tengine\troute\tviewport\tsize_px\toverflow_px\tchrome%\terrors\twarnings\tstatus\tdetail\n"));
    assert!(!resp_stdout.contains('\x1b'));

    server.abort();
}
