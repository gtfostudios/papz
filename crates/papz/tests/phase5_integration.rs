//! Phase 5 integration test:
//! 6 `vision` coordinate mouse tools + 5 `testing` verification/locator tools (67 total tools).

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

const PHASE5_HTML: &str = r##"<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Phase 5 Vision & Testing</title>
<style>
  body { margin: 0; padding: 0; font-family: sans-serif; height: 2600px; }
  #pad {
    position: fixed; left: 20px; top: 20px; width: 220px; height: 120px;
    background: #eef; border: 1px solid #88a;
  }
  #click-btn {
    position: fixed; left: 260px; top: 20px; width: 140px; height: 40px;
  }
  #content { margin-top: 160px; padding: 16px; }
</style>
</head>
<body>
  <div id="pad">Canvas Pad</div>
  <button id="click-btn" data-testid="xy-btn">Click XY</button>
  <main id="content">
    <h1>Phase 5 Verification</h1>
    <p id="status-text">Ready for assertions</p>
    <p style="display:none">Hidden Ghost Text</p>

    <ul id="fruits">
      <li>Apple</li>
      <li>Banana</li>
      <li>Cherry</li>
    </ul>

    <label for="email-input">Email Address</label>
    <input id="email-input" type="text" value="alice@example.com">

    <label><input id="agree-box" type="checkbox" checked> Agree Terms</label>

    <select id="tier-select" aria-label="Plan Tier">
      <option value="free">Free</option>
      <option value="pro" selected>Pro</option>
    </select>

    <button id="save-btn">Save Changes</button>
  </main>
  <script>
    window.__events = [];
    const pad = document.getElementById('pad');
    pad.addEventListener('mousemove', e => {
      window.__lastMove = { x: Math.round(e.clientX), y: Math.round(e.clientY) };
    });
    pad.addEventListener('mousedown', e => {
      window.__events.push('down:' + e.button + ':' + Math.round(e.clientX) + ',' + Math.round(e.clientY));
    });
    pad.addEventListener('mouseup', e => {
      window.__events.push('up:' + e.button + ':' + Math.round(e.clientX) + ',' + Math.round(e.clientY));
    });
    window.__xyClicks = 0;
    document.getElementById('click-btn').addEventListener('click', () => {
      window.__xyClicks++;
      document.getElementById('status-text').textContent = 'Clicked XY ' + window.__xyClicks;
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PHASE5_HTML}",
                    PHASE5_HTML.len()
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
async fn phase5_vision_mouse_and_testing_assertions_end_to_end() {
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!(
            "SKIP phase5_vision_mouse_and_testing_assertions_end_to_end: no Chromium on host"
        );
        return;
    }
    for cap in ["storage", "config", "pdf", "network", "vision", "testing"] {
        cfg.capabilities.insert(cap.to_string());
    }

    let reg = ToolRegistry::for_config(&cfg);
    assert!(
        reg.list_schemas().len() >= 67,
        "Expected >=67 Phase 0–5 tools registered"
    );

    let (base_url, server) = spawn_fixture().await;
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate and capture initial snapshot so refs exist.
    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&nav), "navigate failed: {nav}");

    // 2. Test vision: browser_mouse_move_xy + browser_mouse_down + browser_mouse_up.
    let mv = call_tool(
        2,
        "browser_mouse_move_xy",
        json!({ "x": 60, "y": 50 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&mv), "move_xy failed: {mv}");
    let down = call_tool(
        3,
        "browser_mouse_down",
        json!({ "button": "left" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&down), "mouse_down failed: {down}");
    let up = call_tool(
        4,
        "browser_mouse_up",
        json!({ "button": "left" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&up), "mouse_up failed: {up}");

    // 3. Test vision: browser_mouse_drag_xy across the pad.
    let drag = call_tool(
        5,
        "browser_mouse_drag_xy",
        json!({ "startX": 40, "startY": 40, "endX": 180, "endY": 90 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&drag), "drag_xy failed: {drag}");

    // 4. Test vision: browser_mouse_click_xy with clickCount=2 & delay=15 on #click-btn (center 330, 40).
    let click = call_tool(
        6,
        "browser_mouse_click_xy",
        json!({ "x": 330, "y": 40, "button": "left", "clickCount": 2, "delay": 15 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&click), "click_xy failed: {click}");

    // 5. Test vision: browser_mouse_wheel scrolls the tall document.
    let wheel = call_tool(
        7,
        "browser_mouse_wheel",
        json!({ "deltaX": 0, "deltaY": 400 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_error(&wheel), "mouse_wheel failed: {wheel}");

    let ev_check = call_tool(
        8,
        "browser_evaluate",
        json!({ "function": "() => ({ clicks: window.__xyClicks, events: window.__events, scrollY: Math.round(window.scrollY), lastMove: window.__lastMove })" }),
        &ctx,
        &reg,
    )
    .await;
    let ev_txt = first_text(&ev_check);
    assert!(
        ev_txt.contains("\"clicks\": 2"),
        "expected 2 XY clicks: {ev_txt}"
    );
    assert!(
        ev_txt.contains("down:0:60,50") && ev_txt.contains("up:0:60,50"),
        "expected down/up at (60,50): {ev_txt}"
    );
    assert!(
        ev_txt.contains("down:0:40,40") && ev_txt.contains("up:0:180,90"),
        "expected drag from (40,40) to (180,90): {ev_txt}"
    );
    let scroll_y_check = call_tool(
        9,
        "browser_evaluate",
        json!({ "function": "() => window.scrollY > 0" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        first_text(&scroll_y_check).contains("true"),
        "expected window.scrollY > 0 after mouse_wheel: {scroll_y_check}"
    );

    // 6. Test testing: browser_verify_element_visible (pass + fail).
    let ve_ok = call_tool(
        10,
        "browser_verify_element_visible",
        json!({ "role": "button", "accessibleName": "Save Changes" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&ve_ok) && first_text(&ve_ok).contains("Done"),
        "verify_element pass failed: {ve_ok}"
    );

    let ve_miss = call_tool(
        11,
        "browser_verify_element_visible",
        json!({ "role": "button", "accessibleName": "Nonexistent Button" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        is_error(&ve_miss),
        "verify_element miss should be isError=true: {ve_miss}"
    );

    // 7. Test testing: browser_verify_text_visible (pass + hidden text fail).
    let vt_ok = call_tool(
        12,
        "browser_verify_text_visible",
        json!({ "text": "Clicked XY 2" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&vt_ok) && first_text(&vt_ok).contains("Done"),
        "verify_text pass failed: {vt_ok}"
    );

    let vt_hidden = call_tool(
        13,
        "browser_verify_text_visible",
        json!({ "text": "Hidden Ghost Text" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        is_error(&vt_hidden),
        "hidden text must fail verify_text: {vt_hidden}"
    );

    // 8. Test testing: browser_verify_list_visible (pass + missing item fail).
    let vl_ok = call_tool(
        14,
        "browser_verify_list_visible",
        json!({ "element": "Fruits list", "target": "#fruits", "items": ["Apple", "Cherry"] }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&vl_ok) && first_text(&vl_ok).contains("Done"),
        "verify_list pass failed: {vl_ok}"
    );

    let vl_miss = call_tool(
        15,
        "browser_verify_list_visible",
        json!({ "element": "Fruits list", "target": "#fruits", "items": ["Apple", "Dragonfruit"] }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        is_error(&vl_miss) && first_text(&vl_miss).contains("Dragonfruit"),
        "verify_list missing item should fail: {vl_miss}"
    );

    // 9. Test testing: browser_verify_value (textbox, checkbox, combobox, and mismatch).
    let vv_tb = call_tool(
        16,
        "browser_verify_value",
        json!({ "type": "textbox", "element": "Email", "target": "#email-input", "value": "alice@example.com" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&vv_tb) && first_text(&vv_tb).contains("Done"),
        "verify_value textbox failed: {vv_tb}"
    );

    let vv_cb = call_tool(
        17,
        "browser_verify_value",
        json!({ "type": "checkbox", "element": "Agree", "target": "#agree-box", "value": "true" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&vv_cb) && first_text(&vv_cb).contains("Done"),
        "verify_value checkbox failed: {vv_cb}"
    );

    let vv_sel = call_tool(
        18,
        "browser_verify_value",
        json!({ "type": "combobox", "element": "Plan Tier", "target": "#tier-select", "value": "pro" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&vv_sel) && first_text(&vv_sel).contains("Done"),
        "verify_value combobox failed: {vv_sel}"
    );

    let vv_bad = call_tool(
        19,
        "browser_verify_value",
        json!({ "type": "textbox", "element": "Email", "target": "#email-input", "value": "wrong@example.com" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        is_error(&vv_bad) && first_text(&vv_bad).contains("but got \"alice@example.com\""),
        "verify_value mismatch should error: {vv_bad}"
    );

    // 10. Test testing: browser_generate_locator (testId + role/name).
    let loc_tid = call_tool(
        20,
        "browser_generate_locator",
        json!({ "element": "Click XY button", "target": "#click-btn" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&loc_tid) && first_text(&loc_tid).contains("getByTestId('xy-btn')"),
        "expected getByTestId('xy-btn'): {loc_tid}"
    );

    let loc_role = call_tool(
        21,
        "browser_generate_locator",
        json!({ "element": "Save button", "target": "#save-btn" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_error(&loc_role)
            && first_text(&loc_role).contains("getByRole('button', { name: 'Save Changes' })"),
        "expected getByRole for save-btn: {loc_role}"
    );

    // 11. Clean shutdown.
    let _ = call_tool(22, "browser_close", json!({}), &ctx, &reg).await;
    server.abort();
}
