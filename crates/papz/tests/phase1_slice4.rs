//! Phase 1 Slice 4 integration test:
//! `browser_type`, `browser_press_key`, `browser_fill_form`, `browser_select_option`, `browser_hover`.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const SLICE4_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Slice 4 Forms & Input</title></head>
<body style="font-family:sans-serif; padding:16px;">
  <h1>Form Sandbox</h1>
  <form id="f" onsubmit="event.preventDefault(); document.getElementById('out').textContent = 'submitted:' + document.getElementById('user').value + '|' + document.getElementById('role').value + '|' + document.getElementById('agree').checked + '|' + document.getElementById('vol').value;">
    <label for="user">Username</label>
    <input id="user" type="text" />

    <label for="slow">Slow Box</label>
    <input id="slow" type="text" />

    <label for="role">Role</label>
    <select id="role">
      <option value="viewer">Viewer</option>
      <option value="admin">Administrator</option>
      <option value="editor">Editor</option>
    </select>

    <label><input id="agree" type="checkbox" /> Accept terms</label>

    <label for="vol">Volume</label>
    <input id="vol" type="range" min="0" max="100" value="10" />

    <button type="submit">Submit</button>
  </form>
  <button id="tip-btn" onmouseenter="document.getElementById('tip').textContent='hovered-ok'">Hover Target</button>
  <div id="tip">no-hover</div>
  <div id="keylog">keys=</div>
  <div id="out">pending</div>
  <script>
    let keys = [];
    document.getElementById('slow').addEventListener('keydown', (e) => {
      keys.push(e.key);
      document.getElementById('keylog').textContent = 'keys=' + keys.join(',');
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') document.getElementById('tip').textContent = 'escaped';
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SLICE4_HTML}",
                    SLICE4_HTML.len()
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

fn find_ref(yaml: &str, role: &str, label: &str) -> String {
    let pat = format!(
        r#"{} "{}"[^\n]*\[ref=(e\d+)\]"#,
        regex::escape(role),
        regex::escape(label)
    );
    let re = Regex::new(&pat).expect("valid regex");
    re.captures(yaml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("missing ref for {role} '{label}' in:\n{yaml}"))
}

#[tokio::test]
async fn slice4_forms_keyboard_select_and_hover_end_to_end() {
    let cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP slice4_forms_keyboard_select_and_hover_end_to_end: no Chromium on host");
        return;
    }

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let nav = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;
    let snap = nav["result"]["content"][0]["text"].as_str().unwrap_or("");

    let user_ref = find_ref(snap, "textbox", "Username");
    let slow_ref = find_ref(snap, "textbox", "Slow Box");
    let role_ref = find_ref(snap, "combobox", "Role");
    let agree_ref = find_ref(snap, "checkbox", "Accept terms");
    let vol_ref = find_ref(snap, "slider", "Volume");
    let hover_ref = find_ref(snap, "button", "Hover Target");

    // 1. browser_fill_form across textbox, combobox (by label!), checkbox, and slider.
    let filled = call_tool(
        2,
        "browser_fill_form",
        json!({
            "fields": [
                { "name": "Username", "type": "textbox", "ref": user_ref, "value": "ian" },
                { "name": "Role", "type": "combobox", "ref": role_ref, "value": "Administrator" },
                { "name": "Accept terms", "type": "checkbox", "ref": agree_ref, "value": "true" },
                { "name": "Volume", "type": "slider", "ref": vol_ref, "value": "75" }
            ]
        }),
        &ctx,
        &reg,
    )
    .await;
    let filled_text = filled["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        filled["result"].get("isError").is_none(),
        "fill err: {filled}"
    );
    assert!(
        filled_text.contains("checkbox \"Accept terms\" [checked]"),
        "got: {filled_text}"
    );

    // 2. browser_select_option by option value ("editor").
    let role_ref2 = find_ref(filled_text, "combobox", "Role");
    let sel = call_tool(
        3,
        "browser_select_option",
        json!({ "ref": role_ref2, "values": ["editor"] }),
        &ctx,
        &reg,
    )
    .await;
    assert!(sel["result"].get("isError").is_none(), "select err: {sel}");

    // 3. browser_type with slowly=true fires individual keydown events + submit=true submits form!
    let slow_ref2 = find_ref(
        sel["result"]["content"][0]["text"].as_str().unwrap_or(""),
        "textbox",
        "Slow Box",
    );
    let typed = call_tool(
        4,
        "browser_type",
        json!({ "ref": slow_ref2, "text": "abc", "slowly": true, "submit": true }),
        &ctx,
        &reg,
    )
    .await;
    let typed_text = typed["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        typed_text.contains("keys=a,b,c,Enter"),
        "expected keydown events: {typed_text}"
    );
    assert!(
        typed_text.contains("submitted:ian|editor|true|75"),
        "expected full form submission: {typed_text}"
    );

    // 4. browser_hover triggers onmouseenter.
    let _ = slow_ref;
    let _ = hover_ref;
    let hover_ref2 = find_ref(typed_text, "button", "Hover Target");
    let hov = call_tool(5, "browser_hover", json!({ "ref": hover_ref2 }), &ctx, &reg).await;
    assert!(hov["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("hovered-ok"));

    // 5. browser_press_key("Escape") triggers document keydown listener.
    let esc = call_tool(
        6,
        "browser_press_key",
        json!({ "key": "Escape" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(esc["result"].get("isError").is_none());
    let snap2 = call_tool(7, "browser_snapshot", json!({}), &ctx, &reg).await;
    assert!(snap2["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("escaped"));

    let _ = call_tool(8, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
