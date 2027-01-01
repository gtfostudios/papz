//! Phase 1 Slice 5 integration test:
//! `browser_wait_for`, `browser_handle_dialog`, and `browser_cookie_{set,list,get,delete,clear}`.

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

const SLICE5_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Slice 5 Wait, Dialog & Cookies</title></head>
<body>
  <h1>Slice 5 Fixture</h1>
  <div id="banner">Loading...</div>
  <div id="dlg-result">no-dialog</div>
  <button id="prompt-btn" onclick="const v = prompt('Enter code:', 'default'); document.getElementById('dlg-result').textContent = 'prompt=' + v;">Ask Prompt</button>
  <button id="confirm-btn" onclick="const ok = confirm('Continue?'); document.getElementById('dlg-result').textContent = 'confirm=' + ok;">Ask Confirm</button>
  <script>
    setTimeout(() => {
      document.getElementById('banner').textContent = 'Ready Now!';
    }, 220);
  </script>
</body>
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
                let cookie_hdr = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    .unwrap_or("");

                let (ctype, body) = if path == "/whoami" {
                    ("text/plain", format!("echo:{cookie_hdr}"))
                } else {
                    ("text/html; charset=utf-8", SLICE5_HTML.to_string())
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

fn find_btn_ref(yaml: &str, label: &str) -> String {
    let pat = format!(r#"button "{}"[^\n]*\[ref=(e\d+)\]"#, regex::escape(label));
    let re = Regex::new(&pat).expect("regex");
    re.captures(yaml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| panic!("missing button '{label}' in:\n{yaml}"))
}

#[tokio::test]
async fn slice5_wait_dialogs_and_cookies_end_to_end() {
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP slice5_wait_dialogs_and_cookies_end_to_end: no Chromium on host");
        return;
    }
    cfg.capabilities.insert("storage".to_string());

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Navigate -> "Loading..." disappears and "Ready Now!" appears after 220ms.
    let _ = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;

    let w1 = call_tool(
        2,
        "browser_wait_for",
        json!({ "text": "Ready Now!", "time": 3 }),
        &ctx,
        &reg,
    )
    .await;
    let w1_text = w1["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(w1["result"].get("isError").is_none(), "wait err: {w1}");
    assert!(w1_text.contains("Ready Now!"), "got: {w1_text}");

    let w2 = call_tool(
        3,
        "browser_wait_for",
        json!({ "textGone": "Loading...", "time": 2 }),
        &ctx,
        &reg,
    )
    .await;
    assert!(w2["result"].get("isError").is_none(), "textGone err: {w2}");

    // 2. Click prompt button -> returns immediately with ### Modal state -> accept with promptText.
    let prompt_ref = find_btn_ref(w1_text, "Ask Prompt");
    let clk_prompt = call_tool(4, "browser_click", json!({ "ref": prompt_ref }), &ctx, &reg).await;
    let cp_text = clk_prompt["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        cp_text.contains("### Modal state"),
        "expected modal state: {cp_text}"
    );
    assert!(cp_text.contains("Enter code:"), "got: {cp_text}");

    let handled = call_tool(
        5,
        "browser_handle_dialog",
        json!({ "accept": true, "promptText": "GTFO-99" }),
        &ctx,
        &reg,
    )
    .await;
    let h_text = handled["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        h_text.contains("prompt=GTFO-99"),
        "expected prompt text in DOM: {h_text}"
    );

    // 3. Click confirm button -> dismiss (accept=false) -> DOM sees confirm=false.
    let confirm_ref = find_btn_ref(h_text, "Ask Confirm");
    let clk_confirm = call_tool(
        6,
        "browser_click",
        json!({ "ref": confirm_ref }),
        &ctx,
        &reg,
    )
    .await;
    assert!(clk_confirm["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("Continue?"));

    let dismissed = call_tool(
        7,
        "browser_handle_dialog",
        json!({ "accept": false }),
        &ctx,
        &reg,
    )
    .await;
    assert!(dismissed["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("confirm=false"));

    // 4. Cookies: set (inferred domain + httpOnly), list, get, verify sent on HTTP request, delete, clear.
    let c_set = call_tool(
        8,
        "browser_cookie_set",
        json!({ "name": "PHPSESSID", "value": "sess_abc123", "httpOnly": true, "sameSite": "Lax" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        c_set["result"].get("isError").is_none(),
        "cookie set err: {c_set}"
    );

    let c_get = call_tool(
        9,
        "browser_cookie_get",
        json!({ "name": "PHPSESSID" }),
        &ctx,
        &reg,
    )
    .await;
    let get_txt = c_get["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(get_txt.contains("PHPSESSID=sess_abc123"), "got: {get_txt}");
    assert!(get_txt.contains("httpOnly: true"), "got: {get_txt}");

    let whoami = call_tool(
        10,
        "browser_navigate",
        json!({ "url": format!("{base_url}/whoami") }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        whoami["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("PHPSESSID=sess_abc123"),
        "cookie must be sent on subsequent navigation"
    );

    let c_list = call_tool(11, "browser_cookie_list", json!({}), &ctx, &reg).await;
    assert!(c_list["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("PHPSESSID=sess_abc123"));

    let _ = call_tool(
        12,
        "browser_cookie_delete",
        json!({ "name": "PHPSESSID" }),
        &ctx,
        &reg,
    )
    .await;
    let c_list_empty = call_tool(13, "browser_cookie_list", json!({}), &ctx, &reg).await;
    assert!(c_list_empty["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("No cookies found"));

    let _ = call_tool(
        14,
        "browser_cookie_set",
        json!({ "name": "k1", "value": "v1" }),
        &ctx,
        &reg,
    )
    .await;
    let _ = call_tool(15, "browser_cookie_clear", json!({}), &ctx, &reg).await;
    let c_cleared = call_tool(16, "browser_cookie_list", json!({}), &ctx, &reg).await;
    assert!(c_cleared["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("No cookies found"));

    let _ = call_tool(17, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
