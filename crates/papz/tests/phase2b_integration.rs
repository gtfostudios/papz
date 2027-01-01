//! Phase 2B integration test:
//! `browser_localstorage_*` (5), `browser_sessionstorage_*` (5),
//! `browser_storage_state`, and `browser_set_storage_state`.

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

const STORAGE_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 2B Storage</title></head>
<body><h1>Storage Sandbox</h1></body>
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
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{STORAGE_HTML}",
                    STORAGE_HTML.len()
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
async fn phase2b_webstorage_and_storage_state_roundtrip() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase2b_webstorage_and_storage_state_roundtrip: no Chromium on host");
        return;
    }
    cfg.capabilities.insert("storage".to_string());
    cfg.output_dir = tmp_dir.path().to_path_buf();

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    assert!(
        reg.list_schemas().len() >= 40,
        "expected >= 40 tools with storage capability"
    );
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let _ = call_tool(
        1,
        "browser_navigate",
        json!({ "url": base_url }),
        &ctx,
        &reg,
    )
    .await;

    // 1. localStorage CRUD.
    let _ = call_tool(
        2,
        "browser_localstorage_set",
        json!({ "key": "theme", "value": "dark" }),
        &ctx,
        &reg,
    )
    .await;
    let _ = call_tool(
        3,
        "browser_localstorage_set",
        json!({ "key": "accent", "value": "emerald" }),
        &ctx,
        &reg,
    )
    .await;
    let ls_get = call_tool(
        4,
        "browser_localstorage_get",
        json!({ "key": "theme" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ls_get["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("theme=dark"));
    let ls_list = call_tool(5, "browser_localstorage_list", json!({}), &ctx, &reg).await;
    let ls_list_txt = ls_list["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(ls_list_txt.contains("accent=emerald") && ls_list_txt.contains("theme=dark"));
    let _ = call_tool(
        6,
        "browser_localstorage_delete",
        json!({ "key": "accent" }),
        &ctx,
        &reg,
    )
    .await;
    let ls_miss = call_tool(
        7,
        "browser_localstorage_get",
        json!({ "key": "accent" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ls_miss["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("not found"));

    // 2. sessionStorage CRUD.
    let _ = call_tool(
        8,
        "browser_sessionstorage_set",
        json!({ "key": "step", "value": "2b" }),
        &ctx,
        &reg,
    )
    .await;
    let ss_get = call_tool(
        9,
        "browser_sessionstorage_get",
        json!({ "key": "step" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ss_get["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("step=2b"));
    let ss_list = call_tool(10, "browser_sessionstorage_list", json!({}), &ctx, &reg).await;
    assert!(ss_list["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("step=2b"));
    let _ = call_tool(
        11,
        "browser_sessionstorage_delete",
        json!({ "key": "step" }),
        &ctx,
        &reg,
    )
    .await;
    let _ = call_tool(12, "browser_sessionstorage_clear", json!({}), &ctx, &reg).await;
    let ss_empty = call_tool(13, "browser_sessionstorage_list", json!({}), &ctx, &reg).await;
    assert!(ss_empty["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("No sessionStorage items found"));

    // 3. storage_state save -> wipe cookies + localStorage -> set_storage_state restore!
    let _ = call_tool(
        14,
        "browser_cookie_set",
        json!({ "name": "auth", "value": "tok_2b" }),
        &ctx,
        &reg,
    )
    .await;
    let state_file = tmp_dir.path().join("state.json");
    let saved = call_tool(
        15,
        "browser_storage_state",
        json!({ "filename": state_file.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        saved["result"].get("isError").is_none(),
        "save err: {saved}"
    );
    assert!(state_file.is_file());

    // Wipe everything.
    let _ = call_tool(16, "browser_cookie_clear", json!({}), &ctx, &reg).await;
    let _ = call_tool(17, "browser_localstorage_clear", json!({}), &ctx, &reg).await;
    let empty_ls = call_tool(18, "browser_localstorage_list", json!({}), &ctx, &reg).await;
    assert!(empty_ls["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("No localStorage items found"));

    // Restore from saved state file.
    let restored = call_tool(
        19,
        "browser_set_storage_state",
        json!({ "filename": state_file.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        restored["result"].get("isError").is_none(),
        "restore err: {restored}"
    );

    let ck_back = call_tool(
        20,
        "browser_cookie_get",
        json!({ "name": "auth" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ck_back["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("auth=tok_2b"));
    let ls_back = call_tool(
        21,
        "browser_localstorage_get",
        json!({ "key": "theme" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ls_back["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("theme=dark"));

    let _ = call_tool(22, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
