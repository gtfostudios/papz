//! Phase 4 integration test:
//! `browser_pdf_save`, `browser_network_state_set`, `browser_route`, `browser_route_list`, `browser_unroute`.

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

const PHASE4_HTML: &str = r##"<!doctype html>
<html>
<head><meta charset="utf-8"><title>Phase 4 PDF & Routing</title></head>
<body><h1>Phase 4 Printable & Routable</h1></body>
</html>"##;

async fn spawn_fixture() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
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
                    "/api/live" => ("application/json", r#"{"source":"real-server"}"#),
                    "/api/block" => ("application/json", r#"{"source":"unblocked"}"#),
                    _ => ("text/html; charset=utf-8", PHASE4_HTML),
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
async fn phase4_pdf_routing_and_offline_end_to_end() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP phase4_pdf_routing_and_offline_end_to_end: no Chromium on host");
        return;
    }
    cfg.capabilities.insert("storage".to_string());
    cfg.capabilities.insert("config".to_string());
    cfg.capabilities.insert("pdf".to_string());
    cfg.capabilities.insert("network".to_string());
    cfg.output_dir = tmp_dir.path().to_path_buf();

    let (base_url, srv) = spawn_fixture().await;
    let reg = ToolRegistry::for_config(&cfg);
    assert!(
        reg.list_schemas().len() >= 56,
        "Expected >=56 tools with core+storage+config+pdf+network capabilities"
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

    // 1. browser_pdf_save -> writes valid %PDF- file.
    let pdf_path = tmp_dir.path().join("page.pdf");
    let pdf = call_tool(
        2,
        "browser_pdf_save",
        json!({ "filename": pdf_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(pdf["result"].get("isError").is_none(), "pdf err: {pdf}");
    let pdf_bytes = std::fs::read(&pdf_path).expect("read pdf");
    assert!(pdf_bytes.starts_with(b"%PDF-"), "expected %PDF- header");

    // 2. browser_route: mock /api/live with status 201 + custom body, and abort /api/block.
    let r1 = call_tool(
        3,
        "browser_route",
        json!({
            "pattern": "**/api/live",
            "status": 201,
            "contentType": "application/json",
            "allowOrigin": "*",
            "body": "{\"source\":\"mocked-rust\"}"
        }),
        &ctx,
        &reg,
    )
    .await;
    assert!(r1["result"].get("isError").is_none(), "route1 err: {r1}");

    let r2 = call_tool(
        4,
        "browser_route",
        json!({
            "pattern": "**/api/block",
            "abort": "blockedbyclient"
        }),
        &ctx,
        &reg,
    )
    .await;
    assert!(r2["result"].get("isError").is_none(), "route2 err: {r2}");

    let ev_mock = call_tool(
        5,
        "browser_evaluate",
        json!({ "function": "async () => { const r = await fetch('/api/live'); return { status: r.status, acao: r.headers.get('access-control-allow-origin'), body: await r.json() }; }" }),
        &ctx,
        &reg,
    )
    .await;
    let mock_txt = ev_mock["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(mock_txt.contains("\"status\": 201"), "got: {mock_txt}");
    assert!(mock_txt.contains("mocked-rust"), "got: {mock_txt}");
    assert!(mock_txt.contains("\"*\""), "got: {mock_txt}");

    let ev_block = call_tool(
        6,
        "browser_evaluate",
        json!({ "function": "async () => { try { await fetch('/api/block'); return 'ok'; } catch (e) { return 'aborted:' + e.message; } }" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_block["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("aborted:"));

    // 3. browser_route_list shows both routes with hits=1.
    let rlist = call_tool(7, "browser_route_list", json!({}), &ctx, &reg).await;
    let rlist_txt = rlist["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        rlist_txt.contains("**/api/live") && rlist_txt.contains("hits=1"),
        "got: {rlist_txt}"
    );

    // 4. browser_unroute restores real server response!
    let _ = call_tool(8, "browser_unroute", json!({}), &ctx, &reg).await;
    let ev_real = call_tool(
        9,
        "browser_evaluate",
        json!({ "function": "async () => (await (await fetch('/api/live')).json()).source" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_real["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("real-server"));

    // 5. browser_network_state_set("offline") fails fetch -> "online" restores it!
    let _ = call_tool(
        10,
        "browser_network_state_set",
        json!({ "state": "offline" }),
        &ctx,
        &reg,
    )
    .await;
    let ev_off = call_tool(
        11,
        "browser_evaluate",
        json!({ "function": "async () => { try { await fetch('/api/live'); return 'ok'; } catch (e) { return 'offline-failed'; } }" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_off["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("offline-failed"));

    let _ = call_tool(
        12,
        "browser_network_state_set",
        json!({ "state": "online" }),
        &ctx,
        &reg,
    )
    .await;
    let ev_on = call_tool(
        13,
        "browser_evaluate",
        json!({ "function": "async () => (await (await fetch('/api/live')).json()).source" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(ev_on["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("real-server"));

    let _ = call_tool(14, "browser_close", json!({}), &ctx, &reg).await;
    srv.abort();
}
