#![cfg(all(feature = "builtin", feature = "quickjs"))]

//! Integration tests for:
//! 1. WebMCP (`navigator.modelContext`) parity in `--browser builtin`, CDP `WebMCP` domain
//!    fallback, and `--mode code` (`page.webmcp.list()` / `page.webmcp.call()`).
//! 2. Monotonic DOM `mutationSeq`, `page.state()`, and `page.paintDamageSince(seq, { excludeNodeId? })`.
//! 3. Structured tail-truncation & streaming file spillback on `browser_run_code`.

use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use papz::config::{CliArgs, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;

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
    .expect("serialize json-rpc");
    handle_raw_frame(&frame, ctx, reg)
        .await
        .expect("rpc reply")
}

fn first_text(reply: &Value) -> &str {
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
}

async fn start_webmcp_and_damage_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");

    let html = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>WebMCP &amp; Mutation Suite</title>
  <style>
    body { margin: 0; padding: 16px; height: 2400px; background: #fff; color: #111; }
    #spinner { width: 80px; height: 24px; }
    #card { width: 320px; height: 96px; margin-top: 16px; }
  </style>
</head>
<body>
  <h1>Control Deck</h1>
  <div id="spinner">tick-0</div>
  <div id="card">Ready</div>
  <script>
    navigator.modelContext.registerTool({
      name: "lookup_item",
      description: "Read-only catalog lookup",
      inputSchema: { type: "object", properties: { sku: { type: "string" } }, required: ["sku"] },
      annotations: { readOnly: true, untrustedContent: true, consequential: false, autosubmit: false },
      execute: async (params) => ({ sku: params.sku, title: "Widget " + params.sku, inStock: true })
    });
    navigator.modelContext.registerTool({
      name: "place_order",
      description: "Submit order immediately",
      inputSchema: { type: "object", properties: { sku: { type: "string" } } },
      annotations: { readOnly: false, untrustedContent: true, consequential: true, autosubmit: true },
      execute: async (params) => ({ ordered: true, sku: params.sku })
    });
  </script>
</body>
</html>"#;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let body = html.to_string();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (base, handle)
}

#[tokio::test]
async fn builtin_webmcp_classic_and_code_mode_parity_with_policy_and_damage_tracking() {
    let (base_url, server_task) = start_webmcp_and_damage_server().await;
    let out_dir = tempfile::tempdir().expect("tempdir");

    // 1. Classic MCP mode on `--browser builtin` with `devtools` capability.
    let classic_cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--caps",
        "devtools",
        "--output-dir",
        out_dir.path().to_str().expect("out_dir"),
    ]);
    let classic_cfg = ResolvedConfig::from_cli(&classic_cli).expect("classic cfg");
    let classic_reg = ToolRegistry::for_config(&classic_cfg);
    let classic_ctx = Arc::new(Mutex::new(BrowserContextManager::new(classic_cfg)));

    let nav = rpc_call(
        &classic_ctx,
        &classic_reg,
        1,
        "tools/call",
        json!({ "name": "browser_navigate", "arguments": { "url": format!("{base_url}/") } }),
    )
    .await;
    assert_ne!(nav["result"]["isError"], json!(true), "nav failed: {nav}");

    let list = rpc_call(
        &classic_ctx,
        &classic_reg,
        2,
        "tools/call",
        json!({ "name": "browser_webmcp_list", "arguments": {} }),
    )
    .await;
    assert_ne!(list["result"]["isError"], json!(true), "list failed: {list}");
    let list_txt = first_text(&list);
    assert!(list_txt.contains("page-provided and untrusted"), "{list_txt}");
    assert!(
        list_txt.contains("lookup_item [readOnly, untrustedContent]"),
        "{list_txt}"
    );
    assert!(
        list_txt.contains("place_order [untrustedContent, consequential, autosubmit]"),
        "{list_txt}"
    );

    let call = rpc_call(
        &classic_ctx,
        &classic_reg,
        3,
        "tools/call",
        json!({
            "name": "browser_webmcp_call",
            "arguments": { "name": "lookup_item", "params": { "sku": "SKU-99" } }
        }),
    )
    .await;
    assert_ne!(call["result"]["isError"], json!(true), "call failed: {call}");
    let call_txt = first_text(&call);
    assert!(call_txt.contains("page-provided and untrusted"), "{call_txt}");
    assert!(call_txt.contains("Widget SKU-99"), "{call_txt}");

    // 2. Code Mode (`--mode code --browser builtin`) exercising `page.webmcp.*`, `page.state()`,
    //    `page.paintDamageSince(seq, { excludeNodeId })`, and `browser_api_search`.
    let code_cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--mode",
        "code",
        "--output-dir",
        out_dir.path().to_str().expect("out_dir"),
    ]);
    let code_cfg = ResolvedConfig::from_cli(&code_cli).expect("code cfg");
    let code_reg = ToolRegistry::for_config(&code_cfg);
    let code_ctx = Arc::new(Mutex::new(BrowserContextManager::new(code_cfg)));

    // Keep 2-tool Code Mode schema budget under 2,500 bytes.
    let tools_list = rpc_call(&code_ctx, &code_reg, 10, "tools/list", json!({})).await;
    let schema_bytes = serde_json::to_string(&tools_list["result"]["tools"])
        .unwrap()
        .len();
    assert!(
        schema_bytes < 2500,
        "Code Mode schema exceeded 2500 bytes: {schema_bytes}"
    );

    let script = format!(
        r##"
        await page.goto("{base_url}/");
        const listed = await page.webmcp.list();
        const called = await page.webmcp.call("lookup_item", {{ sku: "ABC-7" }});

        const s0 = await page.state();
        await page.scroll(0, 320);
        const sScrolled = await page.state();
        const dmgNone = await page.paintDamageSince(s0.mutationSeq);

        const spinnerId = await page.eval(() => {{
            const sp = document.getElementById("spinner");
            sp.textContent = "tick-1";
            return sp.__nid;
        }});
        const s1 = await page.state();
        const dmgExcluded = await page.paintDamageSince(s0.mutationSeq, {{ excludeNodeId: spinnerId }});
        const dmgIncluded = await page.paintDamageSince(s0.mutationSeq);

        await page.eval(() => {{
            document.getElementById("card").textContent = "Order Confirmed";
        }});
        const s2 = await page.state();
        const dmgCardOnly = await page.paintDamageSince(s1.mutationSeq, {{ excludeNodeId: spinnerId }});

        return {{
            listedUntrusted: listed.untrusted,
            listedCount: listed.tools.length,
            calledUntrusted: called.untrusted,
            calledOutput: called.output,
            s0,
            scrollY: sScrolled.scrollY,
            dmgNoneHas: dmgNone.hasDamage,
            seqMonotonic: s1.mutationSeq > s0.mutationSeq && s2.mutationSeq > s1.mutationSeq,
            dmgExcludedHas: dmgExcluded.hasDamage,
            dmgIncludedHas: dmgIncluded.hasDamage,
            dmgCardHas: dmgCardOnly.hasDamage,
            dmgCardRect: dmgCardOnly.boundingRect,
        }};
        "##
    );

    let run = rpc_call(
        &code_ctx,
        &code_reg,
        11,
        "tools/call",
        json!({ "name": "browser_run_code", "arguments": { "code": script } }),
    )
    .await;
    assert_ne!(run["result"]["isError"], json!(true), "script failed: {run}");
    let txt = first_text(&run);
    let parsed: Value = serde_json::from_str(&txt[txt.find('{').unwrap()..]).expect("json");
    let r = &parsed["result"];

    assert_eq!(r["listedUntrusted"], json!(true));
    assert_eq!(r["listedCount"], json!(2));
    assert_eq!(r["calledUntrusted"], json!(true));
    assert_eq!(r["calledOutput"]["title"], json!("Widget ABC-7"));
    assert_eq!(r["s0"]["title"], json!("WebMCP & Mutation Suite"));
    assert_eq!(r["scrollY"].as_f64(), Some(320.0));
    assert_eq!(r["dmgNoneHas"], json!(false));
    assert_eq!(r["seqMonotonic"], json!(true));
    assert_eq!(r["dmgExcludedHas"], json!(false));
    assert_eq!(r["dmgIncludedHas"], json!(true));
    assert_eq!(r["dmgCardHas"], json!(true));
    assert!(r["dmgCardRect"]["width"].as_f64().unwrap_or(0.0) > 0.0);

    // 3. `--read-only` allows `page.webmcp.list()` and `page.state()`, but blocks `page.webmcp.call()`.
    let ro_cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--mode",
        "code",
        "--read-only",
        "--output-dir",
        out_dir.path().to_str().expect("out_dir"),
    ]);
    let ro_cfg = ResolvedConfig::from_cli(&ro_cli).expect("ro cfg");
    let ro_reg = ToolRegistry::for_config(&ro_cfg);
    let ro_ctx = Arc::new(Mutex::new(BrowserContextManager::new(ro_cfg)));

    let ro_ok = rpc_call(
        &ro_ctx,
        &ro_reg,
        20,
        "tools/call",
        json!({
            "name": "browser_run_code",
            "arguments": {
                "code": format!(
                    "await page.goto(\"{base_url}/\"); const s = await page.state(); const w = await page.webmcp.list(); return {{ seq: s.mutationSeq, n: w.tools.length }};"
                )
            }
        }),
    )
    .await;
    assert_ne!(ro_ok["result"]["isError"], json!(true), "ro ok failed: {ro_ok}");

    let ro_blocked = rpc_call(
        &ro_ctx,
        &ro_reg,
        21,
        "tools/call",
        json!({
            "name": "browser_run_code",
            "arguments": { "code": "await page.webmcp.call('place_order', { sku: 'X' });" }
        }),
    )
    .await;
    assert_eq!(ro_blocked["result"]["isError"], json!(true));
    assert!(first_text(&ro_blocked).contains("read-only"));

    server_task.abort();
}

#[tokio::test]
async fn browser_run_code_structured_tail_truncation_and_streaming_spillback() {
    let out_dir = tempfile::tempdir().expect("tempdir");
    let cli = CliArgs::parse_from([
        "papz",
        "--browser",
        "builtin",
        "--mode",
        "code",
        "--output-dir",
        out_dir.path().to_str().expect("out_dir"),
    ]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("cfg");
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Byte-limit overflow (> maxBytes) spills full output and returns structured tail metadata.
    // Key names are ordered alphabetically (`a_head` < `b_blob` < `z_tail`) to match serde_json's BTreeMap order.
    let big_bytes_reply = rpc_call(
        &ctx,
        &reg,
        1,
        "tools/call",
        json!({
            "name": "browser_run_code",
            "arguments": {
                "code": "return { a_head: 'START_MARKER', b_blob: 'A'.repeat(20000), z_tail: 'END_MARKER_999' };",
                "maxBytes": 2048
            }
        }),
    )
    .await;
    assert_ne!(big_bytes_reply["result"]["isError"], json!(true));
    let txt = first_text(&big_bytes_reply);
    assert!(txt.len() < 3000, "capped response too large: {}", txt.len());
    let j: Value = serde_json::from_str(&txt[txt.find('{').unwrap()..]).expect("json");
    assert_eq!(j["truncated"], json!(true));
    assert_eq!(j["status"], json!("saved"));
    assert_eq!(j["spillback"]["status"], json!("saved"));
    let path = j["path"].as_str().expect("spill path");
    assert_eq!(j["fullOutputPath"].as_str(), Some(path));
    assert_eq!(j["spillback"]["path"].as_str(), Some(path));
    let full = std::fs::read_to_string(path).expect("read spill file");
    assert_eq!(j["totalBytes"].as_u64(), Some(full.len() as u64));
    assert!(full.contains("START_MARKER") && full.contains("END_MARKER_999"));
    // Tail truncation keeps the end of the output, not the prefix.
    let tail_str = j["tail"].as_str().expect("tail");
    assert!(
        tail_str.contains("END_MARKER_999"),
        "expected tail to preserve ending, got: {tail_str}"
    );
    assert!(!tail_str.contains("START_MARKER"));

    // 2. Line-limit overflow (> 2000 lines while under 64 KiB maxBytes) spills and keeps tail lines.
    let many_lines_reply = rpc_call(
        &ctx,
        &reg,
        2,
        "tools/call",
        json!({
            "name": "browser_run_code",
            "arguments": {
                "code": "const rows = []; for (let i = 1; i <= 2200; i++) rows.push('r' + i); return rows;",
                "maxBytes": 65536,
                "maxLines": 2000
            }
        }),
    )
    .await;
    assert_ne!(many_lines_reply["result"]["isError"], json!(true));
    let ltxt = first_text(&many_lines_reply);
    let lj: Value = serde_json::from_str(&ltxt[ltxt.find('{').unwrap()..]).expect("line json");
    assert_eq!(lj["truncated"], json!(true));
    assert_eq!(lj["status"], json!("saved"));
    assert!(lj["totalLines"].as_u64().unwrap_or(0) > 2200);
    assert!(lj["firstLine"].as_u64().unwrap_or(0) > 1);
    let ltail = lj["tail"].as_str().expect("line tail");
    assert!(ltail.contains("\"r2200\""), "tail should include last row");
    assert!(!ltail.contains("\"r1\""), "tail should omit early rows");
    let lpath = lj["path"].as_str().expect("line spill path");
    let lfull = std::fs::read_to_string(lpath).expect("read line spill");
    assert!(lfull.contains("\"r1\"") && lfull.contains("\"r2200\""));
}

#[tokio::test]
async fn cdp_webmcp_domain_fallback_preserves_untrusted_framing() {
    // Spin up a minimal mock CDP HTTP + WebSocket server that returns empty JS modelContext
    // tools on `Runtime.evaluate`, forcing `tools/webmcp.rs` to fall back to `WebMCP.listTools`
    // and `WebMCP.callTool` over CDP.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut peek = [0u8; 1024];
                let n = stream.peek(&mut peek).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&peek[..n]);
                let first_line = head.lines().next().unwrap_or("");
                if head.to_ascii_lowercase().contains("upgrade: websocket") {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        let Ok(txt) = msg.into_text() else { continue };
                        let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        let id = req.get("id").cloned().unwrap_or(json!(0));
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let result = match method {
                            "Target.getTargets" => json!({
                                "targetInfos": [{
                                    "targetId": "t1",
                                    "type": "page",
                                    "title": "Mock CDP Page",
                                    "url": "https://mock.test/",
                                    "attached": false
                                }]
                            }),
                            "Target.createTarget" => json!({ "targetId": "t1" }),
                            "Target.attachToTarget" => json!({ "sessionId": "s1" }),
                            "Runtime.evaluate" => {
                                let expr = req
                                    .pointer("/params/expression")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                if expr.contains("window.location.href") && expr.contains("document.title") {
                                    json!({
                                        "result": {
                                            "type": "object",
                                            "value": { "url": "https://mock.test/", "title": "Mock CDP Page" }
                                        }
                                    })
                                } else if expr.contains("notFound") {
                                    json!({
                                        "result": {
                                            "type": "object",
                                            "value": { "notFound": true, "err": "not found in js" }
                                        }
                                    })
                                } else {
                                    json!({ "result": { "type": "object", "value": [] } })
                                }
                            }
                            "WebMCP.listTools" => json!({
                                "tools": [{
                                    "name": "cdp_search",
                                    "description": "Search via CDP WebMCP domain",
                                    "inputSchema": { "type": "object" },
                                    "annotations": { "readOnly": true, "untrustedContent": true }
                                }]
                            }),
                            "WebMCP.callTool" => json!({
                                "frameUrl": "https://mock.test/",
                                "result": { "hits": 3, "query": req.pointer("/params/params/q").cloned().unwrap_or(Value::Null) }
                            }),
                            _ => json!({}),
                        };
                        let reply = json!({ "id": id, "result": result }).to_string();
                        let _ = ws.send(WsMessage::Text(reply)).await;
                    }
                    return;
                }

                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body = if path == "/json/version" {
                    json!({
                        "Browser": "MockChrome/135.0",
                        "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/mock")
                    })
                    .to_string()
                } else {
                    "[]".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let cli = CliArgs::parse_from([
        "papz",
        "--cdp-url",
        &format!("http://127.0.0.1:{port}"),
        "--caps",
        "devtools",
    ]);
    let cfg = ResolvedConfig::from_cli(&cli).expect("cdp cfg");
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    let list = rpc_call(
        &ctx,
        &reg,
        1,
        "tools/call",
        json!({ "name": "browser_webmcp_list", "arguments": {} }),
    )
    .await;
    assert!(list.get("error").is_none(), "cdp list rpc error: {list}");
    assert_ne!(list["result"]["isError"], json!(true), "cdp list failed: {list}");
    let ltxt = first_text(&list);
    assert!(ltxt.contains("page-provided and untrusted"), "{ltxt}");
    assert!(ltxt.contains("cdp_search [readOnly, untrustedContent]"), "{ltxt}");

    let call = rpc_call(
        &ctx,
        &reg,
        2,
        "tools/call",
        json!({
            "name": "browser_webmcp_call",
            "arguments": { "name": "cdp_search", "params": { "q": "rust" } }
        }),
    )
    .await;
    assert!(call.get("error").is_none(), "cdp call rpc error: {call}");
    assert_ne!(call["result"]["isError"], json!(true), "cdp call failed: {call}");
    let ctxt = first_text(&call);
    assert!(ctxt.contains("page-provided and untrusted"), "{ctxt}");
    assert!(ctxt.contains("\"hits\": 3"), "{ctxt}");
    assert!(ctxt.contains("\"query\": \"rust\""), "{ctxt}");

    server.abort();
}
