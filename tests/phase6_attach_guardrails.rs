//! Phase 6 live integration tests:
//! - Direct attach to a pre-existing Chromium instance via HTTP `/json/version` (`--cdp-url`)
//! - Strict `--read-only` tool allowlist enforcement (blocks click/type/eval/cookie_clear, allows read tools)
//! - Strict `--allow-domains` navigation allowlist (blocks direct out-of-scope URL AND 302 redirect escape)
//! - Non-destructive detach (`browser_close` leaves the pre-existing Chromium process alive)

use papz::config::{discover_chromium, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;

async fn start_fixture_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback fixture");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{addr}");
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let resp = match path {
                    "/redirect-outside" => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{port}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    "/secret" => {
                        let body = "<!doctype html><html><head><title>Escaped</title></head><body><h1>Escaped Host</h1></body></html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    _ => {
                        let body = "<!doctype html><html><head><title>Attached Read-Only Test</title></head><body><h1>Public Feed</h1><button id=\"like\">Like</button><input id=\"reply\" placeholder=\"Reply\" /></body></html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (base, handle)
}

async fn call_tool(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &ToolRegistry,
    id: u64,
    name: &str,
    arguments: Value,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments
        }
    });
    handle_raw_frame(&req.to_string(), ctx, reg)
        .await
        .expect("JSON-RPC response")
}

#[tokio::test]
async fn phase6_attach_read_only_domain_allowlist_and_non_destructive_detach() {
    let Some(chromium_bin) = discover_chromium(true) else {
        eprintln!("skipping phase6 test: no Chromium binary found");
        return;
    };

    let (base_url, server_task) = start_fixture_server().await;

    // 1. Spawn a standalone Chromium process simulating a user's already-running browser.
    let profile_dir = tempfile::Builder::new()
        .prefix("papz-phase6-ext-")
        .tempdir()
        .expect("tempdir");
    let mut cmd = Command::new(&chromium_bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let is_headless_shell = chromium_bin
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .is_some_and(|n| n.contains("headless-shell") || n.contains("headless_shell"));
    if !is_headless_shell {
        cmd.arg("--headless=new");
    }
    cmd.arg("--remote-debugging-port=0")
        .arg("--remote-debugging-address=127.0.0.1")
        .arg(format!("--user-data-dir={}", profile_dir.path().display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-gpu")
        .arg("--no-sandbox")
        .arg("about:blank");

    let mut ext_child = cmd.spawn().expect("spawn external Chromium");
    let stderr = ext_child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr).lines();
    let mut ws_url = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(Some(line))) =
            tokio::time::timeout(Duration::from_secs(5), reader.next_line()).await
        {
            if let Some(pos) = line.find("ws://") {
                ws_url = Some(line[pos..].trim().to_string());
                break;
            }
        }
    }
    let ws_url = ws_url.expect("external Chromium printed DevTools ws:// URL");
    // Extract http://127.0.0.1:<port> so we exercise HTTP `/json/version` discovery too!
    let authority = ws_url
        .strip_prefix("ws://")
        .and_then(|s| s.split('/').next())
        .expect("ws authority");
    let http_endpoint = format!("http://{authority}");

    // 2. Configure papz in attached + strict read-only + domain-allowlisted mode.
    let cfg = ResolvedConfig {
        cdp_url: Some(http_endpoint),
        isolated: false,
        read_only: true,
        allowed_domains: vec!["127.0.0.1".to_string()],
        ..Default::default()
    };

    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 3. Allowed read navigation to 127.0.0.1 works and captures snapshot.
    let nav = call_tool(
        &ctx,
        &reg,
        1,
        "browser_navigate",
        json!({ "url": base_url }),
    )
    .await;
    assert!(
        nav["error"].is_null(),
        "unexpected JSON-RPC error on nav: {nav}"
    );
    assert_ne!(nav["result"]["isError"], json!(true), "nav failed: {nav}");
    let nav_text = nav["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        nav_text.contains("Public Feed"),
        "expected snapshot content, got: {nav_text}"
    );

    // 4. Strict --read-only blocks interactive mutations, arbitrary JS eval, and cookie wiping.
    for (idx, (tool, args)) in [
        ("browser_click", json!({ "ref": "e1" })),
        ("browser_type", json!({ "ref": "e2", "text": "hello" })),
        ("browser_evaluate", json!({ "function": "() => 1 + 1" })),
        ("browser_cookie_clear", json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let res = call_tool(&ctx, &reg, 10 + idx as u64, tool, args).await;
        assert_eq!(
            res["result"]["isError"],
            json!(true),
            "{tool} should be blocked in --read-only mode: {res}"
        );
        let msg = res["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            msg.contains("read-only") || msg.contains("attached"),
            "unexpected block message for {tool}: {msg}"
        );
    }

    // 5. Read-only inspection tools (snapshot, layout audit) continue working.
    let snap = call_tool(&ctx, &reg, 20, "browser_snapshot", json!({})).await;
    assert_ne!(snap["result"]["isError"], json!(true), "snap: {snap}");

    let layout = call_tool(&ctx, &reg, 21, "browser_audit_layout", json!({})).await;
    assert_ne!(layout["result"]["isError"], json!(true), "layout: {layout}");

    // 6. --allow-domains blocks direct navigation to an unapproved host.
    let blocked_direct = call_tool(
        &ctx,
        &reg,
        30,
        "browser_navigate",
        json!({ "url": "https://example.com/" }),
    )
    .await;
    assert_eq!(
        blocked_direct["result"]["isError"],
        json!(true),
        "example.com must be blocked: {blocked_direct}"
    );

    // 7. --allow-domains catches an HTTP 302 redirect from 127.0.0.1 -> localhost and quarantines to about:blank.
    let blocked_redir = call_tool(
        &ctx,
        &reg,
        31,
        "browser_navigate",
        json!({ "url": format!("{base_url}/redirect-outside") }),
    )
    .await;
    assert_eq!(
        blocked_redir["result"]["isError"],
        json!(true),
        "redirect to localhost must be blocked when only 127.0.0.1 is allowed: {blocked_redir}"
    );

    // 8. browser_close detaches non-destructively: external Chromium stays alive!
    let close = call_tool(&ctx, &reg, 40, "browser_close", json!({})).await;
    assert_ne!(close["result"]["isError"], json!(true), "close: {close}");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        ext_child
            .try_wait()
            .expect("try_wait external Chromium")
            .is_none(),
        "browser_close must NOT kill an attached pre-existing Chromium process!"
    );

    // Clean up external test process and fixture server.
    let _ = ext_child.kill().await;
    let _ = ext_child.wait().await;
    server_task.abort();
}
