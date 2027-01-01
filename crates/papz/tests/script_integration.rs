#![cfg(feature = "quickjs")]

//! Phase 8 live integration test:
//! Sandboxed QuickJS-ng (`rquickjs`) multi-step orchestrator (`browser_run_code`):
//! 1. Multi-step `page.goto` / `title` / `text` / `snapshot` / `scroll` + `console.log` capture.
//! 2. Persistent host-side `state` mirror surviving across calls AND across timeouts/OOM!
//! 3. Zero host escape (`fetch`, `process`, `require`, `fs` all undefined).
//! 4. Hard infinite-loop interrupt (`while (true) {}`) killed cleanly within timeout.
//! 5. Hard 32 MiB QuickJS heap cap catching memory exhaustion cleanly without crashing host.
//! 6. Strict `--read-only` + `--allow-domains` enforcement on every `page.*` bridge call.

use papz::config::{discover_chromium, ResolvedConfig};
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn start_fixture_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/page2" => "<!doctype html><html><head><title>Page Two</title></head><body><h1>Second Page</h1><p class='item'>Item Beta</p></body></html>",
                    _ => "<!doctype html><html><head><title>Page One</title></head><body><h1>First Page</h1><p class='item'>Item Alpha</p><button id='btn'>Action</button></body></html>",
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (base, handle)
}

async fn run_code(
    ctx: &Arc<Mutex<BrowserContextManager>>,
    reg: &ToolRegistry,
    id: u64,
    code: &str,
    timeout_ms: u64,
) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "browser_run_code",
            "arguments": {
                "code": code,
                "timeoutMs": timeout_ms
            }
        }
    });
    handle_raw_frame(&req.to_string(), ctx, reg)
        .await
        .expect("JSON-RPC response")
}

#[tokio::test]
async fn phase8_quickjs_sandbox_state_limits_and_read_only_enforcement() {
    let Some(_) = discover_chromium(true) else {
        eprintln!("skipping script_integration: no Chromium found");
        return;
    };

    let (base_url, server_task) = start_fixture_server().await;

    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        read_only: true,
        allowed_domains: vec!["127.0.0.1".to_string()],
        ..Default::default()
    };
    cfg.capabilities.insert("script".to_string());

    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Multi-step read-only extraction + sandbox isolation check + state write.
    let step1_code = format!(
        r#"
        const isolated = {{
          noFetch: typeof fetch === "undefined",
          noProcess: typeof process === "undefined",
          noRequire: typeof require === "undefined",
        }};
        await page.goto("{base_url}/");
        const t1 = await page.title();
        const h1 = await page.text("h1");
        await page.scroll(0, 120);
        const snap = await page.snapshot();
        console.log("visited", t1);
        state.collected = [{{ title: t1, heading: h1 }}];
        return {{ isolated, t1, h1, hasButtonInSnap: snap.includes("Action") }};
        "#
    );
    let r1 = run_code(&ctx, &reg, 1, &step1_code, 15_000).await;
    assert_ne!(r1["result"]["isError"], json!(true), "step1 failed: {r1}");
    let r1_txt = r1["result"]["content"][0]["text"].as_str().unwrap_or("");
    let r1_json_start = r1_txt.find('{').expect("json body in tool output");
    let r1_payload: Value = serde_json::from_str(&r1_txt[r1_json_start..]).expect("parse payload");
    assert_eq!(r1_payload["result"]["isolated"]["noFetch"], json!(true));
    assert_eq!(r1_payload["result"]["isolated"]["noProcess"], json!(true));
    assert_eq!(r1_payload["result"]["isolated"]["noRequire"], json!(true));
    assert_eq!(r1_payload["result"]["t1"], json!("Page One"));
    assert_eq!(r1_payload["result"]["h1"], json!("First Page"));
    assert_eq!(r1_payload["result"]["hasButtonInSnap"], json!(true));
    assert!(
        r1_payload["logs"].as_array().is_some_and(|l| l
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("visited Page One"))),
        "missing console.log capture: {r1_payload}"
    );

    // 2. Persistent `state` carries into second call across page navigation.
    let step2_code = format!(
        r#"
        await page.goto("{base_url}/page2");
        const h2 = await page.text("h1");
        state.collected.push({{ title: await page.title(), heading: h2 }});
        return state.collected;
        "#
    );
    let r2 = run_code(&ctx, &reg, 2, &step2_code, 15_000).await;
    assert_ne!(r2["result"]["isError"], json!(true), "step2 failed: {r2}");
    let r2_txt = r2["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(r2_txt.contains("First Page") && r2_txt.contains("Second Page"));

    // 3. Hard interrupt kills infinite loop within bounded timeout and preserves `state`.
    let t_start = Instant::now();
    let r_loop = run_code(
        &ctx,
        &reg,
        3,
        r#"
        state.beforeLoop = "preserved";
        await page.wait(10);
        while (true) {}
        "#,
        300,
    )
    .await;
    let elapsed = t_start.elapsed();
    assert_eq!(
        r_loop["result"]["isError"],
        json!(true),
        "infinite loop must error: {r_loop}"
    );
    assert!(
        elapsed.as_millis() < 2500,
        "infinite loop took too long to kill: {elapsed:?}"
    );

    // Confirm host-side `state.beforeLoop` survived the killed infinite loop!
    let r_check_state = run_code(&ctx, &reg, 4, "return state.beforeLoop;", 5_000).await;
    assert_ne!(r_check_state["result"]["isError"], json!(true));
    assert!(
        r_check_state["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("preserved"),
        "expected state checkpoint to survive timeout: {r_check_state}"
    );

    // 4. Hard 32 MiB heap cap catches runaway memory allocation cleanly.
    let r_oom = run_code(
        &ctx,
        &reg,
        5,
        r#"
        const chunks = [];
        for (let i = 0; i < 80; i++) {
          chunks.push("A".repeat(1024 * 1024));
        }
        return chunks.length;
        "#,
        5_000,
    )
    .await;
    assert_eq!(
        r_oom["result"]["isError"],
        json!(true),
        "80 MiB allocation must hit 32 MiB QuickJS cap: {r_oom}"
    );

    // 5. Strict `--read-only` and `--allow-domains` enforced INSIDE QuickJS `page.*` calls!
    for (id, snippet, expected_substr) in [
        (10, r#"await page.click("e1");"#, "read-only"),
        (11, r#"await page.eval("() => 42");"#, "read-only"),
        (
            12,
            r#"await page.goto("https://example.com/");"#,
            "allow-domains",
        ),
    ] {
        let r = run_code(&ctx, &reg, id, snippet, 5_000).await;
        assert_eq!(
            r["result"]["isError"],
            json!(true),
            "expected policy error for `{snippet}`: {r}"
        );
        let msg = r["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            msg.contains(expected_substr),
            "expected '{expected_substr}' in error for `{snippet}`, got: {msg}"
        );
    }

    // Clean shutdown.
    let close = handle_raw_frame(
        &json!({"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"browser_close","arguments":{}}}).to_string(),
        &ctx,
        &reg,
    )
    .await
    .expect("close");
    assert!(close["error"].is_null());
    server_task.abort();
}
