#![cfg(feature = "builtin")]
#![forbid(unsafe_code)]

//! End-to-end integration tests for `papz serve-cdp --browser builtin`:
//! - CLI parsing (`papz serve-cdp --browser builtin`)
//! - Non-loopback bind refusal without token
//! - HTTP discovery endpoints (`/json/version`, `/json/list`, `/json`, `/health`)
//! - Constant-time Bearer auth + CSWSH Origin enforcement on HTTP & WebSocket
//! - Core CDP domains (`Browser`, `Target`, `Page`, `Runtime`, `DOM`, `CSS`,
//!   `Accessibility`, `Input`, `Emulation`, `Network`, `WebMCP`)
//! - Compatibility `{}` stubs for secondary CDP domains & `-32601` on unknown domains.

use base64::Engine as _;
use clap::Parser;
use papz::cdp::CdpClient;
use papz::cdp_server::{BoundCdpServer, CdpServerOptions};
use papz::config::{CliArgs, ResolvedConfig};
use papz::engine::BrowserKind;
use papz::webdriver::parse_http_response;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION, ORIGIN};

const TIMEOUT: Duration = Duration::from_secs(10);

async fn http_get(addr: SocketAddr, path: &str, bearer: Option<&str>) -> (u16, Value) {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.expect("connect http");
    stream.write_all(req.as_bytes()).await.expect("write http");
    stream.flush().await.expect("flush http");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read http");
    let (status, body) = parse_http_response(&raw).expect("parse http response");
    let parsed: Value = serde_json::from_slice(&body).expect("valid JSON body");
    (status, parsed)
}

async fn spawn_fixture_http_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture");
    let addr = listener.local_addr().expect("fixture addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let html = r#"<!doctype html>
<html>
<head>
  <title>CDP Server Fixture</title>
  <style>
    body { margin: 0; font-size: 16px; }
    #hero { color: rgb(220, 38, 38); display: block; }
    .card { padding: 8px; }
  </style>
</head>
<body>
  <main>
    <h1 id="hero">Hello CDP Builtin</h1>
    <div class="card"><p id="counter">0</p></div>
    <input id="note" type="text" value="" />
    <button id="bump">Bump</button>
  </main>
  <script>
    window.__count = 0;
    document.getElementById('bump').addEventListener('click', () => {
      window.__count += 1;
      document.getElementById('counter').textContent = String(window.__count);
    });
    window.__webmcpTools = [
      {
        name: 'add_numbers',
        description: 'Add two numbers together',
        inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } } },
        annotations: { readOnly: true },
        execute: (args) => ({ sum: (args.a || 0) + (args.b || 0) })
      }
    ];
  </script>
</body>
</html>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, handle)
}

#[test]
fn cli_parses_serve_cdp_with_global_browser_flag_in_either_position() {
    let a = CliArgs::parse_from([
        "papz",
        "serve-cdp",
        "--browser",
        "builtin",
        "--bind",
        "127.0.0.1:0",
        "--token",
        "tok123",
    ]);
    assert_eq!(a.browser.as_deref(), Some("builtin"));
    assert!(matches!(a.command, Some(papz::qa::QaCommand::ServeCdp(_))));

    let b = CliArgs::parse_from(["papz", "--browser", "builtin", "serve-cdp"]);
    assert_eq!(b.browser.as_deref(), Some("builtin"));
    assert!(matches!(b.command, Some(papz::qa::QaCommand::ServeCdp(_))));
}

#[tokio::test]
async fn refuses_non_loopback_bind_without_token() {
    let cfg = ResolvedConfig {
        browser: BrowserKind::Builtin,
        ..ResolvedConfig::default()
    };
    let err = BoundCdpServer::bind(
        CdpServerOptions {
            bind: "0.0.0.0:0".to_string(),
            token: None,
            engine: None,
        },
        cfg,
    )
    .await;
    assert!(
        err.is_err(),
        "non-loopback bind without token must be rejected"
    );
}

#[tokio::test]
async fn cdp_server_end_to_end_discovery_auth_domains_and_stubs() {
    let (fixture_addr, fixture_task) = spawn_fixture_http_server().await;
    let fixture_url = format!("http://{fixture_addr}/");

    let cfg = ResolvedConfig {
        browser: BrowserKind::Builtin,
        ..ResolvedConfig::default()
    };
    let secret = "cdp-test-secret-token";
    let bound = BoundCdpServer::bind(
        CdpServerOptions {
            bind: "127.0.0.1:0".to_string(),
            token: Some(secret.to_string()),
            engine: None,
        },
        cfg,
    )
    .await
    .expect("bind cdp server on ephemeral loopback port");

    let server_addr = bound.local_addr();
    let expected_ws_url = bound.browser_ws_url();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = bound
            .serve_until(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // 1. Health check works without auth; discovery endpoints require Bearer auth.
    let (health_status, health_json) = http_get(server_addr, "/health", None).await;
    assert_eq!(health_status, 200);
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["engine"], "builtin");

    let (unauth_ver_status, _) = http_get(server_addr, "/json/version", None).await;
    assert_eq!(unauth_ver_status, 401);
    let (wrong_tok_status, _) = http_get(server_addr, "/json/list", Some("wrong-secret")).await;
    assert_eq!(wrong_tok_status, 401);
    let (unauth_json_status, _) = http_get(server_addr, "/json", None).await;
    assert_eq!(unauth_json_status, 401);

    // 2. Authorized HTTP discovery (`/json/version`, `/json/list`, `/json`).
    let (ver_status, ver_json) = http_get(server_addr, "/json/version", Some(secret)).await;
    assert_eq!(ver_status, 200);
    assert_eq!(ver_json["Protocol-Version"], "1.3");
    assert_eq!(ver_json["webSocketDebuggerUrl"], expected_ws_url);
    assert!(ver_json["Browser"]
        .as_str()
        .is_some_and(|s| s.starts_with("papz-builtin/")));

    let (list_status, list_json) = http_get(server_addr, "/json/list", Some(secret)).await;
    assert_eq!(list_status, 200);
    assert_eq!(list_json.as_array().map(Vec::len), Some(1));
    let (alias_status, alias_json) = http_get(server_addr, "/json", Some(secret)).await;
    assert_eq!(alias_status, 200);
    assert_eq!(alias_json, list_json);

    // 3. WebSocket auth & CSWSH Origin enforcement.
    assert!(
        tokio_tungstenite::connect_async(&expected_ws_url)
            .await
            .is_err(),
        "WS without Bearer token must be rejected"
    );
    {
        let mut bad_origin_req = expected_ws_url
            .as_str()
            .into_client_request()
            .expect("ws req");
        bad_origin_req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {secret}")).expect("hdr"),
        );
        bad_origin_req
            .headers_mut()
            .insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        assert!(
            tokio_tungstenite::connect_async(bad_origin_req)
                .await
                .is_err(),
            "WS with non-loopback web Origin must be rejected"
        );
    }

    // 4. Connect authenticated CDP WebSocket client and verify core domains.
    let cdp = CdpClient::connect_with_bearer(&expected_ws_url, Some(secret))
        .await
        .expect("connect authenticated CDP WebSocket");

    // Browser.getVersion
    let bver = cdp
        .call(None, "Browser.getVersion", json!({}), TIMEOUT)
        .await
        .expect("Browser.getVersion");
    assert_eq!(bver["protocolVersion"], "1.3");
    assert!(bver["product"]
        .as_str()
        .is_some_and(|s| s.contains("papz-builtin")));

    // Target domain: getTargets, createTarget, attachToTarget, setAutoAttach
    let targets = cdp
        .call(None, "Target.getTargets", json!({}), TIMEOUT)
        .await
        .expect("Target.getTargets");
    assert_eq!(targets["targetInfos"].as_array().map(Vec::len), Some(1));

    let created = cdp
        .call(
            None,
            "Target.createTarget",
            json!({ "url": "about:blank" }),
            TIMEOUT,
        )
        .await
        .expect("Target.createTarget");
    let target_id = created["targetId"]
        .as_str()
        .expect("targetId")
        .to_string();

    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
            TIMEOUT,
        )
        .await
        .expect("Target.attachToTarget");
    let sid = attached["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_string();
    let s = Some(sid.as_str());

    let _ = cdp
        .call(
            None,
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true }),
            TIMEOUT,
        )
        .await
        .expect("Target.setAutoAttach");

    // Page.enable + Page.navigate + Page.getFrameTree + Page.getLayoutMetrics + Page.reload
    let _ = cdp.call(s, "Page.enable", json!({}), TIMEOUT).await.unwrap();
    let nav = cdp
        .call(s, "Page.navigate", json!({ "url": fixture_url }), TIMEOUT)
        .await
        .expect("Page.navigate");
    assert!(nav["frameId"].as_str().is_some_and(|f| !f.is_empty()));
    assert!(nav.get("errorText").is_none());

    let ftree = cdp
        .call(s, "Page.getFrameTree", json!({}), TIMEOUT)
        .await
        .expect("Page.getFrameTree");
    assert_eq!(ftree["frameTree"]["frame"]["url"], fixture_url);

    // Emulation.setDeviceMetricsOverride reflected in Page.getLayoutMetrics
    let _ = cdp
        .call(
            s,
            "Emulation.setDeviceMetricsOverride",
            json!({ "width": 1024, "height": 768, "deviceScaleFactor": 1, "mobile": false }),
            TIMEOUT,
        )
        .await
        .expect("Emulation.setDeviceMetricsOverride");
    let metrics = cdp
        .call(s, "Page.getLayoutMetrics", json!({}), TIMEOUT)
        .await
        .expect("Page.getLayoutMetrics");
    assert_eq!(metrics["layoutViewport"]["clientWidth"], 1024);
    assert_eq!(metrics["layoutViewport"]["clientHeight"], 768);

    // Runtime.enable + Runtime.evaluate
    let _ = cdp
        .call(s, "Runtime.enable", json!({}), TIMEOUT)
        .await
        .unwrap();
    let eval_res = cdp
        .call(
            s,
            "Runtime.evaluate",
            json!({ "expression": "document.title + ':' + (21 * 2)", "returnByValue": true }),
            TIMEOUT,
        )
        .await
        .expect("Runtime.evaluate");
    assert_eq!(eval_res["result"]["type"], "string");
    assert_eq!(eval_res["result"]["value"], "CDP Server Fixture:42");

    // DOM.getDocument + DOM.querySelector + DOM.querySelectorAll + DOM.getOuterHTML + DOM.getBoxModel
    let doc = cdp
        .call(s, "DOM.getDocument", json!({ "depth": -1 }), TIMEOUT)
        .await
        .expect("DOM.getDocument");
    assert_eq!(doc["root"]["nodeName"], "#document");
    assert_eq!(doc["root"]["nodeId"], 1);

    let qs = cdp
        .call(
            s,
            "DOM.querySelector",
            json!({ "nodeId": 1, "selector": "#hero" }),
            TIMEOUT,
        )
        .await
        .expect("DOM.querySelector");
    let hero_id = qs["nodeId"].as_i64().expect("hero nodeId");
    assert!(hero_id > 1, "expected positive element nodeId for #hero");

    let qsa = cdp
        .call(
            s,
            "DOM.querySelectorAll",
            json!({ "nodeId": 1, "selector": "#hero, #bump" }),
            TIMEOUT,
        )
        .await
        .expect("DOM.querySelectorAll");
    assert_eq!(qsa["nodeIds"].as_array().map(Vec::len), Some(2));

    let outer = cdp
        .call(s, "DOM.getOuterHTML", json!({ "nodeId": hero_id }), TIMEOUT)
        .await
        .expect("DOM.getOuterHTML");
    let outer_html = outer["outerHTML"].as_str().expect("outerHTML string");
    assert!(
        outer_html.contains("Hello CDP Builtin") && outer_html.contains("id=\"hero\""),
        "unexpected outerHTML: {outer_html}"
    );

    let box_model = cdp
        .call(s, "DOM.getBoxModel", json!({ "nodeId": hero_id }), TIMEOUT)
        .await
        .expect("DOM.getBoxModel");
    assert_eq!(box_model["model"]["content"].as_array().map(Vec::len), Some(8));

    // DOM.resolveNode -> Runtime.callFunctionOn
    let resolved = cdp
        .call(s, "DOM.resolveNode", json!({ "nodeId": hero_id }), TIMEOUT)
        .await
        .expect("DOM.resolveNode");
    let obj_id = resolved["object"]["objectId"]
        .as_str()
        .expect("objectId")
        .to_string();
    let call_fn = cdp
        .call(
            s,
            "Runtime.callFunctionOn",
            json!({
                "objectId": obj_id,
                "functionDeclaration": "function(suffix) { return this.textContent + suffix; }",
                "arguments": [{ "value": "!" }],
                "returnByValue": true
            }),
            TIMEOUT,
        )
        .await
        .expect("Runtime.callFunctionOn");
    assert_eq!(call_fn["result"]["value"], "Hello CDP Builtin!");

    // CSS.getComputedStyleForNode
    let css = cdp
        .call(
            s,
            "CSS.getComputedStyleForNode",
            json!({ "nodeId": hero_id }),
            TIMEOUT,
        )
        .await
        .expect("CSS.getComputedStyleForNode");
    let computed = css["computedStyle"].as_array().expect("computedStyle array");
    assert!(
        computed
            .iter()
            .any(|p| p["name"] == "color" && p["value"] == "rgb(220, 38, 38)"),
        "expected red computed color, got: {computed:?}"
    );

    // Accessibility.enable + getFullAXTree + getPartialAXTree
    let _ = cdp
        .call(s, "Accessibility.enable", json!({}), TIMEOUT)
        .await
        .expect("Accessibility.enable");
    let ax_full = cdp
        .call(s, "Accessibility.getFullAXTree", json!({}), TIMEOUT)
        .await
        .expect("Accessibility.getFullAXTree");
    let ax_nodes = ax_full["nodes"].as_array().expect("AX nodes");
    assert!(
        ax_nodes
            .iter()
            .any(|n| n["role"]["value"] == "heading" && n["name"]["value"] == "Hello CDP Builtin"),
        "expected heading node in full AX tree, got: {ax_nodes:?}"
    );

    let ax_partial = cdp
        .call(
            s,
            "Accessibility.getPartialAXTree",
            json!({ "nodeId": hero_id, "fetchRelatives": true }),
            TIMEOUT,
        )
        .await
        .expect("Accessibility.getPartialAXTree");
    assert!(ax_partial["nodes"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|n| n["role"]["value"] == "heading")));

    // Input.dispatchMouseEvent (click #bump) + Input.insertText + Input.dispatchKeyEvent
    let bump_qs = cdp
        .call(
            s,
            "DOM.querySelector",
            json!({ "nodeId": 1, "selector": "#bump" }),
            TIMEOUT,
        )
        .await
        .expect("query #bump");
    let bump_id = bump_qs["nodeId"].as_i64().expect("bump nodeId");
    let bump_box = cdp
        .call(s, "DOM.getBoxModel", json!({ "nodeId": bump_id }), TIMEOUT)
        .await
        .expect("bump box");
    let q = bump_box["model"]["content"].as_array().expect("quad");
    let cx = (q[0].as_f64().unwrap() + q[2].as_f64().unwrap()) * 0.5;
    let cy = (q[1].as_f64().unwrap() + q[5].as_f64().unwrap()) * 0.5;
    let _ = cdp
        .call(
            s,
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1 }),
            TIMEOUT,
        )
        .await
        .expect("mousePressed");
    let _ = cdp
        .call(
            s,
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1 }),
            TIMEOUT,
        )
        .await
        .expect("mouseReleased");
    let after_click = cdp
        .call(
            s,
            "Runtime.evaluate",
            json!({ "expression": "document.getElementById('counter').textContent", "returnByValue": true }),
            TIMEOUT,
        )
        .await
        .expect("eval counter");
    assert_eq!(after_click["result"]["value"], "1");

    let _ = cdp
        .call(s, "Input.insertText", json!({ "text": "ok" }), TIMEOUT)
        .await
        .expect("Input.insertText");
    let _ = cdp
        .call(
            s,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyDown", "key": "Backspace", "code": "Backspace" }),
            TIMEOUT,
        )
        .await
        .expect("Input.dispatchKeyEvent");

    // Network.enable + setCookie + getCookies
    let _ = cdp
        .call(s, "Network.enable", json!({}), TIMEOUT)
        .await
        .expect("Network.enable");
    let set_ck = cdp
        .call(
            s,
            "Network.setCookie",
            json!({ "name": "session_id", "value": "abc123", "domain": "127.0.0.1", "path": "/" }),
            TIMEOUT,
        )
        .await
        .expect("Network.setCookie");
    assert_eq!(set_ck["success"], true);
    let cookies = cdp
        .call(s, "Network.getCookies", json!({}), TIMEOUT)
        .await
        .expect("Network.getCookies");
    assert!(cookies["cookies"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|c| c["name"] == "session_id" && c["value"] == "abc123")));

    // WebMCP.enable + WebMCP.invokeTool
    let _ = cdp
        .call(s, "WebMCP.enable", json!({}), TIMEOUT)
        .await
        .expect("WebMCP.enable");
    let webmcp_res = cdp
        .call(
            s,
            "WebMCP.invokeTool",
            json!({ "toolName": "add_numbers", "input": { "a": 19, "b": 23 } }),
            TIMEOUT,
        )
        .await
        .expect("WebMCP.invokeTool");
    assert_eq!(webmcp_res["status"], "Completed");
    assert_eq!(webmcp_res["output"]["sum"], 42);

    // Page.captureScreenshot + Page.printToPDF
    let shot = cdp
        .call(
            s,
            "Page.captureScreenshot",
            json!({ "format": "png" }),
            TIMEOUT,
        )
        .await
        .expect("Page.captureScreenshot");
    let png_bytes = base64::engine::general_purpose::STANDARD
        .decode(shot["data"].as_str().expect("base64 png"))
        .expect("valid base64 png");
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let pdf = cdp
        .call(s, "Page.printToPDF", json!({ "printBackground": true }), TIMEOUT)
        .await
        .expect("Page.printToPDF");
    let pdf_bytes = base64::engine::general_purpose::STANDARD
        .decode(pdf["data"].as_str().expect("base64 pdf"))
        .expect("valid base64 pdf");
    assert!(pdf_bytes.starts_with(b"%PDF-1.7"));

    // Page.setDocumentContent + Page.reload
    let _ = cdp
        .call(
            s,
            "Page.setDocumentContent",
            json!({ "html": "<!doctype html><html><head><title>Injected</title></head><body><h2>Updated</h2></body></html>" }),
            TIMEOUT,
        )
        .await
        .expect("Page.setDocumentContent");
    let injected_title = cdp
        .call(
            s,
            "Runtime.evaluate",
            json!({ "expression": "document.title", "returnByValue": true }),
            TIMEOUT,
        )
        .await
        .expect("eval injected title");
    assert_eq!(injected_title["result"]["value"], "Injected");

    let _ = cdp
        .call(s, "Page.reload", json!({}), TIMEOUT)
        .await
        .expect("Page.reload");

    // Curated secondary CDP domains return `{}` stubs so Playwright/Puppeteer/DevTools attach cleanly.
    for stub_method in [
        "Log.enable",
        "Audits.enable",
        "Overlay.enable",
        "Tracing.start",
        "Performance.enable",
        "Security.enable",
        "Profiler.enable",
        "HeapProfiler.enable",
        "DOMSnapshot.enable",
        "ServiceWorker.enable",
        "Animation.enable",
    ] {
        let res = cdp
            .call(s, stub_method, json!({}), TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("stubbed method {stub_method} failed: {e}"));
        assert_eq!(res, json!({}), "stub {stub_method} should return empty object");
    }

    // Unknown domain returns -32601 Method Not Found.
    let unknown = cdp
        .call(s, "NonExistentDomain.ping", json!({}), TIMEOUT)
        .await;
    assert!(
        unknown
            .as_ref()
            .is_err_and(|e| e.to_string().contains("-32601")),
        "expected -32601 error for unknown domain, got: {unknown:?}"
    );

    // Target.closeTarget cleans up cleanly.
    let closed = cdp
        .call(
            None,
            "Target.closeTarget",
            json!({ "targetId": target_id }),
            TIMEOUT,
        )
        .await
        .expect("Target.closeTarget");
    assert_eq!(closed["success"], true);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    fixture_task.abort();
}
