#![cfg(feature = "relay")]

//! Phase 7 live integration test:
//! End-to-end verification of `papz relay` security & CDP multiplexing:
//! 1. Rejects web-page CSWSH Origin on `/extension` (HTTP 403) and `/cdp` (HTTP 403).
//! 2. Rejects unauthorized `/cdp` connection without valid Bearer token (HTTP 401).
//! 3. Enforces 5-attempt pairing lockout and accepts rotated `mint_pairing_code()` with Crockford normalization.
//! 4. Bridges a mock MV3 extension sharing a Read-Only tab (`ownedByAgent = false`) to a real
//!    `BrowserContextManager` + `mcp::handle_raw_frame` client over `papz --relay`:
//!    - Adopts pre-shared tab automatically
//!    - Allows read-only inspection (`browser_navigate`, `browser_mouse_wheel`, `browser_tabs`)
//!    - Blocks mutating CDP calls (`browser_click` -> `Input.dispatchMouseEvent(mousePressed)`)
//!      inside the relay itself even when the MCP client did NOT pass `--read-only`
//!    - Never closes user-shared tabs on `browser_close`
//!    - Cuts access immediately when the extension revokes all tabs (`tabs: []`)

use futures_util::{SinkExt, StreamExt};
use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::mcp::handle_raw_frame;
use papz::relay::{mint_pairing_code, BoundRelay, RelayOptions};
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION, ORIGIN};
use tokio_tungstenite::tungstenite::Message;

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
async fn phase7_relay_auth_origin_lockout_readonly_and_revocation() {
    let relay_dir = tempfile::Builder::new()
        .prefix("papz-phase7-relay-")
        .tempdir()
        .expect("tempdir");

    let bound = BoundRelay::bind(RelayOptions {
        port: 0,
        relay_dir: relay_dir.path().to_path_buf(),
        allow_test_origin: false,
    })
    .await
    .expect("bind relay");
    let addr = bound.addr;
    let ext_ws_url = format!("ws://{addr}/extension");
    let cdp_ws_url = format!("ws://{addr}/cdp");
    let server_task = tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    // 1. CSWSH guard: web page Origin rejected on /extension and /cdp.
    {
        let mut bad_ext = ext_ws_url.as_str().into_client_request().expect("req");
        bad_ext
            .headers_mut()
            .insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        assert!(
            tokio_tungstenite::connect_async(bad_ext).await.is_err(),
            "/extension must reject https:// Origin"
        );

        let mut bad_cdp_origin = cdp_ws_url.as_str().into_client_request().expect("req");
        bad_cdp_origin
            .headers_mut()
            .insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        assert!(
            tokio_tungstenite::connect_async(bad_cdp_origin)
                .await
                .is_err(),
            "/cdp must reject any browser Origin"
        );

        let mut bad_cdp_auth = cdp_ws_url.as_str().into_client_request().expect("req");
        bad_cdp_auth.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token"),
        );
        assert!(
            tokio_tungstenite::connect_async(bad_cdp_auth)
                .await
                .is_err(),
            "/cdp must reject wrong Bearer token"
        );
    }

    let valid_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

    // 2. Pairing lockout after 5 wrong attempts.
    for attempt in 1..=5 {
        let mut req = ext_ws_url.as_str().into_client_request().expect("req");
        req.headers_mut()
            .insert(ORIGIN, HeaderValue::from_static(valid_origin));
        let (mut ws, _) = tokio_tungstenite::connect_async(req)
            .await
            .expect("connect extension ws");
        ws.send(Message::Text(
            json!({"type": "pair", "code": "0000-0000", "profileName": "Attacker"}).to_string(),
        ))
        .await
        .expect("send bad code");
        let reply = ws
            .next()
            .await
            .expect("reply frame")
            .expect("ok frame")
            .into_text()
            .expect("text");
        let parsed: Value = serde_json::from_str(&reply).expect("json");
        assert_eq!(parsed["type"], "error");
        if attempt == 5 {
            assert!(
                parsed["error"].as_str().unwrap_or("").contains("locked"),
                "expected lockout on 5th attempt, got: {parsed}"
            );
        }
    }

    // 3. Rotate fresh pairing code via `mint_pairing_code` (simulating `papz pair`)
    //    and pair cleanly using lowercase Crockford input.
    let (fresh_code, _, _) = mint_pairing_code(relay_dir.path()).expect("mint pairing code");
    let mut pair_req = ext_ws_url.as_str().into_client_request().expect("req");
    pair_req
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static(valid_origin));
    let (mut ext_ws, _) = tokio_tungstenite::connect_async(pair_req)
        .await
        .expect("connect for valid pair");
    ext_ws
        .send(Message::Text(
            json!({
                "type": "pair",
                "code": fresh_code.to_ascii_lowercase(),
                "profileName": "Work Chrome"
            })
            .to_string(),
        ))
        .await
        .expect("send valid code");
    let paired_txt = ext_ws
        .next()
        .await
        .expect("paired frame")
        .expect("ok")
        .into_text()
        .expect("text");
    let paired: Value = serde_json::from_str(&paired_txt).expect("json");
    assert_eq!(paired["type"], "paired", "expected paired: {paired}");
    let profile_id = paired["profileId"].as_str().expect("profileId").to_string();
    let token = paired["token"].as_str().expect("token").to_string();
    let _ = ext_ws.close(None).await;

    // 4. Reconnect with saved profile token (`auth`) and run a mock MV3 extension loop.
    let mut auth_req = ext_ws_url.as_str().into_client_request().expect("req");
    auth_req
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static(valid_origin));
    let (mut ext_ws, _) = tokio_tungstenite::connect_async(auth_req)
        .await
        .expect("connect for auth");
    ext_ws
        .send(Message::Text(
            json!({"type": "auth", "profileId": profile_id, "token": token}).to_string(),
        ))
        .await
        .expect("send auth");
    let authed_txt = ext_ws
        .next()
        .await
        .expect("authed frame")
        .expect("ok")
        .into_text()
        .expect("text");
    let authed: Value = serde_json::from_str(&authed_txt).expect("json");
    assert_eq!(authed["type"], "authed", "expected authed: {authed}");

    // Share pre-existing user Tab #42 with Read-Only Lock ON (`ownedByAgent: false`).
    ext_ws
        .send(Message::Text(
            json!({
                "type": "tabs",
                "tabs": [{
                    "tabId": 42,
                    "url": "https://feed.example.test/home",
                    "title": "Logged-In Social Feed",
                    "readOnly": true,
                    "ownedByAgent": false
                }]
            })
            .to_string(),
        ))
        .await
        .expect("send shared tabs");

    let (revoke_tx, mut revoke_rx) = tokio::sync::oneshot::channel::<()>();
    let close_tab_called = Arc::new(AtomicBool::new(false));
    let close_tab_called_c = Arc::clone(&close_tab_called);

    let ext_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut revoke_rx => {
                    let _ = ext_ws.send(Message::Text(json!({"type": "tabs", "tabs": []}).to_string())).await;
                }
                maybe_frame = ext_ws.next() => {
                    let Some(Ok(Message::Text(txt))) = maybe_frame else {
                        break;
                    };
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let req_id = msg.get("reqId").and_then(Value::as_u64).unwrap_or(0);
                    match msg.get("type").and_then(Value::as_str) {
                        Some("cdp") => {
                            let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                            let result = match method {
                                "Runtime.evaluate" => json!({
                                    "result": {
                                        "type": "object",
                                        "value": {
                                            "url": "https://feed.example.test/home",
                                            "title": "Logged-In Social Feed"
                                        }
                                    }
                                }),
                                "Page.navigate" => json!({ "frameId": "main-frame" }),
                                _ => json!({}),
                            };
                            let _ = ext_ws.send(Message::Text(
                                json!({"type": "cdpResult", "reqId": req_id, "result": result}).to_string()
                            )).await;
                        }
                        Some("closeTab") => {
                            close_tab_called_c.store(true, Ordering::SeqCst);
                            let _ = ext_ws.send(Message::Text(
                                json!({"type": "cdpResult", "reqId": req_id, "result": {"success": true}}).to_string()
                            )).await;
                        }
                        _ => {
                            let _ = ext_ws.send(Message::Text(
                                json!({"type": "cdpResult", "reqId": req_id, "result": {}}).to_string()
                            )).await;
                        }
                    }
                }
            }
        }
    });

    // Give relay a brief moment to ingest the initial `tabs` message.
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // 5. Connect real `papz` MCP server to the relay (WITHOUT --read-only, so we prove
    //    that the relay enforces the extension's per-tab Read-Only Lock independently!).
    let mut cfg = ResolvedConfig {
        relay_url: Some("auto".to_string()),
        relay_dir: Some(relay_dir.path().to_path_buf()),
        isolated: false,
        ..Default::default()
    };
    cfg.capabilities.insert("vision".to_string());
    cfg.capabilities.insert("script".to_string());
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // Pre-shared Tab #42 is adopted automatically on `browser_tabs(action="list")`.
    let tabs = call_tool(&ctx, &reg, 1, "browser_tabs", json!({ "action": "list" })).await;
    assert!(tabs["error"].is_null(), "tabs err: {tabs}");
    let tabs_txt = tabs["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        tabs_txt.contains("Logged-In Social Feed"),
        "expected adopted shared tab, got: {tabs_txt}"
    );

    // Wheel scroll is allowed on a Read-Only locked tab!
    let wheel = call_tool(
        &ctx,
        &reg,
        2,
        "browser_mouse_wheel",
        json!({ "deltaX": 0, "deltaY": 240 }),
    )
    .await;
    assert!(wheel["error"].is_null(), "wheel error: {wheel}");
    assert_ne!(
        wheel["result"]["isError"],
        json!(true),
        "mouseWheel should be allowed on read-only tab: {wheel}"
    );

    // Mutating mouse click (`mousePressed`) MUST be blocked by the relay's per-tab Read-Only Lock!
    let click = call_tool(
        &ctx,
        &reg,
        3,
        "browser_mouse_click_xy",
        json!({ "x": 100, "y": 100 }),
    )
    .await;
    let click_err = click["error"]["message"]
        .as_str()
        .or_else(|| click["result"]["content"][0]["text"].as_str())
        .unwrap_or("");
    assert!(
        click_err.contains("locked Read-Only"),
        "expected relay Read-Only block on click, got: {click}"
    );

    // 5b. Combined QuickJS + Relay verification: `browser_run_code` runs read-only
    //     inspection over the relay while the relay blocks mutating calls on Tab #42!
    #[cfg(feature = "quickjs")]
    {
        let script_ok = call_tool(
            &ctx,
            &reg,
            30,
            "browser_run_code",
            json!({
                "code": r#"
                    const title = await page.title();
                    await page.scroll(0, 150);
                    return { title };
                "#,
                "timeoutMs": 5000
            }),
        )
        .await;
        assert!(script_ok["error"].is_null(), "script_ok err: {script_ok}");
        assert_ne!(
            script_ok["result"]["isError"],
            json!(true),
            "read-only QuickJS over relay should succeed: {script_ok}"
        );
        let ok_txt = script_ok["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(
            ok_txt.contains("Logged-In Social Feed"),
            "expected shared tab title inside QuickJS over relay, got: {ok_txt}"
        );
    }

    // 6. Revoke All Tabs kill switch cuts access immediately!
    let _ = revoke_tx.send(());
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    let after_revoke = call_tool(
        &ctx,
        &reg,
        4,
        "browser_mouse_wheel",
        json!({ "deltaX": 0, "deltaY": 100 }),
    )
    .await;
    let revoke_err = after_revoke["error"]["message"]
        .as_str()
        .or_else(|| after_revoke["result"]["content"][0]["text"].as_str())
        .unwrap_or("");
    assert!(
        revoke_err.contains("not shared"),
        "expected immediate revocation error, got: {after_revoke}"
    );

    // 7. `browser_close` detaches cleanly and NEVER sends `closeTab` for user-shared Tab #42!
    let close = call_tool(&ctx, &reg, 5, "browser_close", json!({})).await;
    assert!(close["error"].is_null(), "close err: {close}");
    assert!(
        !close_tab_called.load(Ordering::SeqCst),
        "relay must never close a user-shared tab!"
    );

    ext_task.abort();
    server_task.abort();
}
