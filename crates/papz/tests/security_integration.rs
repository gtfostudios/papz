//! End-to-end adversarial security regression suite for `papz`.
//! Verifies URL scheme allowlists, path/symlink sandboxing, sensitive-file denylist,
//! 0600 private permissions on storage/HAR artifacts, and bounded regex DoS protection.

use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Mutex;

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

fn is_rejected(res: &Value) -> bool {
    res.get("error").is_some()
        || res
            .pointer("/result/isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

#[tokio::test]
async fn security_blocks_file_urls_path_traversal_symlinks_and_enforces_0600_perms() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Chromium,
        ..ResolvedConfig::default()
    };
    if cfg.chromium_path.is_none() {
        eprintln!("SKIP security_blocks_file_urls_path_traversal_symlinks_and_enforces_0600_perms: no Chromium on host");
        return;
    }
    for cap in [
        "storage", "config", "pdf", "network", "vision", "testing", "devtools",
    ] {
        cfg.capabilities.insert(cap.to_string());
    }
    cfg.output_dir = tmp_dir.path().to_path_buf();

    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    // 1. Disallowed URL schemes must be blocked before Chromium navigates.
    for bad_url in [
        "file:///etc/passwd",
        "chrome://settings",
        "view-source:https://example.com",
        "javascript:alert(1)",
    ] {
        let nav = call_tool(1, "browser_navigate", json!({ "url": bad_url }), &ctx, &reg).await;
        assert!(is_rejected(&nav), "URL '{bad_url}' MUST be rejected: {nav}");
    }

    // 2. Navigate to safe data: page for subsequent tests.
    let ok_nav = call_tool(
        2,
        "browser_navigate",
        json!({ "url": "data:text/html,<html><body><h1>Safe</h1><div id='drop'>Drop</div></body></html>" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        !is_rejected(&ok_nav),
        "safe data: navigation failed: {ok_nav}"
    );

    // 3. Output path traversal and sensitive targets must be rejected.
    for bad_path in ["/etc/cron.d/pwn.png", "../../../etc/pwn.png"] {
        let shot = call_tool(
            3,
            "browser_take_screenshot",
            json!({ "filename": bad_path }),
            &ctx,
            &reg,
        )
        .await;
        assert!(
            is_rejected(&shot),
            "screenshot to '{bad_path}' MUST be rejected: {shot}"
        );
    }

    // 4. Symlink escape inside allowed tmp_dir pointing to /etc/passwd must be blocked!
    #[cfg(unix)]
    {
        let symlink_path = tmp_dir.path().join("innocent.txt");
        let _ = std::os::unix::fs::symlink("/etc/passwd", &symlink_path);

        let drop_res = call_tool(
            4,
            "browser_drop",
            json!({ "target": "#drop", "paths": [symlink_path.to_string_lossy()] }),
            &ctx,
            &reg,
        )
        .await;
        assert!(
            is_rejected(&drop_res),
            "symlink to /etc/passwd MUST be blocked in browser_drop: {drop_res}"
        );

        let route_res = call_tool(
            5,
            "browser_route",
            json!({ "pattern": "**/leak", "bodyFile": symlink_path.to_string_lossy() }),
            &ctx,
            &reg,
        )
        .await;
        assert!(
            is_rejected(&route_res),
            "symlink to /etc/passwd MUST be blocked in browser_route(bodyFile): {route_res}"
        );

        let restore_res = call_tool(
            6,
            "browser_set_storage_state",
            json!({ "filename": symlink_path.to_string_lossy() }),
            &ctx,
            &reg,
        )
        .await;
        assert!(
            is_rejected(&restore_res),
            "symlink to /etc/passwd MUST be blocked in browser_set_storage_state: {restore_res}"
        );
    }

    // 5. Pathological regex in browser_find is rejected cleanly by bounded_regex.
    let dos_re = call_tool(
        7,
        "browser_find",
        json!({ "regex": "a{1000000}" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(
        is_rejected(&dos_re),
        "oversized regex MUST be rejected: {dos_re}"
    );

    // 6. Sensitive output files (storage_state & HAR) are written with 0600 permissions.
    let state_path = tmp_dir.path().join("state.json");
    let st_res = call_tool(
        8,
        "browser_storage_state",
        json!({ "filename": state_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_rejected(&st_res), "storage_state failed: {st_res}");

    let har_path = tmp_dir.path().join("net.har");
    let har_res = call_tool(
        9,
        "browser_network_export_har",
        json!({ "filename": har_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_rejected(&har_res), "export_har failed: {har_res}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let st_mode = std::fs::metadata(&state_path)
            .expect("stat state")
            .permissions()
            .mode()
            & 0o777;
        let har_mode = std::fs::metadata(&har_path)
            .expect("stat har")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            st_mode, 0o600,
            "storage_state must be 0600, got {:o}",
            st_mode
        );
        assert_eq!(
            har_mode, 0o600,
            "HAR export must be 0600, got {:o}",
            har_mode
        );
    }

    let _ = call_tool(10, "browser_close", json!({}), &ctx, &reg).await;
}
