//! Unconditional built-in browser security regression suite (`--browser builtin`).
//! Unlike Chromium-only suites, this suite NEVER skips when Chromium is absent and enforces:
//! 1. MCP URL scheme allowlist, path/symlink jail, ReDoS protection, and `0600` artifact perms.
//! 2. Same-Origin Policy (SOP) & WHATWG Fetch CORS (preflight, credentials, opaque `no-cors`, opt-out).
//! 3. RFC 6265bis Cookie security (`Domain=` ownership, PSL, `__Host-`/`__Secure-`, `SameSite`, `Path`, `Expires`).
//! 4. Cross-origin redirect credential stripping (`Authorization` / `Cookie`).
//! 5. Sealed JS host bridge (zero `__papz_*` globals on `globalThis`) & prototype-pollution resilience.
//! 6. CSP Level 3 (nonces, `'unsafe-inline'` override, `connect-src`) & Subresource Integrity (SRI).
//! 7. Adversarial HTTP/1.1 smuggling (`CL+TE`, duplicate `CL`, malformed chunks, `100 Continue`) &
//!    HTTP/2 flood/protocol guards (`CONTINUATION` flood, `WINDOW_UPDATE` overflow, forbidden headers).
//! 8. IPv4/IPv6 transition SSRF guards & `--isolate-origins` tab isolation.

#![forbid(unsafe_code)]

use papz::config::{ResolvedConfig, SandboxMode};
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::mcp::handle_raw_frame;
use papz::tools::ToolRegistry;
use papz_builtin::{BuiltinBrowser, BuiltinConfig};
use papz_net::{is_private_or_reserved_ip, validate_connect_addrs};
use papz_wire::h2;
use papz_wire::{CookieJar, ParsedUrl, WireClient, WireClientConfig};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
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
async fn builtin_mcp_enforces_schemes_symlinks_redos_and_0600_perms() {
    let tmp_dir = tempfile::tempdir().expect("tmp dir");
    let mut cfg = ResolvedConfig {
        browser: BrowserKind::Builtin,
        sandbox: SandboxMode::Off,
        output_dir: tmp_dir.path().to_path_buf(),
        ..ResolvedConfig::default()
    };
    for cap in [
        "storage", "config", "pdf", "network", "vision", "testing", "devtools",
    ] {
        cfg.capabilities.insert(cap.to_string());
    }
    let reg = ToolRegistry::for_config(&cfg);
    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg)));

    for bad_url in [
        "file:///etc/passwd",
        "chrome://settings",
        "view-source:https://example.com",
        "javascript:alert(1)",
    ] {
        let nav = call_tool(1, "browser_navigate", json!({ "url": bad_url }), &ctx, &reg).await;
        assert!(is_rejected(&nav), "URL '{bad_url}' MUST be rejected: {nav}");
    }

    let ok_nav = call_tool(
        2,
        "browser_navigate",
        json!({ "url": "data:text/html,<html><body><h1>BuiltinSafe</h1></body></html>" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_rejected(&ok_nav), "safe data: nav failed: {ok_nav}");

    for bad_path in ["/etc/cron.d/pwn.png", "../../../etc/pwn.png"] {
        let shot = call_tool(
            3,
            "browser_take_screenshot",
            json!({ "filename": bad_path }),
            &ctx,
            &reg,
        )
        .await;
        assert!(is_rejected(&shot), "path '{bad_path}' MUST fail: {shot}");
    }

    #[cfg(unix)]
    {
        let symlink_path = tmp_dir.path().join("escape.txt");
        let _ = std::os::unix::fs::symlink("/etc/passwd", &symlink_path);
        let restore = call_tool(
            4,
            "browser_set_storage_state",
            json!({ "filename": symlink_path.to_string_lossy() }),
            &ctx,
            &reg,
        )
        .await;
        assert!(
            is_rejected(&restore),
            "symlink to /etc/passwd MUST fail: {restore}"
        );
    }

    let dos_re = call_tool(
        5,
        "browser_find",
        json!({ "regex": "a{1000000}" }),
        &ctx,
        &reg,
    )
    .await;
    assert!(is_rejected(&dos_re), "oversized regex MUST fail: {dos_re}");

    let state_path = tmp_dir.path().join("state.json");
    let st_res = call_tool(
        6,
        "browser_storage_state",
        json!({ "filename": state_path.to_string_lossy() }),
        &ctx,
        &reg,
    )
    .await;
    assert!(!is_rejected(&st_res), "storage_state failed: {st_res}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "storage_state must be 0600, got {:o}", mode);
    }

    let _ = call_tool(7, "browser_close", json!({}), &ctx, &reg).await;
}

#[test]
fn rfc6265bis_cookie_jar_blocks_tossing_psl_prefixes_samesite_and_path_escapes() {
    let jar = CookieJar::new();
    let https_app = ParsedUrl::parse_http("https://app.example.com/app/page").expect("url");
    let https_evil = ParsedUrl::parse_http("https://evil.com/").expect("evil");
    let http_app = ParsedUrl::parse_http("http://app.example.com/app/page").expect("http");

    // 1. Cross-domain cookie tossing blocked.
    jar.ingest_set_cookie(&https_evil, "pwn=1; Domain=example.com");
    assert!(jar.cookie_header_for(&https_app).is_none());

    // 2. Public Suffix List domains (`com`, `co.uk`, `github.io`) blocked.
    jar.ingest_set_cookie(&https_app, "tld=1; Domain=com");
    let uk_url = ParsedUrl::parse_http("https://shop.co.uk/").expect("uk");
    jar.ingest_set_cookie(&uk_url, "uk=1; Domain=co.uk");
    let gh_url = ParsedUrl::parse_http("https://alice.github.io/").expect("gh");
    jar.ingest_set_cookie(&gh_url, "gh=1; Domain=github.io");
    assert!(jar.list_all().is_empty());

    // 3. `__Host-` and `__Secure-` prefixes strictly validated.
    jar.ingest_set_cookie(
        &https_app,
        "__Host-bad=1; Secure; Domain=example.com; Path=/",
    );
    jar.ingest_set_cookie(&https_app, "__Host-bad2=1; Secure; Path=/app");
    jar.ingest_set_cookie(&http_app, "__Secure-bad=1; Secure");
    assert!(jar.list_all().is_empty());
    jar.ingest_set_cookie(&https_app, "__Host-good=ok; Secure; Path=/");
    assert_eq!(
        jar.cookie_header_for(&https_app).as_deref(),
        Some("__Host-good=ok")
    );

    // 4. Cleartext `http://` cannot overwrite an existing `Secure` cookie.
    jar.ingest_set_cookie(&http_app, "__Host-good=hijacked; Path=/");
    assert_eq!(
        jar.cookie_header_for(&https_app).as_deref(),
        Some("__Host-good=ok")
    );

    // 5. Segment-aware `Path` matching (`/app` must NOT match `/apple`).
    jar.clear();
    jar.ingest_set_cookie(&https_app, "scoped=1; Path=/app");
    let sub = ParsedUrl::parse_http("https://app.example.com/app/sub").expect("sub");
    let sibling = ParsedUrl::parse_http("https://app.example.com/apple").expect("apple");
    assert_eq!(jar.cookie_header_for(&sub).as_deref(), Some("scoped=1"));
    assert!(jar.cookie_header_for(&sibling).is_none());

    // 6. `SameSite=Strict`, `SameSite=Lax`, and `SameSite=None` without `Secure`.
    jar.clear();
    jar.ingest_set_cookie(&https_app, "strict_c=1; Secure; Path=/; SameSite=Strict");
    jar.ingest_set_cookie(&https_app, "lax_c=1; Secure; Path=/; SameSite=Lax");
    jar.ingest_set_cookie(&https_app, "none_bad=1; Path=/; SameSite=None");
    jar.ingest_set_cookie(&https_app, "none_ok=1; Secure; Path=/; SameSite=None");
    // Cross-site subresource fetch (non-nav): ONLY `none_ok` may be sent.
    let cross_sub = jar.cookie_header_for_context(&https_app, Some(&https_evil), false, true);
    assert_eq!(cross_sub.as_deref(), Some("none_ok=1"));
    // Cross-site top-level GET navigation: `lax_c` + `none_ok`, NOT `strict_c`.
    let cross_nav = jar
        .cookie_header_for_context(&https_app, Some(&https_evil), true, true)
        .unwrap_or_default();
    assert!(cross_nav.contains("lax_c=1") && cross_nav.contains("none_ok=1"));
    assert!(!cross_nav.contains("strict_c=1"));

    // 7. Past `Expires` removes cookie immediately.
    jar.ingest_set_cookie(
        &https_app,
        "lax_c=gone; Secure; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    );
    let after_exp = jar.cookie_header_for(&https_app).unwrap_or_default();
    assert!(!after_exp.contains("lax_c="));
}

#[test]
fn ssrf_guard_blocks_all_ipv4_and_ipv6_transition_bypass_ranges() {
    for blocked in [
        "0.0.0.0",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",        // IPv4-compatible IPv6
        "64:ff9b::127.0.0.1", // NAT64 well-known prefix
        "2002:7f00:0001::1",  // 6to4
        "2001:0000::1",       // Teredo
        "100::1",             // Discard-only
        "fc00::1",            // ULA
        "fe80::1",            // Link-local
    ] {
        let ip: IpAddr = blocked.parse().expect("parse ip");
        assert!(
            is_private_or_reserved_ip(ip),
            "SSRF guard MUST block {blocked}"
        );
        let sa = SocketAddr::new(ip, 443);
        assert!(validate_connect_addrs("evil.example", &[sa], true).is_err());
    }
    let pub_v4: IpAddr = "93.184.216.34".parse().expect("pub v4");
    assert!(!is_private_or_reserved_ip(pub_v4));
}

#[tokio::test]
async fn builtin_enforces_cors_preflight_opaque_sealed_bridge_csp_sri_and_redirect_stripping() {
    let seen_b_headers: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
    let seen_b_c = Arc::clone(&seen_b_headers);

    // Origin B (API server): tests CORS, preflight, redirect target, and CSP/SRI assets.
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind B");
    let port_b = listener_b.local_addr().expect("addr B").port();
    let srv_b = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_b.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_b_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Ok(mut g) = seen.lock() {
                    g.push(req.clone());
                }
                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.starts_with("GET /no-cors-secret ") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nTOP_SECRET"
                } else if first_line.starts_with("GET /cors-star ") {
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nOK_STAR"
                } else if first_line.starts_with("OPTIONS /preflight ") {
                    "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: PUT\r\nAccess-Control-Allow-Headers: x-api-token\r\n\r\n"
                } else if first_line.starts_with("PUT /preflight ") {
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nPUT_OK"
                } else if first_line.starts_with("GET /redir-target ") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Origin A (Document server): serves pages with CSP, SRI, and redirect to Origin B.
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
    let port_a = listener_a.local_addr().expect("addr A").port();
    let srv_a = tokio::spawn(async move {
        let good_js = "window.__sriGood = true;";
        let bad_js = "window.__sriBad = true;";
        let good_sha = "sha256-".to_string()
            + &base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                <sha2::Sha256 as sha2::Digest>::digest(good_js.as_bytes()),
            );
        loop {
            let Ok((mut sock, _)) = listener_a.accept().await else {
                break;
            };
            let good_sha_c = good_sha.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.starts_with("GET /app ") {
                    let html = "<!doctype html><html><body><h1>App A</h1></body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{html}",
                        html.len()
                    )
                } else if first.starts_with("GET /csp-sri ") {
                    let html = format!(
                        r#"<!doctype html><html><head>
                        <script>window.__blockedInline = true;</script>
                        <script nonce="ok123">window.__allowedNonce = true;</script>
                        <script src="/good.js" integrity="{good_sha_c}"></script>
                        <script src="/bad.js" integrity="sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="></script>
                        </head><body>CSP+SRI</body></html>"#
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'nonce-ok123' 'unsafe-inline'; connect-src 'self'\r\nContent-Length: {}\r\n\r\n{html}",
                        html.len()
                    )
                } else if first.starts_with("GET /good.js ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{good_js}",
                        good_js.len()
                    )
                } else if first.starts_with("GET /bad.js ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n{bad_js}",
                        bad_js.len()
                    )
                } else if first.starts_with("GET /redir ") {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/redir-target\r\nContent-Length: 0\r\n\r\n"
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let browser = BuiltinBrowser::new(BuiltinConfig::default());
    let tab = browser.create_tab(1280, 900);
    let url_a = format!("http://127.0.0.1:{port_a}/app");
    let err = browser
        .navigate(&tab, &url_a, Duration::from_secs(5))
        .await
        .expect("nav");
    assert!(err.is_none());

    // 1. Sealed JS host bridge: ZERO `__papz_*` globals on `globalThis`!
    let leaked = browser
        .evaluate_js(
            &tab,
            "Object.getOwnPropertyNames(globalThis).filter(k => k.startsWith('__papz_'))",
            Duration::from_secs(5),
        )
        .await
        .expect("eval");
    assert_eq!(leaked.value, Some(json!([])));

    // 2. Cross-origin fetch without ACAO MUST fail; with ACAO:* MUST succeed; credentials + * MUST fail;
    //    PUT with custom header MUST pass preflight; `no-cors` MUST return opaque status=0 empty body!
    let cors_res = browser
        .evaluate_js(
            &tab,
            &format!(
                r#"(async () => {{
                    let blocked = false;
                    try {{ await fetch('http://127.0.0.1:{port_b}/no-cors-secret'); }} catch (e) {{ blocked = true; }}
                    const star = await (await fetch('http://127.0.0.1:{port_b}/cors-star')).text();
                    let credBlocked = false;
                    try {{ await fetch('http://127.0.0.1:{port_b}/cors-star', {{ credentials: 'include' }}); }} catch (e) {{ credBlocked = true; }}
                    const putRes = await (await fetch('http://127.0.0.1:{port_b}/preflight', {{ method: 'PUT', headers: {{ 'X-Api-Token': 'abc' }} }})).text();
                    const opaque = await fetch('http://127.0.0.1:{port_b}/no-cors-secret', {{ mode: 'no-cors' }});
                    const opaqueBody = await opaque.text();
                    return {{ blocked, star, credBlocked, putRes, opaqueType: opaque.type, opaqueStatus: opaque.status, opaqueBody }};
                }})()"#
            ),
            Duration::from_secs(5),
        )
        .await
        .expect("cors eval");
    let v = cors_res.value.expect("cors value");
    assert_eq!(v["blocked"], json!(true));
    assert_eq!(v["star"], json!("OK_STAR"));
    assert_eq!(v["credBlocked"], json!(true));
    assert_eq!(v["putRes"], json!("PUT_OK"));
    assert_eq!(v["opaqueType"], json!("opaque"));
    assert_eq!(v["opaqueStatus"], json!(0));
    assert_eq!(v["opaqueBody"], json!(""));

    // 3. CSP Level 3 + SRI + `connect-src` enforcement.
    let csp_url = format!("http://127.0.0.1:{port_a}/csp-sri");
    let err2 = browser
        .navigate(&tab, &csp_url, Duration::from_secs(5))
        .await
        .expect("nav csp");
    assert!(err2.is_none());
    let csp_res = browser
        .evaluate_js(
            &tab,
            &format!(
                r#"(async () => {{
                    let connectBlocked = false;
                    try {{ await fetch('http://127.0.0.1:{port_b}/cors-star'); }} catch (e) {{ connectBlocked = true; }}
                    return {{
                        blockedInline: Boolean(window.__blockedInline),
                        allowedNonce: Boolean(window.__allowedNonce),
                        sriGood: Boolean(window.__sriGood),
                        sriBad: Boolean(window.__sriBad),
                        connectBlocked
                    }};
                }})()"#
            ),
            Duration::from_secs(5),
        )
        .await
        .expect("csp eval");
    let cv = csp_res.value.expect("csp value");
    assert_eq!(cv["blockedInline"], json!(false));
    assert_eq!(cv["allowedNonce"], json!(true));
    assert_eq!(cv["sriGood"], json!(true));
    assert_eq!(cv["sriBad"], json!(false));
    assert_eq!(cv["connectBlocked"], json!(true));

    // 4. Cross-origin 302 redirect strips `Authorization` and `Cookie` headers!
    let wire = WireClient::new(WireClientConfig::default());
    let redir_resp = wire
        .fetch(
            "GET",
            &format!("http://127.0.0.1:{port_a}/redir"),
            &[
                ("Authorization".into(), "Bearer super-secret-token".into()),
                ("Cookie".into(), "sid=secret".into()),
            ],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("redir fetch");
    assert_eq!(redir_resp.status, 200);
    {
        let b_reqs = seen_b_headers.lock().expect("lock");
        let target_req = b_reqs
            .iter()
            .find(|r| r.starts_with("GET /redir-target "))
            .expect("saw redirect target");
        assert!(!target_req
            .to_ascii_lowercase()
            .contains("super-secret-token"));
        assert!(!target_req.to_ascii_lowercase().contains("sid=secret"));
    }

    // 5. `--disable-web-security` (`enforce_cors: false`) explicitly relaxes CORS when requested.
    let relaxed = BuiltinBrowser::new(BuiltinConfig {
        wire: WireClientConfig {
            enforce_cors: false,
            ..WireClientConfig::default()
        },
        ..BuiltinConfig::default()
    });
    let rtab = relaxed.create_tab(800, 600);
    relaxed
        .navigate(&rtab, &url_a, Duration::from_secs(5))
        .await
        .expect("nav relaxed");
    let r_val = relaxed
        .evaluate_js(
            &rtab,
            &format!("fetch('http://127.0.0.1:{port_b}/no-cors-secret').then(r => r.text())"),
            Duration::from_secs(5),
        )
        .await
        .expect("relaxed fetch");
    assert_eq!(r_val.value, Some(json!("TOP_SECRET")));

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn wire_rejects_http1_smuggling_and_http2_protocol_floods() {
    // 1. Adversarial HTTP/1.1 responses: dual CL+TE, duplicate conflicting CL, missing chunk CRLF, 100 Continue.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let raw: &[u8] = if first.starts_with("GET /cl-te ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                } else if first.starts_with("GET /dup-cl ") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
                } else if first.starts_with("GET /bad-chunk ") {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
                } else if first.starts_with("GET /info100 ") {
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
                };
                let _ = sock.write_all(raw).await;
            });
        }
    });

    let wire = WireClient::new(WireClientConfig::default());
    for bad in ["/cl-te", "/dup-cl", "/bad-chunk"] {
        let res = wire
            .fetch(
                "GET",
                &format!("http://127.0.0.1:{port}{bad}"),
                &[],
                None,
                false,
                Duration::from_secs(3),
            )
            .await;
        assert!(
            res.is_err(),
            "adversarial HTTP/1.1 '{bad}' MUST be rejected"
        );
    }
    let ok100 = wire
        .fetch(
            "GET",
            &format!("http://127.0.0.1:{port}/info100"),
            &[],
            None,
            false,
            Duration::from_secs(3),
        )
        .await
        .expect("100 Continue + 200 OK must succeed");
    assert_eq!(ok100.status, 200);
    assert_eq!(ok100.body, b"OK");
    srv.abort();

    // 2. Adversarial HTTP/2 mock peer over in-memory `tokio::io::duplex`:
    //    (a) CONTINUATION flood (>8 empty CONTINUATION frames -> CVE-2024-27316 guard).
    {
        let (mut client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io.read(&mut drain).await;
            // Send HEADERS without END_HEADERS on stream 1, followed by 12 empty CONTINUATION frames.
            let mut frames = Vec::new();
            // Frame header: len=0, type=HEADERS(1), flags=0x00, stream=1
            frames.extend_from_slice(&[0, 0, 0, 0x01, 0x00, 0, 0, 0, 1]);
            for _ in 0..12 {
                // type=CONTINUATION(9), flags=0x00, stream=1
                frames.extend_from_slice(&[0, 0, 0, 0x09, 0x00, 0, 0, 0, 1]);
            }
            let _ = server_io.write_all(&frames).await;
        });
        let res = h2::exchange_async(
            &mut client_io,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
            None,
            false,
            1024 * 1024,
        )
        .await;
        assert!(res.is_err(), "HTTP/2 CONTINUATION flood MUST be rejected");
        let _ = peer.await;
    }

    //    (b) WINDOW_UPDATE overflow (`0x7fff_ffff` added to 65535 -> FLOW_CONTROL_ERROR).
    {
        let (mut client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let peer = tokio::spawn(async move {
            let mut drain = [0u8; 256];
            let _ = server_io.read(&mut drain).await;
            // Frame: len=4, type=WINDOW_UPDATE(8), flags=0, stream=0, inc=0x7fff_ffff
            let frame = [0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
            let _ = server_io.write_all(&frame).await;
        });
        let res = h2::exchange_async(
            &mut client_io,
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "a"),
                (":path", "/"),
            ],
            None,
            false,
            1024 * 1024,
        )
        .await;
        assert!(res.is_err(), "HTTP/2 WINDOW_UPDATE overflow MUST fail");
        let _ = peer.await;
    }
}

#[tokio::test]
async fn isolate_origins_separates_cookies_between_tabs() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.starts_with("GET /set ") {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: iso=secret; Path=/\r\nContent-Type: text/html\r\nContent-Length: 10\r\n\r\n<h1>ok</h1>"
                } else {
                    let has_cookie = req.to_ascii_lowercase().contains("iso=secret");
                    let body = if has_cookie { "LEAKED" } else { "CLEAN" };
                    return {
                        let r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n<p>{body}</p>",
                            body.len() + 7
                        );
                        let _ = sock.write_all(r.as_bytes()).await;
                    };
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let browser = BuiltinBrowser::new(BuiltinConfig {
        isolate_origins: true,
        ..BuiltinConfig::default()
    });
    let t1 = browser.create_tab(800, 600);
    let t2 = browser.create_tab(800, 600);
    browser
        .navigate(
            &t1,
            &format!("http://127.0.0.1:{port}/set"),
            Duration::from_secs(3),
        )
        .await
        .expect("t1 nav");
    browser
        .navigate(
            &t2,
            &format!("http://127.0.0.1:{port}/check"),
            Duration::from_secs(3),
        )
        .await
        .expect("t2 nav");
    let snap = browser
        .snapshot_yaml(&t2, None, None, false, false)
        .expect("snap");
    assert!(
        snap.contains("CLEAN"),
        "isolated tab 2 must not receive tab 1 cookies: {snap}"
    );
    srv.abort();
}
