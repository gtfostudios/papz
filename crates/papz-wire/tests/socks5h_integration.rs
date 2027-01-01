//! Loopback mock-SOCKS5h integration tests for `papz-wire`.
//! Verifies RFC 1928/1929 protocol framing, remote DNS (`ATYP=0x03`), IPv4/IPv6/domain `ATYP`,
//! error reply codes, oversized/CRLF/NUL rejection, connect-time SSRF enforcement (including
//! cross-hop redirects), and TLS-over-SOCKS5h (`https://` + `wss://`) tunnel wiring.

#![forbid(unsafe_code)]

use papz_wire::socks5::{
    socks5h_connect, socks5h_handshake, Socks5Auth, Socks5BoundAddr, Socks5ReplyCode, Socks5Target,
    Socks5hProxy,
};
use papz_wire::{WireClient, WireClientConfig, WireError};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedConnect {
    atyp: u8,
    host: String,
    port: u16,
    auth: Option<(String, String)>,
}

#[derive(Clone)]
enum MockProxyBehavior {
    TunnelTo(SocketAddr),
    ReplyCode(u8),
    TunnelWithBoundAddr {
        forward: SocketAddr,
        bound: Socks5BoundAddr,
    },
    ForceMethod(u8),
}

struct MockSocks5Server {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    recorded: Arc<Mutex<Vec<RecordedConnect>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockSocks5Server {
    async fn spawn(
        expected_auth: Option<(String, String)>,
        behavior: MockProxyBehavior,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock socks5");
        let addr = listener.local_addr().expect("local_addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let conns_c = Arc::clone(&connections);
        let rec_c = Arc::clone(&recorded);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                conns_c.fetch_add(1, Ordering::SeqCst);
                let expected_auth = expected_auth.clone();
                let behavior = behavior.clone();
                let rec = Arc::clone(&rec_c);
                tokio::spawn(async move {
                    let _ = handle_mock_socks5(&mut client, expected_auth, behavior, rec).await;
                });
            }
        });

        Self {
            addr,
            connections,
            recorded,
            _task: task,
        }
    }

    fn url_no_auth(&self) -> String {
        format!("socks5h://{}", self.addr)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn recorded(&self) -> Vec<RecordedConnect> {
        self.recorded.lock().expect("lock").clone()
    }
}

async fn handle_mock_socks5(
    client: &mut TcpStream,
    expected_auth: Option<(String, String)>,
    behavior: MockProxyBehavior,
    recorded: Arc<Mutex<Vec<RecordedConnect>>>,
) -> std::io::Result<()> {
    // 1. Read client greeting.
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    client.read_exact(&mut methods).await?;

    if let MockProxyBehavior::ForceMethod(forced) = behavior {
        client.write_all(&[0x05, forced]).await?;
        client.flush().await?;
        return Ok(());
    }

    // 2. Method selection & optional RFC 1929 auth.
    let mut got_auth: Option<(String, String)> = None;
    if let Some((exp_u, exp_p)) = expected_auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            client.flush().await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;
        client.flush().await?;

        let mut auth_hdr = [0u8; 2];
        client.read_exact(&mut auth_hdr).await?;
        if auth_hdr[0] != 0x01 {
            return Ok(());
        }
        let mut ubuf = vec![0u8; usize::from(auth_hdr[1])];
        client.read_exact(&mut ubuf).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; usize::from(plen[0])];
        client.read_exact(&mut pbuf).await?;

        let u = String::from_utf8_lossy(&ubuf).into_owned();
        let p = String::from_utf8_lossy(&pbuf).into_owned();
        got_auth = Some((u.clone(), p.clone()));

        if u != exp_u || p != exp_p {
            client.write_all(&[0x01, 0x01]).await?;
            client.flush().await?;
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;
        client.flush().await?;
    } else {
        if !methods.contains(&0x00) {
            client.write_all(&[0x05, 0xFF]).await?;
            client.flush().await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x00]).await?;
        client.flush().await?;
    }

    // 3. Read CONNECT request.
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }
    let atyp = req_hdr[3];
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let mut d = vec![0u8; usize::from(l[0])];
            client.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).into_owned()
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    recorded.lock().expect("lock").push(RecordedConnect {
        atyp,
        host,
        port,
        auth: got_auth,
    });

    // 4. Send reply & optionally tunnel bytes to mock upstream.
    match behavior {
        MockProxyBehavior::ReplyCode(code) => {
            client
                .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            client.flush().await?;
        }
        MockProxyBehavior::TunnelTo(forward) => {
            let mut upstream = TcpStream::connect(forward).await?;
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            client.flush().await?;
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
        }
        MockProxyBehavior::TunnelWithBoundAddr { forward, bound } => {
            let mut upstream = TcpStream::connect(forward).await?;
            let mut rep = vec![0x05, 0x00, 0x00];
            match bound {
                Socks5BoundAddr::Ipv4(ip, p) => {
                    rep.push(0x01);
                    rep.extend_from_slice(&ip.octets());
                    rep.extend_from_slice(&p.to_be_bytes());
                }
                Socks5BoundAddr::Domain(dom, p) => {
                    rep.push(0x03);
                    rep.push(dom.len() as u8);
                    rep.extend_from_slice(dom.as_bytes());
                    rep.extend_from_slice(&p.to_be_bytes());
                }
                Socks5BoundAddr::Ipv6(ip, p) => {
                    rep.push(0x04);
                    rep.extend_from_slice(&ip.octets());
                    rep.extend_from_slice(&p.to_be_bytes());
                }
            }
            client.write_all(&rep).await?;
            client.flush().await?;
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
        }
        MockProxyBehavior::ForceMethod(_) => {}
    }
    Ok(())
}

async fn spawn_echo_http_server(
    response_bytes: Vec<u8>,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("http addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let resp = response_bytes.clone();
            let seen_req = Arc::clone(&seen_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    seen_req.lock().expect("lock").push(req);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    (addr, seen, task)
}

#[tokio::test]
async fn socks5h_no_auth_routes_http_with_remote_dns_atyp03() {
    let body = r#"{"proxied":true}"#;
    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (http_addr, seen_reqs, _http_task) = spawn_echo_http_server(raw_resp.into_bytes()).await;
    let proxy = MockSocks5Server::spawn(None, MockProxyBehavior::TunnelTo(http_addr)).await;

    // Enable `block_private_networks: true` to confirm the explicitly configured loopback proxy
    // is permitted while public `.invalid` remote DNS targets route cleanly with zero local DNS.
    let cfg = WireClientConfig {
        block_private_networks: true,
        proxy_url: Some(proxy.url_no_auth()),
        ..WireClientConfig::default()
    };
    let wire = WireClient::new(cfg);

    let resp = wire
        .fetch(
            "GET",
            "http://remote-only.invalid:8080/hello?a=1",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("proxied HTTP GET should succeed without local DNS");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, body.as_bytes());
    assert_eq!(proxy.connections(), 1);

    let rec = proxy.recorded();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].atyp, 0x03, "MUST use ATYP=0x03 remote DNS");
    assert_eq!(rec[0].host, "remote-only.invalid");
    assert_eq!(rec[0].port, 8080);
    assert_eq!(rec[0].auth, None);

    let reqs = seen_reqs.lock().expect("lock");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].contains("GET /hello?a=1 HTTP/1.1\r\n"));
    assert!(reqs[0].contains("Host: remote-only.invalid:8080\r\n"));
}

#[tokio::test]
async fn socks5h_rfc1929_user_pass_auth_success_and_rejections() {
    let raw_resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\nConnection: close\r\n\r\nauthed!"
            .to_vec();
    let (http_addr, _seen, _http_task) = spawn_echo_http_server(raw_resp).await;
    let proxy = MockSocks5Server::spawn(
        Some(("user@corp".into(), "p:ss!word".into())),
        MockProxyBehavior::TunnelTo(http_addr),
    )
    .await;

    // 1. Valid percent-encoded RFC 1929 credentials succeed.
    let auth_url = format!(
        "socks5h://user%40corp:p%3Ass%21word@{}",
        proxy.addr
    );
    let wire = WireClient::new(WireClientConfig::default())
        .with_proxy_url(&auth_url)
        .expect("parse auth proxy");
    let resp = wire
        .fetch(
            "GET",
            "http://auth-target.invalid/ok",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("authenticated SOCKS5h fetch");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"authed!");
    let rec = proxy.recorded();
    assert_eq!(rec.len(), 1);
    assert_eq!(
        rec[0].auth,
        Some(("user@corp".to_string(), "p:ss!word".to_string()))
    );

    // 2. Wrong password is rejected by the proxy.
    let wrong_url = format!("socks5h://user%40corp:wrongpass@{}", proxy.addr);
    let wire_wrong = WireClient::new(WireClientConfig::default().with_proxy_url(wrong_url));
    let err = wire_wrong
        .fetch(
            "GET",
            "http://auth-target.invalid/fail",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("wrong credentials must fail");
    assert!(
        matches!(err, WireError::Protocol(ref m) if m.contains("authentication rejected")),
        "unexpected error: {err:?}"
    );

    // 3. No credentials against an auth-requiring proxy fails with method rejection (0xFF).
    let wire_no_auth = WireClient::new(WireClientConfig::default().with_proxy_url(proxy.url_no_auth()));
    let err_no_auth = wire_no_auth
        .fetch(
            "GET",
            "http://auth-target.invalid/noauth",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("missing auth must fail");
    assert!(
        matches!(err_no_auth, WireError::Protocol(ref m) if m.contains("0xFF")),
        "unexpected error: {err_no_auth:?}"
    );

    // 4. Non-compliant proxy attempting silent downgrade to 0x00 when client offered 0x02 MUST fail.
    let downgrade_proxy = MockSocks5Server::spawn(None, MockProxyBehavior::ForceMethod(0x00)).await;
    let downgrade_url = format!("socks5h://alice:secret@{}", downgrade_proxy.addr);
    let wire_downgrade = WireClient::new(WireClientConfig::default().with_proxy_url(downgrade_url));
    let err_down = wire_downgrade
        .fetch(
            "GET",
            "http://downgrade.invalid/",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("silent auth downgrade must fail");
    assert!(
        matches!(err_down, WireError::Protocol(ref m) if m.contains("unoffered")),
        "unexpected error: {err_down:?}"
    );
}

#[tokio::test]
async fn socks5h_handles_ipv4_ipv6_domain_atyp_and_all_bound_addr_formats() {
    // Banner server immediately writes bytes on connect to ensure `socks5h_handshake` never
    // over-reads or loses tunneled bytes after any `BND.ADDR` variant.
    let banner_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind banner");
    let banner_addr = banner_listener.local_addr().expect("banner addr");
    let _banner_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = banner_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = s.write_all(b"BANNER-OK").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let cases = [
        (
            "93.184.216.34",
            80u16,
            0x01u8,
            "93.184.216.34",
            Socks5BoundAddr::Ipv4(Ipv4Addr::new(127, 0, 0, 1), 41001),
        ),
        (
            "[2606:2800:220:1:248:1893:25c8:1946]",
            443u16,
            0x04u8,
            "2606:2800:220:1:248:1893:25c8:1946",
            Socks5BoundAddr::Ipv6(Ipv6Addr::LOCALHOST, 41002),
        ),
        (
            "dualstack-target.invalid",
            8443u16,
            0x03u8,
            "dualstack-target.invalid",
            Socks5BoundAddr::Domain("egress-node.invalid".into(), 41003),
        ),
    ];

    for (raw_host, port, expected_atyp, expected_host, bound) in cases {
        let proxy = MockSocks5Server::spawn(
            None,
            MockProxyBehavior::TunnelWithBoundAddr {
                forward: banner_addr,
                bound: bound.clone(),
            },
        )
        .await;
        let parsed_proxy = Socks5hProxy::parse(&proxy.url_no_auth()).expect("parse proxy");
        let mut tcp = TcpStream::connect(proxy.addr).await.expect("dial proxy");
        let target = Socks5Target::parse(raw_host).expect("parse target");
        let got_bound = socks5h_handshake(&mut tcp, parsed_proxy.auth(), &target, port)
            .await
            .expect("handshake");
        assert_eq!(got_bound, bound);

        let mut banner = [0u8; 9];
        tcp.read_exact(&mut banner).await.expect("read banner");
        assert_eq!(&banner, b"BANNER-OK");

        let rec = proxy.recorded();
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].atyp, expected_atyp);
        assert_eq!(rec[0].host, expected_host);
        assert_eq!(rec[0].port, port);
    }
}

#[tokio::test]
async fn socks5h_maps_all_rfc1928_error_reply_codes() {
    for (byte, expected_code, expected_substr) in [
        (0x01, Socks5ReplyCode::GeneralFailure, "general SOCKS server failure"),
        (0x02, Socks5ReplyCode::ConnectionNotAllowed, "connection not allowed"),
        (0x03, Socks5ReplyCode::NetworkUnreachable, "network unreachable"),
        (0x04, Socks5ReplyCode::HostUnreachable, "host unreachable"),
        (0x05, Socks5ReplyCode::ConnectionRefused, "connection refused"),
        (0x06, Socks5ReplyCode::TtlExpired, "TTL expired"),
        (0x07, Socks5ReplyCode::CommandNotSupported, "command not supported"),
        (0x08, Socks5ReplyCode::AddressTypeNotSupported, "address type not supported"),
        (0x42, Socks5ReplyCode::Unassigned(0x42), "0x42"),
    ] {
        assert_eq!(Socks5ReplyCode::from_byte(byte), expected_code);
        assert_eq!(expected_code.as_byte(), byte);

        let proxy = MockSocks5Server::spawn(None, MockProxyBehavior::ReplyCode(byte)).await;
        let parsed = Socks5hProxy::parse(&proxy.url_no_auth()).expect("proxy");
        let err = socks5h_connect(&parsed, "example.invalid", 443, true)
            .await
            .expect_err("non-zero REP must error");
        assert!(
            matches!(err, WireError::Protocol(ref msg) if msg.contains(expected_substr)),
            "code 0x{byte:02x} produced unexpected error: {err:?}"
        );
    }
}

#[tokio::test]
async fn socks5h_rejects_oversized_crlf_nul_targets_and_fails_closed_on_bad_proxy() {
    let proxy = MockSocks5Server::spawn(None, MockProxyBehavior::ReplyCode(0x01)).await;
    let parsed_proxy = Socks5hProxy::parse(&proxy.url_no_auth()).expect("proxy");

    // 1. Oversized (>255 byte) hostname MUST fail before touching the proxy socket.
    let oversized = format!(
        "{}.{}.{}.{}.{}.invalid",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60),
        "e".repeat(60)
    );
    assert!(oversized.len() > 255);
    let err_over = socks5h_connect(&parsed_proxy, &oversized, 80, true)
        .await
        .expect_err("oversized hostname must fail");
    assert!(matches!(err_over, WireError::InvalidUrl(_)));

    // 2. CRLF & null-byte targets MUST fail before touching the proxy socket.
    for bad_host in ["evil.invalid\r\nX-Inject: 1", "evil.invalid\0.com", "evil.invalid\n"] {
        let err = socks5h_connect(&parsed_proxy, bad_host, 80, true)
            .await
            .expect_err("malformed host must fail");
        assert!(matches!(err, WireError::InvalidUrl(_)));
    }
    assert_eq!(proxy.connections(), 0, "proxy must never be dialed for malformed targets");

    // 3. Invalid `proxy_url` in `WireClientConfig` MUST fail closed (never bypass to direct connect).
    let (http_addr, seen, _http_task) = spawn_echo_http_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;
    let wire_bad = WireClient::new(WireClientConfig::default().with_proxy_url("socks5://127.0.0.1:1080"));
    let err = wire_bad
        .fetch(
            "GET",
            &format!("http://{http_addr}/"),
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("invalid proxy config must fail closed");
    assert!(matches!(err, WireError::InvalidUrl(_)));
    assert!(
        seen.lock().expect("lock").is_empty(),
        "direct server must never be reached when proxy config is invalid"
    );
}

#[tokio::test]
async fn socks5h_preserves_ssrf_policy_and_blocks_private_redirects() {
    // Redirect server redirects any request to cloud metadata IP `169.254.169.254`.
    let redirect_resp =
        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
    let (redir_addr, _seen, _redir_task) = spawn_echo_http_server(redirect_resp).await;
    let proxy = MockSocks5Server::spawn(None, MockProxyBehavior::TunnelTo(redir_addr)).await;

    let wire_strict = WireClient::new(WireClientConfig {
        block_private_networks: true,
        proxy_url: Some(proxy.url_no_auth()),
        ..WireClientConfig::default()
    });

    // 1. Direct SSRF targets MUST be blocked BEFORE contacting the SOCKS5h proxy.
    for blocked_url in [
        "http://127.0.0.1:80/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://[::1]:80/",
        "http://[::ffff:127.0.0.1]:80/",
        "http://[64:ff9b::127.0.0.1]:80/",
        "http://localhost:8080/",
        "http://metadata.google.internal/",
        "http://service.internal/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://127.1/",
    ] {
        let err = wire_strict
            .fetch("GET", blocked_url, &[], None, false, Duration::from_secs(5))
            .await
            .expect_err("SSRF target must be blocked");
        assert!(
            matches!(err, WireError::SsrfBlocked(_)),
            "expected SsrfBlocked for {blocked_url}, got {err:?}"
        );
    }
    assert_eq!(
        proxy.connections(),
        0,
        "SSRF-blocked targets must never open a proxy connection"
    );

    // 2. Public target redirecting to `169.254.169.254` contacts proxy ONCE (hop 0) and blocks hop 1.
    let redir_err = wire_strict
        .fetch(
            "GET",
            "http://public-origin.invalid:8080/start",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("redirect to metadata IP must be blocked");
    assert!(
        matches!(redir_err, WireError::SsrfBlocked(_)),
        "expected SsrfBlocked on redirect hop, got {redir_err:?}"
    );
    assert_eq!(
        proxy.connections(),
        1,
        "blocked redirect hop must NOT connect to proxy a second time"
    );

    // 3. When `block_private_networks` is false, loopback targets route over the proxy with ATYP=0x01.
    let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let (ok_addr, _seen_ok, _ok_task) = spawn_echo_http_server(ok_resp).await;
    let proxy_perm = MockSocks5Server::spawn(None, MockProxyBehavior::TunnelTo(ok_addr)).await;
    let wire_perm = WireClient::new(WireClientConfig {
        block_private_networks: false,
        proxy_url: Some(proxy_perm.url_no_auth()),
        ..WireClientConfig::default()
    });
    let resp = wire_perm
        .fetch(
            "GET",
            &format!("http://{ok_addr}/allowed"),
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect("permissive mode allows loopback via proxy");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok");
    let rec = proxy_perm.recorded();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].atyp, 0x01);
}

/// Extracts `(sni_hostnames, alpn_protocols)` from a TLS ClientHello record payload.
fn parse_tls_client_hello(record: &[u8]) -> (Vec<String>, Vec<String>) {
    assert!(record.len() > 5, "TLS record too short");
    assert_eq!(record[0], 0x16, "expected TLS Handshake record (0x16)");
    assert_eq!(record[5], 0x01, "expected ClientHello handshake type (0x01)");

    let mut pos = 5 + 4; // record header (5) + handshake header (4)
    pos += 2 + 32; // client_version (2) + random (32)
    let session_id_len = usize::from(record[pos]);
    pos += 1 + session_id_len;
    let cipher_suites_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
    pos += 2 + cipher_suites_len;
    let comp_len = usize::from(record[pos]);
    pos += 1 + comp_len;
    let exts_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
    pos += 2;
    let exts_end = (pos + exts_len).min(record.len());

    let mut snis = Vec::new();
    let mut alpns = Vec::new();
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([record[pos + 2], record[pos + 3]]));
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        let ext_data = &record[pos..pos + ext_len];
        if ext_type == 0x0000 && ext_data.len() >= 5 {
            // RFC 6066 Server Name Indication (SNI)
            let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            let mut p = 2;
            while p + 3 <= (2 + list_len).min(ext_data.len()) {
                let name_type = ext_data[p];
                let name_len = usize::from(u16::from_be_bytes([ext_data[p + 1], ext_data[p + 2]]));
                p += 3;
                if name_type == 0 && p + name_len <= ext_data.len() {
                    snis.push(String::from_utf8_lossy(&ext_data[p..p + name_len]).into_owned());
                }
                p += name_len;
            }
        } else if ext_type == 0x0010 && ext_data.len() >= 2 {
            // RFC 7301 ALPN
            let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            let mut p = 2;
            while p < (2 + list_len).min(ext_data.len()) {
                let proto_len = usize::from(ext_data[p]);
                p += 1;
                if p + proto_len <= ext_data.len() {
                    alpns.push(String::from_utf8_lossy(&ext_data[p..p + proto_len]).into_owned());
                }
                p += proto_len;
            }
        }
        pos += ext_len;
    }
    (snis, alpns)
}

#[tokio::test]
async fn socks5h_tunnels_tls_client_hello_with_sni_and_alpn_for_https_and_wss() {
    let tls_sink = TcpListener::bind("127.0.0.1:0").await.expect("bind tls sink");
    let tls_sink_addr = tls_sink.local_addr().expect("tls sink addr");
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);

    let _sink_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = tls_sink.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_c);
            tokio::spawn(async move {
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_ok() {
                    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                    let mut body = vec![0u8; rec_len];
                    if sock.read_exact(&mut body).await.is_ok() {
                        let mut full = Vec::with_capacity(5 + rec_len);
                        full.extend_from_slice(&hdr);
                        full.extend_from_slice(&body);
                        cap.lock().expect("lock").push(full);
                    }
                }
                // Close immediately to end TLS handshake cleanly after capturing ClientHello.
                let _ = sock.shutdown().await;
            });
        }
    });

    // Require RFC 1929 auth on the proxy to verify auth + CONNECT + TLS tunnel chaining together.
    let proxy = MockSocks5Server::spawn(
        Some(("tlsuser".into(), "tlspass".into())),
        MockProxyBehavior::TunnelTo(tls_sink_addr),
    )
    .await;
    let proxy_url = format!("socks5h://tlsuser:tlspass@{}", proxy.addr);
    let wire = WireClient::new(WireClientConfig {
        block_private_networks: true,
        proxy_url: Some(proxy_url),
        ..WireClientConfig::default()
    });

    // 1. HTTPS fetch initiates real TLS ClientHello (SNI + ALPN h2/http1.1) over SOCKS5h tunnel.
    let https_err = wire
        .fetch(
            "GET",
            "https://tls-remote.invalid:8443/secure",
            &[],
            None,
            false,
            Duration::from_secs(5),
        )
        .await
        .expect_err("mock TLS sink closes after capturing ClientHello");
    assert!(
        matches!(https_err, WireError::Io(ref m) if m.contains("TLS handshake failed")),
        "expected TLS handshake error after SOCKS5h tunnel, got {https_err:?}"
    );

    // 2. WSS WebSocket connect initiates real TLS ClientHello (SNI + ALPN http/1.1) over SOCKS5h tunnel.
    let wss_err = match wire
        .connect_ws_stream("wss://ws-remote.invalid:8443/socket")
        .await
    {
        Ok(_) => panic!("mock TLS sink closes after capturing ClientHello"),
        Err(err) => err,
    };
    assert!(
        matches!(wss_err, WireError::Io(ref m) if m.contains("WebSocket TLS handshake failed")),
        "expected WebSocket TLS handshake error after SOCKS5h tunnel, got {wss_err:?}"
    );

    // Verify SOCKS5h CONNECT records used ATYP=0x03 (zero local DNS) and RFC 1929 auth.
    let rec = proxy.recorded();
    assert_eq!(rec.len(), 2);
    assert_eq!(rec[0].atyp, 0x03);
    assert_eq!(rec[0].host, "tls-remote.invalid");
    assert_eq!(rec[0].port, 8443);
    assert_eq!(rec[0].auth, Some(("tlsuser".into(), "tlspass".into())));
    assert_eq!(rec[1].atyp, 0x03);
    assert_eq!(rec[1].host, "ws-remote.invalid");
    assert_eq!(rec[1].port, 8443);

    // Verify captured TLS ClientHello frames carry exact target SNI and ALPN lists.
    let hellos = captured.lock().expect("lock");
    assert_eq!(hellos.len(), 2);
    let (sni_https, alpn_https) = parse_tls_client_hello(&hellos[0]);
    assert_eq!(sni_https, vec!["tls-remote.invalid".to_string()]);
    assert!(alpn_https.iter().any(|p| p == "h2"));
    assert!(alpn_https.iter().any(|p| p == "http/1.1"));

    let (sni_wss, alpn_wss) = parse_tls_client_hello(&hellos[1]);
    assert_eq!(sni_wss, vec!["ws-remote.invalid".to_string()]);
    assert_eq!(alpn_wss, vec!["http/1.1".to_string()]);
}

#[test]
fn socks5_auth_and_proxy_builders_work_cleanly() {
    let auth = Socks5Auth::new("operator", "secret-token").expect("auth");
    assert_eq!(auth.username(), "operator");
    assert!(!format!("{auth:?}").contains("secret-token"));

    let proxy = Socks5hProxy::parse("socks5h://127.0.0.1:9050").expect("proxy");
    let wire = WireClient::new(WireClientConfig::default()).with_proxy(proxy.clone());
    assert_eq!(wire.proxy().expect("ok"), Some(&proxy));
}
