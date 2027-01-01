//! Loopback Chrome DevTools Protocol (CDP) HTTP + WebSocket server (`papz serve-cdp`).
//!
//! Exposes `papz`'s zero-copy in-process `BrowserKind::Builtin` engine over standard CDP
//! (`/json/version`, `/json/list`, `/json`, `/health`, and `/devtools/browser/<id>` /
//! `/devtools/page/<targetId>` WebSockets) so Playwright, Puppeteer, DevTools, and custom
//! CDP clients can drive `papz-builtin` with constant-time Bearer auth and non-loopback refusal.

#![forbid(unsafe_code)]

pub mod dispatch;
pub mod dom_ax;
pub mod http;
pub mod state;

use crate::browser::BrowserProcess;
use crate::cdp_server::dispatch::serve_ws_client;
use crate::cdp_server::http::{
    handle_http_request, is_allowed_ws_origin, read_http_head, verify_bearer_auth, write_forbidden,
    write_json_response, write_unauthorized, RewindStream,
};
use crate::cdp_server::state::CdpServerState;
use crate::config::ResolvedConfig;
use crate::engine::{BrowserEngine, BrowserKind};
use anyhow::{anyhow, bail, Context, Result};
use clap::Args;
use serde_json::json;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

pub const DEFAULT_CDP_BIND: &str = "127.0.0.1:9222";

/// CLI flags for `papz serve-cdp`.
#[derive(Debug, Clone, Args)]
pub struct ServeCdpArgs {
    /// Listen address `host:port` (default: `127.0.0.1:9222`). Non-loopback binds require `--token` or `PAPZ_CDP_TOKEN`.
    #[arg(long, default_value = DEFAULT_CDP_BIND)]
    pub bind: String,

    /// Optional port override (replaces the port in `--bind`, e.g. `--port 9333` or `--port 0`).
    #[arg(long)]
    pub port: Option<u16>,

    /// Optional Bearer authentication secret (overrides `PAPZ_CDP_TOKEN`). Required for non-loopback binds.
    #[arg(long)]
    pub token: Option<String>,
}

/// Programmatic options for binding a `BoundCdpServer`.
#[derive(Clone)]
pub struct CdpServerOptions {
    pub bind: String,
    pub token: Option<String>,
    /// Optional pre-built engine (primarily for custom harnesses); defaults to launching `BrowserKind::Builtin`.
    pub engine: Option<Arc<dyn BrowserEngine>>,
}

impl Default for CdpServerOptions {
    fn default() -> Self {
        Self {
            bind: DEFAULT_CDP_BIND.to_string(),
            token: None,
            engine: None,
        }
    }
}

/// Bound, ready-to-serve CDP HTTP + WebSocket server.
pub struct BoundCdpServer {
    listener: TcpListener,
    state: Arc<CdpServerState>,
    _proc: Option<BrowserProcess>,
}

impl BoundCdpServer {
    /// Validate bind address & auth policy, bind the TCP listener, instantiate `BrowserKind::Builtin`,
    /// and open the initial `about:blank` page target.
    pub async fn bind(opts: CdpServerOptions, mut cfg: ResolvedConfig) -> Result<Self> {
        if opts.engine.is_none() && cfg.browser != BrowserKind::Builtin {
            bail!(
                "papz serve-cdp only supports --browser builtin (got '{}')",
                cfg.browser
            );
        }

        let token = opts
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let requested_addr = parse_bind_addr(&opts.bind)?;
        validate_bind_security(requested_addr, token.as_deref())?;

        let listener = TcpListener::bind(requested_addr)
            .await
            .with_context(|| format!("failed to bind CDP server on {requested_addr}"))?;
        let local_addr = listener.local_addr()?;

        let (proc_opt, engine) = if let Some(custom) = opts.engine {
            (None, custom)
        } else {
            cfg.browser = BrowserKind::Builtin;
            cfg.cdp_url = None;
            cfg.bidi_url = None;
            cfg.relay_url = None;
            let proc = BrowserProcess::launch(&cfg).await?;
            let eng = proc.engine();
            (Some(proc), eng)
        };

        let browser_id = make_browser_id(local_addr.port());
        let state = Arc::new(CdpServerState::new(
            local_addr,
            browser_id,
            token,
            cfg,
            engine,
        ));
        // Open initial `about:blank` target so `/json/list` immediately reflects a live page.
        state
            .create_page_target(None, None)
            .await
            .map_err(|e| anyhow!("failed to initialize default page target: {}", e.message))?;

        Ok(Self {
            listener,
            state,
            _proc: proc_opt,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.state.bind_addr
    }

    pub fn http_base_url(&self) -> String {
        format!("http://{}", self.state.bind_addr)
    }

    pub fn browser_ws_url(&self) -> String {
        format!(
            "ws://{}/devtools/browser/{}",
            self.state.bind_addr, self.state.browser_id
        )
    }

    pub fn state(&self) -> &Arc<CdpServerState> {
        &self.state
    }

    /// Serve incoming HTTP discovery and CDP WebSocket connections forever.
    pub async fn serve(self) -> Result<()> {
        self.serve_until(std::future::pending::<()>()).await
    }

    /// Serve incoming connections until `shutdown` resolves.
    pub async fn serve_until(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    return Ok(());
                }
                accept_res = self.listener.accept() => {
                    let (stream, _peer) = accept_res?;
                    let state = Arc::clone(&self.state);
                    tokio::spawn(async move {
                        let _ = handle_tcp_connection(stream, state).await;
                    });
                }
            }
        }
    }
}

/// CLI entrypoint for `papz serve-cdp`.
pub async fn run_serve_cdp_cli(args: ServeCdpArgs, mut cfg: ResolvedConfig) -> Result<()> {
    let bind = apply_port_override(&args.bind, args.port)?;
    let token = args.token.or_else(|| {
        std::env::var("PAPZ_CDP_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    if cfg.browser != BrowserKind::Builtin {
        bail!(
            "papz serve-cdp currently supports only --browser builtin (got '{}')",
            cfg.browser
        );
    }
    cfg.browser = BrowserKind::Builtin;

    let bound = BoundCdpServer::bind(
        CdpServerOptions {
            bind,
            token: token.clone(),
            engine: None,
        },
        cfg.clone(),
    )
    .await?;
    // Confine the process after TCP bind so Landlock `NET_BIND_TCP` does not block startup.
    crate::sandbox::apply_builtin_sandbox(&cfg)?;

    let auth_status = if token.is_some() {
        "Bearer token required"
    } else {
        "loopback-only (no token)"
    };
    println!("papz serve-cdp v{}", env!("CARGO_PKG_VERSION"));
    println!("  Engine       : builtin (in-process Rust)");
    println!("  HTTP         : {}", bound.http_base_url());
    println!("  Discovery    : {}/json/version", bound.http_base_url());
    println!("  Browser WS   : {}", bound.browser_ws_url());
    println!("  Auth         : {auth_status}");
    println!("  Press Ctrl-C to stop.");

    bound
        .serve_until(async {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("papz serve-cdp shutting down.");
        })
        .await
}

async fn handle_tcp_connection(mut stream: TcpStream, state: Arc<CdpServerState>) -> Result<()> {
    let Some(head) = read_http_head(&mut stream).await? else {
        return Ok(());
    };

    if !head.is_websocket_upgrade() {
        handle_http_request(&mut stream, &head, &state).await?;
        return Ok(());
    }

    // 1. Enforce Origin CSWSH guard and constant-time Bearer auth before upgrading WebSocket.
    if !is_allowed_ws_origin(head.header("origin")) {
        write_forbidden(
            &mut stream,
            "Forbidden: cross-origin WebSocket connections are blocked",
        )
        .await?;
        return Ok(());
    }
    if !verify_bearer_auth(state.auth_token.as_deref(), &head) {
        write_unauthorized(&mut stream).await?;
        return Ok(());
    }

    // 2. Validate WebSocket endpoint path (`/devtools/browser/...`, `/devtools/page/<id>`, `/cdp`, `/`).
    let page_target_id = match resolve_ws_route(&head.path, &state).await {
        Ok(target_opt) => target_opt,
        Err(msg) => {
            write_json_response(&mut stream, 404, "Not Found", &json!({ "error": msg }), &[])
                .await?;
            return Ok(());
        }
    };

    // 3. Complete RFC 6455 handshake by replaying the already-buffered HTTP upgrade head.
    let rewind = RewindStream::new(head.raw_bytes, stream);
    let ws_stream = tokio_tungstenite::accept_async(rewind)
        .await
        .context("WebSocket upgrade handshake failed")?;

    serve_ws_client(ws_stream, state, page_target_id).await;
    Ok(())
}

async fn resolve_ws_route(path: &str, state: &CdpServerState) -> Result<Option<String>, String> {
    if path == "/" || path == "/cdp" || path.starts_with("/devtools/browser/") || path == "/devtools/browser" {
        return Ok(None);
    }
    if let Some(tid) = path.strip_prefix("/devtools/page/") {
        if !tid.is_empty() && state.registry.lock().await.get(tid).is_some() {
            return Ok(Some(tid.to_string()));
        }
        return Err(format!("No page target with id '{tid}'"));
    }
    Err(format!("Unknown WebSocket endpoint: {path}"))
}

/// Parse a `host:port` bind string, normalizing `localhost:<port>` to `127.0.0.1:<port>`.
pub fn parse_bind_addr(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if let Some(port_str) = trimmed
        .strip_prefix("localhost:")
        .or_else(|| trimmed.strip_prefix("LOCALHOST:"))
    {
        let normalized = format!("127.0.0.1:{port_str}");
        return normalized
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid bind address '{raw}'"));
    }
    trimmed
        .parse::<SocketAddr>()
        .with_context(|| format!("invalid bind address '{raw}' (expected host:port, e.g. 127.0.0.1:9222)"))
}

/// Refuse binding to any non-loopback IP address unless a non-empty Bearer token is configured.
pub fn validate_bind_security(addr: SocketAddr, token: Option<&str>) -> Result<()> {
    let has_token = token.is_some_and(|t| !t.trim().is_empty());
    if !addr.ip().is_loopback() && !has_token {
        bail!(
            "Refusing to bind CDP server to non-loopback address {addr} without authentication token (pass --token <secret> or set PAPZ_CDP_TOKEN)"
        );
    }
    Ok(())
}

fn apply_port_override(raw_bind: &str, port_override: Option<u16>) -> Result<String> {
    let Some(port) = port_override else {
        return Ok(raw_bind.to_string());
    };
    let mut addr = parse_bind_addr(raw_bind)?;
    addr.set_port(port);
    Ok(addr.to_string())
}

fn make_browser_id(port: u16) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("papz-{}-{port}-{:x}", std::process::id(), nanos & 0xffff_ffff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp_server::http::{is_allowed_ws_origin, verify_bearer_auth, ParsedHttpHead};
    use std::collections::HashMap;

    #[test]
    fn refuses_non_loopback_bind_without_token_and_allows_with_token() {
        let lan: SocketAddr = "0.0.0.0:9222".parse().expect("addr");
        assert!(validate_bind_security(lan, None).is_err());
        assert!(validate_bind_security(lan, Some("   ")).is_err());
        assert!(validate_bind_security(lan, Some("top-secret")).is_ok());

        let v4_lo = parse_bind_addr("127.0.0.1:9222").expect("v4 loopback");
        assert!(validate_bind_security(v4_lo, None).is_ok());

        let v6_lo = parse_bind_addr("[::1]:9222").expect("v6 loopback");
        assert!(validate_bind_security(v6_lo, None).is_ok());

        let localhost = parse_bind_addr("localhost:9333").expect("localhost");
        assert_eq!(localhost.to_string(), "127.0.0.1:9333");
        assert!(validate_bind_security(localhost, None).is_ok());
    }

    #[test]
    fn bearer_auth_and_origin_guard_enforce_strict_checks() {
        let mut headers = HashMap::new();
        headers.insert("authorization".to_string(), "Bearer s3cr3t".to_string());
        let head = ParsedHttpHead {
            method: "GET".to_string(),
            path: "/json/version".to_string(),
            query: None,
            headers,
            raw_bytes: Vec::new(),
        };
        assert!(verify_bearer_auth(None, &head));
        assert!(verify_bearer_auth(Some("s3cr3t"), &head));
        assert!(!verify_bearer_auth(Some("wrong"), &head));
        assert!(!verify_bearer_auth(Some("s3cr3t2"), &head));

        assert!(is_allowed_ws_origin(None));
        assert!(is_allowed_ws_origin(Some("")));
        assert!(is_allowed_ws_origin(Some("devtools://devtools")));
        assert!(is_allowed_ws_origin(Some("http://127.0.0.1:9222")));
        assert!(is_allowed_ws_origin(Some("http://localhost:3000")));
        assert!(!is_allowed_ws_origin(Some("https://evil.example.com")));
    }

    #[test]
    fn parses_aria_yaml_into_cdp_ax_nodes() {
        let yaml = "- main:\n  - heading \"Hello World\" [level=1]\n  - button \"Submit\" [ref=e1]\n  - text: \"Body copy\"\n";
        let nodes = dom_ax::parse_aria_yaml_to_ax_nodes(yaml, "Demo Page", "frame-1");
        assert!(nodes.len() >= 4);
        assert_eq!(nodes[0]["role"]["value"], "RootWebArea");
        assert_eq!(nodes[0]["name"]["value"], "Demo Page");
        assert!(nodes
            .iter()
            .any(|n| n["role"]["value"] == "heading" && n["name"]["value"] == "Hello World"));
        assert!(nodes
            .iter()
            .any(|n| n["role"]["value"] == "button" && n["name"]["value"] == "Submit"));
        assert!(nodes
            .iter()
            .any(|n| n["role"]["value"] == "StaticText" && n["name"]["value"] == "Body copy"));
    }
}
