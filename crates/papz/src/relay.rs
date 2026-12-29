//! Authenticated loopback WebSocket relay (`papz relay` & `papz pair`).
//!
//! Bridges a user's live desktop browser (via our clean-room MV3 companion extension in
//! `crates/papz/extension/`) to standard `papz --relay` MCP clients over `127.0.0.1`.
//!
//! Security model (clean-room defense-in-depth):
//! 1. Loopback-only binding (`127.0.0.1:<port>` with auto port stepping).
//! 2. `/extension` enforces `Origin: chrome-extension://<id>` / `moz-extension://<id>`
//!    (blocks web pages from localhost WebSocket hijacking / CSWSH).
//! 3. One-time Crockford Base32 pairing code (`XXXX-XXXX`, 40-bit CSPRNG, 10m TTL,
//!    5-attempt lockout, constant-time SHA-256 verification) mints a 32-byte per-profile
//!    bearer token stored ONLY as a SHA-256 hash on disk (`0600`).
//! 4. `/cdp` rejects any browser `Origin` header and requires constant-time `Authorization: Bearer`.
//! 5. Per-tab user consent + per-tab Read-Only Lock enforced inside the relay itself:
//!    agents can ONLY touch explicitly shared or agent-created tabs, and mutating CDP calls
//!    on a read-only-locked tab are rejected before reaching the extension.

use crate::security::set_private_dir_permissions;
use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{Response as HttpResponse, StatusCode};
use tokio_tungstenite::tungstenite::Message;

pub const DEFAULT_RELAY_PORT: u16 = 19222;
const PORT_STEP_RANGE: u16 = 10;
const PAIRING_TTL_SECS: u64 = 600;
const MAX_PAIRING_ATTEMPTS: u32 = 5;
const EXT_CALL_TIMEOUT: Duration = Duration::from_secs(25);
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Persisted relay credentials & paired extension profiles (`0600` on disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayStateFile {
    pub port: u16,
    pub client_token: String,
    #[serde(default)]
    pub profiles: HashMap<String, PairedProfile>,
    #[serde(default)]
    pub pairing: Option<PairingChallenge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedProfile {
    pub name: String,
    pub token_hash: String,
    pub extension_origin: String,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingChallenge {
    pub code_hash: String,
    pub expires_at_unix: u64,
    pub failed_attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedTab {
    pub tab_id: i64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub owned_by_agent: bool,
}

impl SharedTab {
    pub fn target_id(&self) -> String {
        format!("relay-tab-{}", self.tab_id)
    }
}

pub fn default_relay_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("PAPZ_RELAY_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("papz").join("relay");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("papz").join("relay");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("papz")
            .join("relay");
    }
    std::env::temp_dir().join("papz-relay")
}

fn state_file_path(relay_dir: &Path) -> PathBuf {
    relay_dir.join("relay-state.json")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| anyhow!("CSPRNG getrandom failed while generating relay credentials: {e}"))?;
    Ok(buf)
}

pub fn random_token_hex() -> Result<String> {
    Ok(hex::encode(random_bytes::<32>()?))
}

/// Generate an 8-character Crockford Base32 pairing code (`XXXX-XXXX`, 40 bits CSPRNG entropy).
pub fn generate_pairing_code() -> Result<String> {
    let bytes = random_bytes::<8>()?;
    let mut chars = String::with_capacity(9);
    for (i, b) in bytes.iter().enumerate() {
        if i == 4 {
            chars.push('-');
        }
        chars.push(CROCKFORD_ALPHABET[(b & 0x1F) as usize] as char);
    }
    Ok(chars)
}

/// Normalize a user-typed Crockford Base32 code (ignore hyphens/spaces, map I/L->1, O->0).
pub fn normalize_pairing_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\n' | '\r'))
        .map(|c| match c.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn load_or_init_state(relay_dir: &Path, default_port: u16) -> Result<RelayStateFile> {
    let path = state_file_path(relay_dir);
    if path.exists() {
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: RelayStateFile = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        return Ok(parsed);
    }
    let fresh = RelayStateFile {
        port: default_port,
        client_token: random_token_hex()?,
        profiles: HashMap::new(),
        pairing: None,
    };
    save_state_atomic(relay_dir, &fresh)?;
    Ok(fresh)
}

pub fn save_state_atomic(relay_dir: &Path, state: &RelayStateFile) -> Result<()> {
    std::fs::create_dir_all(relay_dir)
        .with_context(|| format!("failed to create relay dir {}", relay_dir.display()))?;
    set_private_dir_permissions(relay_dir);

    let final_path = state_file_path(relay_dir);
    let payload = serde_json::to_string_pretty(state)?;
    crate::security::atomic_write_file(&final_path, payload.as_bytes(), 0o600)
        .with_context(|| format!("failed to atomically write {}", final_path.display()))?;
    Ok(())
}

/// Mint a fresh 10-minute one-time pairing code and store its SHA-256 hash in `relay-state.json`.
pub fn mint_pairing_code(relay_dir: &Path) -> Result<(String, u16, u64)> {
    let mut state = load_or_init_state(relay_dir, DEFAULT_RELAY_PORT)?;
    let code = generate_pairing_code()?;
    let norm = normalize_pairing_code(&code);
    state.pairing = Some(PairingChallenge {
        code_hash: sha256_hex(norm.as_bytes()),
        expires_at_unix: now_unix().saturating_add(PAIRING_TTL_SECS),
        failed_attempts: 0,
    });
    save_state_atomic(relay_dir, &state)?;
    Ok((code, state.port, PAIRING_TTL_SECS))
}

/// Resolve the WebSocket `/cdp` URL and Bearer token for `papz --relay`.
pub fn resolve_relay_client_connection(
    relay_dir: &Path,
    explicit_url: Option<&str>,
) -> Result<(String, String)> {
    let path = state_file_path(relay_dir);
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "relay state not found at {} — start `papz relay` first",
            path.display()
        )
    })?;
    let state: RelayStateFile = serde_json::from_str(&raw)
        .with_context(|| format!("invalid relay state at {}", path.display()))?;

    let ws_url = match explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some("auto") | Some("default") | None => {
            format!("ws://127.0.0.1:{}/cdp", state.port)
        }
        Some(raw_url) => {
            let base = if raw_url.starts_with("http://") {
                format!("ws://{}", raw_url.trim_start_matches("http://"))
            } else if raw_url.starts_with("ws://") || raw_url.starts_with("wss://") {
                raw_url.to_string()
            } else {
                format!("ws://{raw_url}")
            };
            let trimmed = base.trim_end_matches('/');
            if trimmed.ends_with("/cdp") {
                trimmed.to_string()
            } else {
                format!("{trimmed}/cdp")
            }
        }
    };
    Ok((ws_url, state.client_token))
}

/// Check if an HTTP `Origin` header belongs to a trusted browser extension.
pub fn is_allowed_extension_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    if let Some(id) = lower.strip_prefix("chrome-extension://") {
        return !id.is_empty()
            && !id.contains('/')
            && id.chars().all(|c| c.is_ascii_alphanumeric());
    }
    if let Some(id) = lower.strip_prefix("moz-extension://") {
        return !id.is_empty()
            && !id.contains('/')
            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    }
    false
}

/// Defense-in-depth CDP method policy enforced by the relay whenever a tab is marked
/// `readOnly: true` by the user in the browser extension popup.
pub fn is_cdp_method_allowed_on_readonly_tab(method: &str, params: &Value) -> bool {
    match method {
        // Passive domain enables & inspection.
        "Page.enable"
        | "Runtime.enable"
        | "DOM.enable"
        | "Accessibility.enable"
        | "Network.enable"
        | "Log.enable"
        | "CSS.enable"
        // Safe navigation & read-only capture.
        | "Page.navigate"
        | "Page.reload"
        | "Page.getNavigationHistory"
        | "Page.navigateToHistoryEntry"
        | "Page.captureScreenshot"
        | "Page.getLayoutMetrics"
        | "Page.printToPDF"
        // Read-only DOM / Accessibility / Cookie / Computed style inspection.
        | "Accessibility.getFullAXTree"
        | "DOM.getDocument"
        | "DOM.getFlattenedDocument"
        | "DOM.describeNode"
        | "DOM.resolveNode"
        | "DOM.getBoxModel"
        | "DOM.querySelector"
        | "DOM.querySelectorAll"
        | "CSS.getComputedStyleForNode"
        | "Network.getCookies"
        | "Network.getResponseBody"
        // Viewport / scroll inspection.
        | "Emulation.setDeviceMetricsOverride"
        | "Emulation.setEmulatedMedia"
        // Internal in-page snapshotter / metadata / a11y scripts (note: MCP `--read-only`
        // independently blocks user `browser_evaluate` calls).
        | "Runtime.evaluate"
        | "Runtime.callFunctionOn" => true,
        // Allow pure wheel scrolling on read-only tabs; block clicks/mousedown/mouseup/drag.
        "Input.dispatchMouseEvent" => {
            params.get("type").and_then(Value::as_str) == Some("mouseWheel")
        }
        _ => false,
    }
}

fn parse_relay_tab_id(id: &str) -> Option<i64> {
    id.strip_prefix("relay-tab-")?.parse::<i64>().ok()
}

struct RelayHub {
    relay_dir: PathBuf,
    state: RelayStateFile,
    extension_tx: Option<mpsc::Sender<String>>,
    extension_profile: Option<String>,
    shared_tabs: HashMap<i64, SharedTab>,
    pending_ext_reqs: HashMap<u64, oneshot::Sender<Result<Value>>>,
    cdp_clients: HashMap<u64, mpsc::Sender<String>>,
}

impl RelayHub {
    fn new(relay_dir: PathBuf, state: RelayStateFile) -> Self {
        Self {
            relay_dir,
            state,
            extension_tx: None,
            extension_profile: None,
            shared_tabs: HashMap::new(),
            pending_ext_reqs: HashMap::new(),
            cdp_clients: HashMap::new(),
        }
    }

    fn reload_pairing_from_disk(&mut self) {
        if let Ok(raw) = std::fs::read_to_string(state_file_path(&self.relay_dir)) {
            if let Ok(disk) = serde_json::from_str::<RelayStateFile>(&raw) {
                self.state.pairing = disk.pairing;
            }
        }
    }

    fn save_state(&self) {
        let _ = save_state_atomic(&self.relay_dir, &self.state);
    }

    fn fail_all_pending(&mut self, reason: &str) {
        for (_, tx) in self.pending_ext_reqs.drain() {
            let _ = tx.send(Err(anyhow!("{reason}")));
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayOptions {
    pub port: u16,
    pub relay_dir: PathBuf,
    /// Test-only escape hatch allowing loopback Rust tests to simulate the browser extension
    /// without a real `chrome-extension://` Origin header. Never exposed via CLI flags.
    pub allow_test_origin: bool,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_RELAY_PORT,
            relay_dir: default_relay_dir(),
            allow_test_origin: false,
        }
    }
}

pub struct BoundRelay {
    pub addr: SocketAddr,
    pub relay_dir: PathBuf,
    pub client_token: String,
    pub initial_pairing_code: String,
    listener: TcpListener,
    hub: Arc<Mutex<RelayHub>>,
    next_id: Arc<AtomicU64>,
    allow_test_origin: bool,
}

impl BoundRelay {
    /// Bind the relay listener on `127.0.0.1` (stepping ports when busy), initialize `0600`
    /// credentials, and mint a fresh 10-minute pairing code.
    pub async fn bind(opts: RelayOptions) -> Result<Self> {
        let (listener, addr) = bind_loopback_with_step(opts.port).await?;
        let mut state = load_or_init_state(&opts.relay_dir, addr.port())?;
        state.port = addr.port();
        let code = generate_pairing_code()?;
        let norm = normalize_pairing_code(&code);
        state.pairing = Some(PairingChallenge {
            code_hash: sha256_hex(norm.as_bytes()),
            expires_at_unix: now_unix().saturating_add(PAIRING_TTL_SECS),
            failed_attempts: 0,
        });
        save_state_atomic(&opts.relay_dir, &state)?;
        let client_token = state.client_token.clone();

        Ok(Self {
            addr,
            relay_dir: opts.relay_dir.clone(),
            client_token,
            initial_pairing_code: code,
            listener,
            hub: Arc::new(Mutex::new(RelayHub::new(opts.relay_dir, state))),
            next_id: Arc::new(AtomicU64::new(1)),
            allow_test_origin: opts.allow_test_origin,
        })
    }

    /// Run the accept loop until Ctrl-C / shutdown or listener drop.
    pub async fn serve(self) -> Result<()> {
        loop {
            let (stream, _peer) = self.listener.accept().await?;
            let hub = Arc::clone(&self.hub);
            let next_id = Arc::clone(&self.next_id);
            let allow_test = self.allow_test_origin;
            tokio::spawn(async move {
                let _ = handle_connection(stream, hub, next_id, allow_test).await;
            });
        }
    }
}

async fn bind_loopback_with_step(requested_port: u16) -> Result<(TcpListener, SocketAddr)> {
    if requested_port == 0 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind ephemeral loopback relay port")?;
        let addr = listener.local_addr()?;
        return Ok((listener, addr));
    }
    let mut last_err = None;
    for offset in 0..=PORT_STEP_RANGE {
        let port = requested_port.saturating_add(offset);
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => {
                let addr = listener.local_addr()?;
                return Ok((listener, addr));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(anyhow!(
        "failed to bind relay on 127.0.0.1:{requested_port}..={}: {}",
        requested_port.saturating_add(PORT_STEP_RANGE),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "port unavailable".to_string())
    ))
}

#[derive(Debug, Clone)]
enum ConnKind {
    Extension { origin: String },
    CdpClient,
}

fn reject_http(status: StatusCode, msg: &str) -> ErrorResponse {
    HttpResponse::builder()
        .status(status)
        .body(Some(msg.to_string()))
        .unwrap_or_else(|_| HttpResponse::new(Some(msg.to_string())))
}

async fn handle_connection(
    stream: TcpStream,
    hub: Arc<Mutex<RelayHub>>,
    next_id: Arc<AtomicU64>,
    allow_test_origin: bool,
) -> Result<()> {
    let expected_client_token = { hub.lock().await.state.client_token.clone() };
    let mut detected_kind: Option<ConnKind> = None;

    let ws_stream = tokio_tungstenite::accept_hdr_async(
        stream,
        |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
            let path = req.uri().path();
            let origin = req
                .headers()
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .unwrap_or("")
                .to_string();

            match path {
                "/extension" => {
                    let ok_origin = is_allowed_extension_origin(&origin)
                        || (allow_test_origin && origin.is_empty());
                    if !ok_origin {
                        return Err(reject_http(
                            StatusCode::FORBIDDEN,
                            "Forbidden: /extension requires a valid chrome-extension:// or moz-extension:// Origin",
                        ));
                    }
                    let effective_origin = if origin.is_empty() {
                        "chrome-extension://test-harness".to_string()
                    } else {
                        origin
                    };
                    detected_kind = Some(ConnKind::Extension {
                        origin: effective_origin,
                    });
                    Ok(resp)
                }
                "/cdp" => {
                    // Reject any browser Origin header on `/cdp` to block CSWSH from web pages.
                    if !origin.is_empty() {
                        return Err(reject_http(
                            StatusCode::FORBIDDEN,
                            "Forbidden: browser Origins cannot connect to /cdp",
                        ));
                    }
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.strip_prefix("Bearer "))
                        .map(str::trim)
                        .unwrap_or("");
                    if !constant_time_eq_str(auth, &expected_client_token) {
                        return Err(reject_http(
                            StatusCode::UNAUTHORIZED,
                            "Unauthorized: missing or invalid relay Bearer token",
                        ));
                    }
                    detected_kind = Some(ConnKind::CdpClient);
                    Ok(resp)
                }
                _ => Err(reject_http(StatusCode::NOT_FOUND, "Not Found")),
            }
        },
    )
    .await?;

    match detected_kind {
        Some(ConnKind::Extension { origin }) => handle_extension_ws(ws_stream, hub, origin).await,
        Some(ConnKind::CdpClient) => handle_cdp_client_ws(ws_stream, hub, next_id).await,
        None => Ok(()),
    }
}

async fn handle_extension_ws(
    ws_stream: tokio_tungstenite::WebSocketStream<TcpStream>,
    hub: Arc<Mutex<RelayHub>>,
    origin: String,
) -> Result<()> {
    let (mut sink, mut source) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if sink.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    // 1. Require authentication (`pair` or `auth`) within 15 seconds as the very first frame.
    let auth_frame = tokio::time::timeout(Duration::from_secs(15), source.next())
        .await
        .ok()
        .flatten();
    let first_text = match auth_frame {
        Some(Ok(Message::Text(t))) => t,
        _ => {
            writer.abort();
            return Ok(());
        }
    };
    let Ok(msg) = serde_json::from_str::<Value>(&first_text) else {
        let _ = out_tx
            .send(json!({"type": "error", "error": "invalid JSON handshake"}).to_string())
            .await;
        writer.abort();
        return Ok(());
    };

    let authed_profile: Option<String> = match msg.get("type").and_then(Value::as_str) {
        Some("pair") => {
            let raw_code = msg.get("code").and_then(Value::as_str).unwrap_or("");
            let profile_name = msg
                .get("profileName")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Chrome Profile")
                .chars()
                .take(64)
                .collect::<String>();

            let mut h = hub.lock().await;
            h.reload_pairing_from_disk();
            let now = now_unix();
            let result = match h.state.pairing.as_mut() {
                None => Err("No active pairing code; run `papz pair` to generate one."),
                Some(ch) if now > ch.expires_at_unix => {
                    h.state.pairing = None;
                    h.save_state();
                    Err("Pairing code expired; run `papz pair` for a fresh code.")
                }
                Some(ch) if ch.failed_attempts >= MAX_PAIRING_ATTEMPTS => {
                    Err("Pairing locked after too many failed attempts; run `papz pair`.")
                }
                Some(ch) => {
                    let candidate_hash = sha256_hex(normalize_pairing_code(raw_code).as_bytes());
                    if constant_time_eq_str(&candidate_hash, &ch.code_hash) {
                        Ok(())
                    } else {
                        ch.failed_attempts = ch.failed_attempts.saturating_add(1);
                        let locked = ch.failed_attempts >= MAX_PAIRING_ATTEMPTS;
                        h.save_state();
                        if locked {
                            Err("Invalid pairing code — pairing is now locked; run `papz pair`.")
                        } else {
                            Err("Invalid pairing code.")
                        }
                    }
                }
            };

            match result {
                Ok(()) => {
                    h.state.pairing = None;
                    let profile_id = format!(
                        "prof-{}",
                        hex::encode(random_bytes::<8>().unwrap_or([0u8; 8]))
                    );
                    let token = random_token_hex()?;
                    let token_hash = sha256_hex(token.as_bytes());
                    h.state.profiles.insert(
                        profile_id.clone(),
                        PairedProfile {
                            name: profile_name,
                            token_hash,
                            extension_origin: origin.clone(),
                            created_at_unix: now,
                        },
                    );
                    h.save_state();
                    let _ = out_tx
                        .send(
                            json!({
                                "type": "paired",
                                "profileId": profile_id,
                                "token": token
                            })
                            .to_string(),
                        )
                        .await;
                    Some(profile_id)
                }
                Err(reason) => {
                    let _ = out_tx
                        .send(json!({"type": "error", "error": reason}).to_string())
                        .await;
                    None
                }
            }
        }
        Some("auth") => {
            let profile_id = msg.get("profileId").and_then(Value::as_str).unwrap_or("");
            let token = msg.get("token").and_then(Value::as_str).unwrap_or("");
            let token_hash = sha256_hex(token.as_bytes());
            let valid = {
                let h = hub.lock().await;
                h.state.profiles.get(profile_id).is_some_and(|p| {
                    constant_time_eq_str(&p.token_hash, &token_hash) && p.extension_origin == origin
                })
            };
            if valid {
                let _ = out_tx
                    .send(json!({"type": "authed", "profileId": profile_id}).to_string())
                    .await;
                Some(profile_id.to_string())
            } else {
                let _ = out_tx
                    .send(json!({"type": "error", "error": "Authentication failed; please pair again."}).to_string())
                    .await;
                None
            }
        }
        _ => {
            let _ = out_tx
                .send(
                    json!({"type": "error", "error": "First frame must be `pair` or `auth`"})
                        .to_string(),
                )
                .await;
            None
        }
    };

    let Some(profile_id) = authed_profile else {
        tokio::time::sleep(Duration::from_millis(50)).await;
        writer.abort();
        return Ok(());
    };

    // 2. Register this authenticated extension connection as active.
    {
        let mut h = hub.lock().await;
        h.extension_tx = Some(out_tx.clone());
        h.extension_profile = Some(profile_id.clone());
    }

    // 3. Process tab inventory updates, CDP responses, CDP events, and keepalive pings.
    while let Some(frame) = source.next().await {
        let text = match frame {
            Ok(Message::Text(t)) => t,
            Ok(Message::Ping(_)) => continue,
            Ok(Message::Close(_)) | Err(_) => break,
            _ => continue,
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        match val.get("type").and_then(Value::as_str) {
            Some("ping") => {
                let _ = out_tx.send(json!({"type": "pong"}).to_string()).await;
            }
            Some("tabs") => {
                if let Some(arr) = val.get("tabs").and_then(Value::as_array) {
                    let mut h = hub.lock().await;
                    h.shared_tabs.clear();
                    for item in arr {
                        if let Ok(tab) = serde_json::from_value::<SharedTab>(item.clone()) {
                            h.shared_tabs.insert(tab.tab_id, tab);
                        }
                    }
                }
            }
            Some("cdpResult") => {
                if let Some(req_id) = val.get("reqId").and_then(Value::as_u64) {
                    let result = val.get("result").cloned().unwrap_or_else(|| json!({}));
                    let tx = { hub.lock().await.pending_ext_reqs.remove(&req_id) };
                    if let Some(tx) = tx {
                        let _ = tx.send(Ok(result));
                    }
                }
            }
            Some("cdpError") => {
                if let Some(req_id) = val.get("reqId").and_then(Value::as_u64) {
                    let err_msg = val
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("extension CDP command failed")
                        .to_string();
                    let tx = { hub.lock().await.pending_ext_reqs.remove(&req_id) };
                    if let Some(tx) = tx {
                        let _ = tx.send(Err(anyhow!("{err_msg}")));
                    }
                }
            }
            Some("cdpEvent") => {
                if let (Some(tab_id), Some(method)) = (
                    val.get("tabId").and_then(Value::as_i64),
                    val.get("method").and_then(Value::as_str),
                ) {
                    let params = val.get("params").cloned().unwrap_or_else(|| json!({}));
                    let payload = json!({
                        "sessionId": format!("relay-tab-{tab_id}"),
                        "method": method,
                        "params": params
                    })
                    .to_string();
                    let clients: Vec<mpsc::Sender<String>> = {
                        let h = hub.lock().await;
                        if !h.shared_tabs.contains_key(&tab_id) {
                            Vec::new()
                        } else {
                            h.cdp_clients.values().cloned().collect()
                        }
                    };
                    for tx in clients {
                        let _ = tx.send(payload.clone()).await;
                    }
                }
            }
            _ => {}
        }
    }

    // 4. Clean up on extension disconnect.
    {
        let mut h = hub.lock().await;
        if h.extension_profile.as_deref() == Some(&profile_id) {
            h.extension_tx = None;
            h.extension_profile = None;
            h.shared_tabs.clear();
            h.fail_all_pending("browser extension disconnected from relay");
        }
    }
    writer.abort();
    Ok(())
}

async fn call_extension(
    hub: &Arc<Mutex<RelayHub>>,
    next_id: &Arc<AtomicU64>,
    mut payload: Value,
) -> Result<Value> {
    let req_id = next_id.fetch_add(1, Ordering::Relaxed);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("reqId".to_string(), json!(req_id));
    }
    let (tx, rx) = oneshot::channel();
    let ext_tx = {
        let mut h = hub.lock().await;
        let Some(sender) = h.extension_tx.clone() else {
            return Err(anyhow!(
                "No browser extension is currently connected to the relay (open Chrome and connect the papz extension)"
            ));
        };
        h.pending_ext_reqs.insert(req_id, tx);
        sender
    };

    if ext_tx.send(payload.to_string()).await.is_err() {
        hub.lock().await.pending_ext_reqs.remove(&req_id);
        return Err(anyhow!("browser extension channel closed"));
    }

    match tokio::time::timeout(EXT_CALL_TIMEOUT, rx).await {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(anyhow!("extension request cancelled")),
        Err(_) => {
            hub.lock().await.pending_ext_reqs.remove(&req_id);
            Err(anyhow!(
                "extension request timed out after {}s",
                EXT_CALL_TIMEOUT.as_secs()
            ))
        }
    }
}

async fn handle_cdp_client_ws(
    ws_stream: tokio_tungstenite::WebSocketStream<TcpStream>,
    hub: Arc<Mutex<RelayHub>>,
    next_id: Arc<AtomicU64>,
) -> Result<()> {
    let (mut sink, mut source) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let client_id = next_id.fetch_add(1, Ordering::Relaxed);
    {
        hub.lock()
            .await
            .cdp_clients
            .insert(client_id, out_tx.clone());
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if sink.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    while let Some(frame) = source.next().await {
        let text = match frame {
            Ok(Message::Text(t)) => t,
            Ok(Message::Close(_)) | Err(_) => break,
            _ => continue,
        };
        let Ok(req) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(id) = req.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        let session_id = req
            .get("sessionId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let hub_c = Arc::clone(&hub);
        let next_id_c = Arc::clone(&next_id);
        let out_c = out_tx.clone();
        tokio::spawn(async move {
            let reply = match dispatch_cdp_over_relay(
                &hub_c,
                &next_id_c,
                session_id.as_deref(),
                &method,
                params,
            )
            .await
            {
                Ok(result) => json!({ "id": id, "result": result }),
                Err(e) => json!({
                    "id": id,
                    "error": { "code": -32000, "message": e.to_string() }
                }),
            };
            let _ = out_c.send(reply.to_string()).await;
        });
    }

    hub.lock().await.cdp_clients.remove(&client_id);
    writer.abort();
    Ok(())
}

async fn dispatch_cdp_over_relay(
    hub: &Arc<Mutex<RelayHub>>,
    next_id: &Arc<AtomicU64>,
    session_id: Option<&str>,
    method: &str,
    params: Value,
) -> Result<Value> {
    if let Some(sid) = session_id {
        let tab_id =
            parse_relay_tab_id(sid).ok_or_else(|| anyhow!("unknown relay sessionId '{sid}'"))?;
        let tab = {
            let h = hub.lock().await;
            h.shared_tabs.get(&tab_id).cloned()
        }
        .ok_or_else(|| {
            anyhow!(
                "Tab #{tab_id} is not shared with papz (share the tab in the browser extension popup first)"
            )
        })?;

        if tab.read_only && !is_cdp_method_allowed_on_readonly_tab(method, &params) {
            return Err(anyhow!(
                "Blocked CDP method '{method}' on tab #{tab_id}: tab is locked Read-Only by the user in the browser extension"
            ));
        }

        // Virtual no-op for Target.setAutoAttach inside relay tab sessions (MV3 chrome.debugger
        // attaches per-tab rather than spawning flat OOPIF browser sessions).
        if method == "Target.setAutoAttach" {
            return Ok(json!({}));
        }

        return call_extension(
            hub,
            next_id,
            json!({
                "type": "cdp",
                "tabId": tab_id,
                "method": method,
                "params": params
            }),
        )
        .await;
    }

    // Browser-level CDP methods translated by the relay.
    match method {
        "Browser.getVersion" => Ok(json!({
            "protocolVersion": "1.3",
            "product": "Chrome/papz-relay",
            "userAgent": "papz-relay"
        })),
        "Target.getTargets" => {
            let infos: Vec<Value> = {
                let h = hub.lock().await;
                let mut tabs: Vec<&SharedTab> = h.shared_tabs.values().collect();
                tabs.sort_by_key(|t| t.tab_id);
                tabs.into_iter()
                    .map(|t| {
                        json!({
                            "targetId": t.target_id(),
                            "type": "page",
                            "title": t.title,
                            "url": t.url,
                            "attached": true,
                            "readOnly": t.read_only,
                            "ownedByAgent": t.owned_by_agent
                        })
                    })
                    .collect()
            };
            Ok(json!({ "targetInfos": infos }))
        }
        "Target.attachToTarget" => {
            let target_id = params
                .get("targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("Target.attachToTarget missing targetId"))?;
            let tab_id = parse_relay_tab_id(target_id)
                .ok_or_else(|| anyhow!("invalid relay targetId '{target_id}'"))?;
            let exists = { hub.lock().await.shared_tabs.contains_key(&tab_id) };
            if !exists {
                return Err(anyhow!(
                    "Tab '{target_id}' is not shared with papz by the browser extension"
                ));
            }
            Ok(json!({ "sessionId": target_id }))
        }
        "Target.createTarget" => {
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("about:blank");
            let res = call_extension(
                hub,
                next_id,
                json!({
                    "type": "createTab",
                    "url": url
                }),
            )
            .await?;
            let tab_id = res
                .get("tabId")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("extension createTab response missing tabId"))?;
            let tab = SharedTab {
                tab_id,
                url: url.to_string(),
                title: String::new(),
                read_only: res
                    .get("readOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                owned_by_agent: true,
            };
            let tid = tab.target_id();
            hub.lock().await.shared_tabs.insert(tab_id, tab);
            Ok(json!({ "targetId": tid }))
        }
        "Target.activateTarget" => {
            let target_id = params.get("targetId").and_then(Value::as_str).unwrap_or("");
            if let Some(tab_id) = parse_relay_tab_id(target_id) {
                let _ = call_extension(
                    hub,
                    next_id,
                    json!({ "type": "activateTab", "tabId": tab_id }),
                )
                .await;
            }
            Ok(json!({}))
        }
        "Target.closeTarget" => {
            let target_id = params.get("targetId").and_then(Value::as_str).unwrap_or("");
            if let Some(tab_id) = parse_relay_tab_id(target_id) {
                let owned = {
                    hub.lock()
                        .await
                        .shared_tabs
                        .get(&tab_id)
                        .is_some_and(|t| t.owned_by_agent)
                };
                if !owned {
                    // Non-destructive: never close a tab the user shared from their own browser.
                    return Ok(json!({ "success": false }));
                }
                let _ =
                    call_extension(hub, next_id, json!({ "type": "closeTab", "tabId": tab_id }))
                        .await;
                hub.lock().await.shared_tabs.remove(&tab_id);
                return Ok(json!({ "success": true }));
            }
            Ok(json!({ "success": false }))
        }
        "Browser.close" => {
            // Relay NEVER shuts down the user's browser.
            Ok(json!({}))
        }
        "Target.createBrowserContext" | "Target.setAutoAttach" => Ok(json!({})),
        other => Err(anyhow!(
            "Unsupported browser-level CDP method '{other}' on papz relay"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crockford_codes_and_extension_origin_checks() {
        let code = generate_pairing_code().expect("pairing code");
        assert_eq!(code.len(), 9);
        assert_eq!(code.as_bytes()[4], b'-');
        assert_eq!(normalize_pairing_code("abcd-ef0o"), "ABCDEF00");
        assert_eq!(normalize_pairing_code("il10- o "), "11100");

        assert!(is_allowed_extension_origin(
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
        ));
        assert!(is_allowed_extension_origin(
            "moz-extension://12345678-1234-1234-1234-1234567890ab"
        ));
        assert!(!is_allowed_extension_origin("https://evil.example.com"));
        assert!(!is_allowed_extension_origin("http://127.0.0.1:8080"));
        assert!(!is_allowed_extension_origin(""));
    }

    #[test]
    fn enforces_relay_per_tab_read_only_cdp_policy() {
        assert!(is_cdp_method_allowed_on_readonly_tab(
            "Page.navigate",
            &json!({})
        ));
        assert!(is_cdp_method_allowed_on_readonly_tab(
            "Page.captureScreenshot",
            &json!({})
        ));
        assert!(is_cdp_method_allowed_on_readonly_tab(
            "Input.dispatchMouseEvent",
            &json!({ "type": "mouseWheel", "deltaY": 300 })
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "Input.dispatchMouseEvent",
            &json!({ "type": "mousePressed", "x": 10, "y": 10 })
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "Input.dispatchKeyEvent",
            &json!({ "type": "keyDown", "key": "Enter" })
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "Input.insertText",
            &json!({ "text": "post" })
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "Network.setCookie",
            &json!({})
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "Network.clearBrowserCookies",
            &json!({})
        ));
        assert!(!is_cdp_method_allowed_on_readonly_tab(
            "DOM.setFileInputFiles",
            &json!({})
        ));
    }
}
