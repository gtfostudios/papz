//! Pure-Rust `#![forbid(unsafe_code)]` RFC 1928 / RFC 1929 `socks5h://` outbound proxy client.
//!
//! Security boundary:
//! - Only `socks5h://` is accepted so domain targets are ALWAYS sent as `ATYP=0x03` (DOMAINNAME)
//!   for remote DNS resolution — target hostnames never leak to the local resolver.
//! - Enforces target SSRF policy (`papz_net`) before opening a tunnel to the proxy (blocking
//!   internal hostnames, private/reserved IPv4/IPv6 + transition ranges, and legacy `inet_aton`
//!   numeric/octal/hex IPv4 bypasses when `block_private_networks` is enabled), while allowing
//!   explicitly operator-configured proxy endpoints (such as loopback Tor/SSH SOCKS5 listeners).
//! - Rejects CRLF, null bytes, control characters, and RFC 1928 oversized (>255-byte) hostnames.

use crate::{connect_happy_eyeballs, idna_to_ascii, WireError, HAPPY_EYEBALLS_DELAY};
use papz_net::{is_blocked_internal_host, is_private_or_reserved_ip};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

const SOCKS_VERSION_5: u8 = 0x05;
const AUTH_METHOD_NO_AUTH: u8 = 0x00;
const AUTH_METHOD_USER_PASS: u8 = 0x02;
const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const USER_PASS_SUBNEG_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Conventional IANA TCP port for SOCKS5 (RFC 1928 §3).
pub const DEFAULT_SOCKS5_PORT: u16 = 1080;
/// Maximum RFC 1928 `ATYP=0x03` domain length (1-octet length prefix).
pub const MAX_SOCKS5_DOMAIN_LEN: usize = 255;
/// Maximum RFC 1929 username/password octet length (1-octet length prefix).
pub const MAX_SOCKS5_CRED_LEN: usize = 255;

/// RFC 1929 username/password credentials with redacted `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5Auth {
    username: String,
    password: String,
}

impl Socks5Auth {
    /// Validates RFC 1929 credential bounds (`username` 1..=255 bytes, `password` 0..=255 bytes)
    /// and rejects CRLF / null-byte control characters.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidUrl`] when credentials are empty, oversized, or contain control bytes.
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, WireError> {
        let username = username.into();
        let password = password.into();
        if username.is_empty() {
            return Err(WireError::InvalidUrl(
                "SOCKS5h proxy username must not be empty".into(),
            ));
        }
        if username.len() > MAX_SOCKS5_CRED_LEN {
            return Err(WireError::InvalidUrl(format!(
                "SOCKS5h proxy username exceeds {MAX_SOCKS5_CRED_LEN}-byte RFC 1929 limit"
            )));
        }
        if password.len() > MAX_SOCKS5_CRED_LEN {
            return Err(WireError::InvalidUrl(format!(
                "SOCKS5h proxy password exceeds {MAX_SOCKS5_CRED_LEN}-byte RFC 1929 limit"
            )));
        }
        if contains_crlf_or_nul(&username) || contains_crlf_or_nul(&password) {
            return Err(WireError::InvalidUrl(
                "SOCKS5h proxy credentials contain forbidden control characters".into(),
            ));
        }
        Ok(Self { username, password })
    }

    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for Socks5Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Auth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Validated `socks5h://[user:pass@]host[:port]` outbound proxy endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5hProxy {
    host: String,
    port: u16,
    auth: Option<Socks5Auth>,
}

impl Socks5hProxy {
    /// Parses and validates a `socks5h://[user:pass@]host[:port]` proxy URI.
    ///
    /// Strictly requires the `socks5h` scheme (rejecting `socks5://` to prevent local DNS leaks),
    /// rejects CRLF/null/control bytes, percent-decodes optional userinfo, and enforces non-zero ports.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidUrl`] on unsupported schemes, malformed host/port, or invalid auth.
    pub fn parse(raw: &str) -> Result<Self, WireError> {
        // 1. Reject raw control bytes (including CR, LF, NUL, DEL) before trimming.
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(WireError::InvalidUrl(
                "proxy URL contains forbidden control characters".into(),
            ));
        }
        let trimmed = raw.trim_matches(' ');
        if trimmed.is_empty() {
            return Err(WireError::InvalidUrl("proxy URL must not be empty".into()));
        }

        // 2. Require `socks5h://` strictly to guarantee remote DNS resolution.
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| WireError::InvalidUrl("proxy URL must include 'socks5h://' scheme".into()))?;
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc == "socks5" {
            return Err(WireError::InvalidUrl(
                "unsupported proxy scheme 'socks5': use 'socks5h://' to enforce remote DNS resolution without local DNS leaks".into(),
            ));
        }
        if scheme_lc != "socks5h" {
            return Err(WireError::InvalidUrl(format!(
                "unsupported proxy scheme '{scheme_lc}' (expected 'socks5h://')"
            )));
        }

        // 3. Reject query strings, fragments, whitespace, and non-root paths.
        if rest.contains(['?', '#', '\\', ' ']) {
            return Err(WireError::InvalidUrl(
                "proxy URL must not contain query, fragment, backslash, or spaces".into(),
            ));
        }
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains('/') {
            return Err(WireError::InvalidUrl(
                "proxy URL must contain only [user:pass@]host[:port] without a path".into(),
            ));
        }

        // 4. Split optional `[user[:pass]@]` userinfo from `host[:port]`.
        let (auth, host_port) = if let Some((userinfo, hp)) = authority.rsplit_once('@') {
            if userinfo.is_empty() || userinfo.contains('@') {
                return Err(WireError::InvalidUrl(
                    "malformed proxy userinfo (percent-encode literal '@' as '%40')".into(),
                ));
            }
            let (raw_user, raw_pass) = match userinfo.split_once(':') {
                Some((u, p)) => (u, p),
                None => (userinfo, ""),
            };
            let user = percent_decode(raw_user)?;
            let pass = percent_decode(raw_pass)?;
            (Some(Socks5Auth::new(user, pass)?), hp)
        } else {
            (None, authority)
        };

        // 5. Parse proxy host (IPv4, bracketed IPv6, or IDNA domain) and non-zero port.
        let (host, port) = parse_host_and_port(host_port, DEFAULT_SOCKS5_PORT)?;
        Ok(Self { host, port, auth })
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn auth(&self) -> Option<&Socks5Auth> {
        self.auth.as_ref()
    }

    #[must_use]
    pub const fn has_auth(&self) -> bool {
        self.auth.is_some()
    }
}

impl fmt::Display for Socks5hProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("socks5h://")?;
        if self.auth.is_some() {
            f.write_str("***@")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Debug for Socks5hProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5hProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.auth.is_some())
            .finish()
    }
}

/// Validated RFC 1928 target destination address (never locally DNS-resolved for domains).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Target {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Domain(String),
}

impl Socks5Target {
    /// Classifies and validates `raw_host` into an IPv4 (`ATYP=0x01`), IPv6 (`ATYP=0x04`),
    /// or IDNA2008 ASCII domain (`ATYP=0x03`, max 255 octets) without invoking local DNS.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidUrl`] for empty, malformed, control-byte, or >255-byte targets.
    pub fn parse(raw_host: &str) -> Result<Self, WireError> {
        if raw_host.is_empty() {
            return Err(WireError::InvalidUrl("SOCKS5 target host is empty".into()));
        }
        if raw_host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(WireError::InvalidUrl(
                "SOCKS5 target host contains forbidden control or whitespace characters".into(),
            ));
        }

        // Bracketed IPv6 literal (as emitted by `ParsedUrl::parse_http`).
        if raw_host.starts_with('[') || raw_host.ends_with(']') {
            let inner = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or_else(|| {
                    WireError::InvalidUrl("malformed bracketed IPv6 target host".into())
                })?;
            let v6: Ipv6Addr = inner
                .parse()
                .map_err(|_| WireError::InvalidUrl(format!("invalid IPv6 target host '{inner}'")))?;
            return Ok(Self::Ipv6(v6));
        }

        if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
            return Ok(Self::Ipv4(v4));
        }
        if let Ok(v6) = raw_host.parse::<Ipv6Addr>() {
            return Ok(Self::Ipv6(v6));
        }

        // Reject delimiters that indicate injection or unbracketed IPv6/port confusion.
        if raw_host.contains([':', '/', '\\', '?', '#', '@', '%']) {
            return Err(WireError::InvalidUrl(
                "SOCKS5 target hostname contains invalid delimiter characters".into(),
            ));
        }
        if raw_host.len() > MAX_SOCKS5_DOMAIN_LEN {
            return Err(WireError::InvalidUrl(format!(
                "SOCKS5 target hostname exceeds {MAX_SOCKS5_DOMAIN_LEN}-byte RFC 1928 limit"
            )));
        }
        if raw_host.starts_with('.') || raw_host.contains("..") {
            return Err(WireError::InvalidUrl(
                "SOCKS5 target hostname contains empty DNS label".into(),
            ));
        }

        let ascii = idna_to_ascii(raw_host)?;
        if ascii.len() > MAX_SOCKS5_DOMAIN_LEN {
            return Err(WireError::InvalidUrl(format!(
                "SOCKS5 target hostname exceeds {MAX_SOCKS5_DOMAIN_LEN}-byte RFC 1928 limit"
            )));
        }
        if !ascii
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(WireError::InvalidUrl(
                "SOCKS5 target hostname contains invalid hostname characters".into(),
            ));
        }
        Ok(Self::Domain(ascii))
    }

    #[must_use]
    pub const fn atyp_byte(&self) -> u8 {
        match self {
            Self::Ipv4(_) => ATYP_IPV4,
            Self::Ipv6(_) => ATYP_IPV6,
            Self::Domain(_) => ATYP_DOMAIN,
        }
    }
}

/// RFC 1928 §6 `REP` reply codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5ReplyCode {
    Succeeded,
    GeneralFailure,
    ConnectionNotAllowed,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionRefused,
    TtlExpired,
    CommandNotSupported,
    AddressTypeNotSupported,
    Unassigned(u8),
}

impl Socks5ReplyCode {
    #[must_use]
    pub const fn from_byte(code: u8) -> Self {
        match code {
            0x00 => Self::Succeeded,
            0x01 => Self::GeneralFailure,
            0x02 => Self::ConnectionNotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            other => Self::Unassigned(other),
        }
    }

    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Succeeded => 0x00,
            Self::GeneralFailure => 0x01,
            Self::ConnectionNotAllowed => 0x02,
            Self::NetworkUnreachable => 0x03,
            Self::HostUnreachable => 0x04,
            Self::ConnectionRefused => 0x05,
            Self::TtlExpired => 0x06,
            Self::CommandNotSupported => 0x07,
            Self::AddressTypeNotSupported => 0x08,
            Self::Unassigned(code) => code,
        }
    }
}

impl fmt::Display for Socks5ReplyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Succeeded => write!(f, "succeeded (0x00)"),
            Self::GeneralFailure => write!(f, "general SOCKS server failure (0x01)"),
            Self::ConnectionNotAllowed => write!(f, "connection not allowed by ruleset (0x02)"),
            Self::NetworkUnreachable => write!(f, "network unreachable (0x03)"),
            Self::HostUnreachable => write!(f, "host unreachable (0x04)"),
            Self::ConnectionRefused => write!(f, "connection refused (0x05)"),
            Self::TtlExpired => write!(f, "TTL expired (0x06)"),
            Self::CommandNotSupported => write!(f, "command not supported (0x07)"),
            Self::AddressTypeNotSupported => write!(f, "address type not supported (0x08)"),
            Self::Unassigned(code) => write!(f, "unassigned SOCKS5 error code (0x{code:02x})"),
        }
    }
}

/// Server-reported `BND.ADDR` / `BND.PORT` from a successful RFC 1928 §6 CONNECT reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5BoundAddr {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

/// Enforces `papz-wire` SSRF policy on a proxied destination without performing local DNS lookups.
///
/// When `block_private_networks` is true:
/// - Rejects private/reserved IPv4 and IPv6 literals (including IPv4-mapped, IPv4-compatible,
///   NAT64, 6to4, Teredo, ULA, link-local, metadata, loopback, and multicast ranges).
/// - Rejects internal hostnames (`localhost`, `.localhost`, `.local`, `.internal`, `.home.arpa`,
///   `metadata.google.internal`).
/// - Rejects legacy `inet_aton` non-canonical IPv4 literals (`2130706433`, `0x7f000001`,
///   `0177.0.0.1`, `127.1`) that resolve to private/reserved IPv4 addresses on remote proxies.
///
/// # Errors
/// Returns [`WireError::SsrfBlocked`] when `block_private_networks` is true and the target is blocked.
pub fn validate_proxied_target_ssrf(
    target: &Socks5Target,
    block_private_networks: bool,
) -> Result<(), WireError> {
    if !block_private_networks {
        return Ok(());
    }
    match target {
        Socks5Target::Ipv4(v4) => {
            let ip = IpAddr::V4(*v4);
            if is_private_or_reserved_ip(ip) {
                return Err(WireError::SsrfBlocked(format!(
                    "SSRF guard blocked private or reserved IPv4 target {v4} via SOCKS5h proxy"
                )));
            }
        }
        Socks5Target::Ipv6(v6) => {
            let ip = IpAddr::V6(*v6);
            if is_private_or_reserved_ip(ip) {
                return Err(WireError::SsrfBlocked(format!(
                    "SSRF guard blocked private or reserved IPv6 target {v6} via SOCKS5h proxy"
                )));
            }
        }
        Socks5Target::Domain(host) => {
            if is_blocked_internal_host(host) {
                return Err(WireError::SsrfBlocked(format!(
                    "SSRF guard blocked internal hostname '{host}' via SOCKS5h proxy"
                )));
            }
            if let Some(legacy_v4) = parse_legacy_ipv4_literal(host) {
                if is_private_or_reserved_ip(IpAddr::V4(legacy_v4)) {
                    return Err(WireError::SsrfBlocked(format!(
                        "SSRF guard blocked non-canonical private IPv4 literal '{host}' ({legacy_v4}) via SOCKS5h proxy"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Executes the RFC 1928 method negotiation, optional RFC 1929 username/password subnegotiation,
/// and RFC 1928 `CONNECT` handshake over an already-connected async byte stream.
///
/// Reads exact byte counts directly from `stream` (zero buffering) so no tunneled application
/// or TLS bytes arriving immediately after the SOCKS5 reply are ever consumed.
///
/// # Errors
/// Returns [`WireError::InvalidUrl`], [`WireError::Protocol`], or [`WireError::Io`].
pub async fn socks5h_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: Option<&Socks5Auth>,
    target: &Socks5Target,
    target_port: u16,
) -> Result<Socks5BoundAddr, WireError> {
    if target_port == 0 {
        return Err(WireError::InvalidUrl(
            "SOCKS5 target port must be non-zero".into(),
        ));
    }

    // 1. Method selection greeting (RFC 1928 §3).
    // Offer ONLY the configured auth method so configured credentials are never silently downgraded.
    let offered_method = if auth.is_some() {
        AUTH_METHOD_USER_PASS
    } else {
        AUTH_METHOD_NO_AUTH
    };
    let greeting = [SOCKS_VERSION_5, 0x01, offered_method];
    stream
        .write_all(&greeting)
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 greeting write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 greeting flush failed: {e}")))?;

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 method reply read failed: {e}")))?;
    if method_reply[0] != SOCKS_VERSION_5 {
        return Err(WireError::Protocol(format!(
            "SOCKS5 proxy returned invalid protocol version 0x{:02x}",
            method_reply[0]
        )));
    }
    match (auth, method_reply[1]) {
        (None, AUTH_METHOD_NO_AUTH) => {}
        (Some(creds), AUTH_METHOD_USER_PASS) => {
            // 2. RFC 1929 username/password subnegotiation.
            let u_bytes = creds.username().as_bytes();
            let p_bytes = creds.password().as_bytes();
            if u_bytes.is_empty()
                || u_bytes.len() > MAX_SOCKS5_CRED_LEN
                || p_bytes.len() > MAX_SOCKS5_CRED_LEN
            {
                return Err(WireError::InvalidUrl(
                    "SOCKS5h credentials out of RFC 1929 bounds".into(),
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + u_bytes.len() + p_bytes.len());
            auth_req.push(USER_PASS_SUBNEG_VERSION);
            auth_req.push(u_bytes.len() as u8);
            auth_req.extend_from_slice(u_bytes);
            auth_req.push(p_bytes.len() as u8);
            auth_req.extend_from_slice(p_bytes);
            stream
                .write_all(&auth_req)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 auth write failed: {e}")))?;
            stream
                .flush()
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 auth flush failed: {e}")))?;

            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 auth reply read failed: {e}")))?;
            if auth_reply[0] != USER_PASS_SUBNEG_VERSION {
                return Err(WireError::Protocol(format!(
                    "SOCKS5 proxy returned invalid RFC 1929 auth version 0x{:02x}",
                    auth_reply[0]
                )));
            }
            if auth_reply[1] != 0x00 {
                return Err(WireError::Protocol(format!(
                    "SOCKS5 username/password authentication rejected (status 0x{:02x})",
                    auth_reply[1]
                )));
            }
        }
        (_, AUTH_METHOD_NO_ACCEPTABLE) => {
            return Err(WireError::Protocol(
                "SOCKS5 proxy rejected offered authentication methods (0xFF)".into(),
            ));
        }
        (None, AUTH_METHOD_USER_PASS) => {
            return Err(WireError::Protocol(
                "SOCKS5 proxy requires username/password authentication".into(),
            ));
        }
        (_, other) => {
            return Err(WireError::Protocol(format!(
                "SOCKS5 proxy selected unoffered authentication method 0x{other:02x}"
            )));
        }
    }

    // 3. Encode and send RFC 1928 §4 CONNECT request (`ATYP=0x01`/`0x03`/`0x04`).
    let mut req = Vec::with_capacity(4 + 1 + MAX_SOCKS5_DOMAIN_LEN + 2);
    req.extend_from_slice(&[SOCKS_VERSION_5, CMD_CONNECT, 0x00]);
    match target {
        Socks5Target::Ipv4(v4) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&v4.octets());
        }
        Socks5Target::Ipv6(v6) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&v6.octets());
        }
        Socks5Target::Domain(domain) => {
            if domain.is_empty() || domain.len() > MAX_SOCKS5_DOMAIN_LEN {
                return Err(WireError::InvalidUrl(format!(
                    "SOCKS5 target hostname length {} out of RFC 1928 bounds",
                    domain.len()
                )));
            }
            req.push(ATYP_DOMAIN);
            req.push(domain.len() as u8);
            req.extend_from_slice(domain.as_bytes());
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 CONNECT write failed: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 CONNECT flush failed: {e}")))?;

    // 4. Read RFC 1928 §6 CONNECT reply header `[VER, REP, RSV, ATYP]`.
    let mut reply_hdr = [0u8; 4];
    stream
        .read_exact(&mut reply_hdr)
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5 CONNECT reply read failed: {e}")))?;
    if reply_hdr[0] != SOCKS_VERSION_5 {
        return Err(WireError::Protocol(format!(
            "SOCKS5 CONNECT reply had invalid version 0x{:02x}",
            reply_hdr[0]
        )));
    }
    if reply_hdr[2] != 0x00 {
        return Err(WireError::Protocol(format!(
            "SOCKS5 CONNECT reply had non-zero reserved byte 0x{:02x}",
            reply_hdr[2]
        )));
    }
    let reply_code = Socks5ReplyCode::from_byte(reply_hdr[1]);
    if reply_code != Socks5ReplyCode::Succeeded {
        return Err(WireError::Protocol(format!(
            "SOCKS5 CONNECT failed: {reply_code}"
        )));
    }

    // 5. Consume `BND.ADDR` + `BND.PORT` cleanly so the tunneled stream starts on the exact next byte.
    let bound = match reply_hdr[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 IPv4 BND.ADDR read failed: {e}")))?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Socks5BoundAddr::Ipv4(ip, port)
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 IPv6 BND.ADDR read failed: {e}")))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Socks5BoundAddr::Ipv6(ip, port)
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 domain BND.ADDR len failed: {e}")))?;
            let dom_len = usize::from(len_buf[0]);
            let mut buf = vec![0u8; dom_len + 2];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| WireError::Io(format!("SOCKS5 domain BND.ADDR read failed: {e}")))?;
            let dom = String::from_utf8_lossy(&buf[..dom_len]).into_owned();
            let port = u16::from_be_bytes([buf[dom_len], buf[dom_len + 1]]);
            Socks5BoundAddr::Domain(dom, port)
        }
        other => {
            return Err(WireError::Protocol(format!(
                "SOCKS5 CONNECT reply had unsupported ATYP 0x{other:02x}"
            )));
        }
    };

    Ok(bound)
}

/// Opens a TCP tunnel to `(target_host, target_port)` through `proxy` using RFC 1928/1929 SOCKS5h.
///
/// Validates target syntax and SSRF rules BEFORE connecting to the proxy endpoint, resolves only
/// the operator-configured proxy host locally (allowing loopback/LAN proxy hosts), and sends domain
/// targets via `ATYP=0x03` so target DNS never leaks locally.
///
/// # Errors
/// Returns [`WireError`] on invalid target, SSRF violation, proxy dial failure, or SOCKS5 error.
pub async fn socks5h_connect(
    proxy: &Socks5hProxy,
    target_host: &str,
    target_port: u16,
    block_private_networks: bool,
) -> Result<TcpStream, WireError> {
    // 1. Validate target host/port and enforce SSRF rules BEFORE contacting the proxy.
    if target_port == 0 {
        return Err(WireError::InvalidUrl(
            "SOCKS5 target port must be non-zero".into(),
        ));
    }
    let target = Socks5Target::parse(target_host)?;
    validate_proxied_target_ssrf(&target, block_private_networks)?;

    // 2. Resolve and connect to the explicitly configured proxy endpoint (loopback/LAN allowed).
    let proxy_addrs = resolve_proxy_endpoint(proxy).await?;
    let mut tcp = connect_happy_eyeballs(&proxy_addrs, HAPPY_EYEBALLS_DELAY)
        .await
        .map_err(|e| WireError::Io(format!("SOCKS5h proxy {proxy} connect failed: {e}")))?;

    // 3. Complete RFC 1928/1929 tunnel negotiation.
    let _bound = socks5h_handshake(&mut tcp, proxy.auth(), &target, target_port).await?;
    Ok(tcp)
}

async fn resolve_proxy_endpoint(proxy: &Socks5hProxy) -> Result<Vec<SocketAddr>, WireError> {
    if let Ok(ip) = proxy.host().parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, proxy.port())]);
    }
    let addrs: Vec<SocketAddr> = lookup_host((proxy.host(), proxy.port()))
        .await
        .map_err(|e| {
            WireError::Io(format!(
                "DNS lookup failed for SOCKS5h proxy {}:{}: {e}",
                proxy.host(),
                proxy.port()
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(WireError::Io(format!(
            "DNS lookup returned no addresses for SOCKS5h proxy {}:{}",
            proxy.host(),
            proxy.port()
        )));
    }
    Ok(addrs)
}

fn contains_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn percent_decode(input: &str) -> Result<String, WireError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(WireError::InvalidUrl(
                    "truncated percent-escape in proxy credentials".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                WireError::InvalidUrl("invalid percent-escape in proxy credentials".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                WireError::InvalidUrl("invalid percent-escape in proxy credentials".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| WireError::InvalidUrl("proxy credentials are not valid UTF-8".into()))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_host_and_port(host_port: &str, default_port: u16) -> Result<(String, u16), WireError> {
    if host_port.is_empty() {
        return Err(WireError::InvalidUrl("proxy host must not be empty".into()));
    }
    if host_port.starts_with('[') {
        let Some(end) = host_port.find(']') else {
            return Err(WireError::InvalidUrl(
                "unterminated '[' in IPv6 proxy host".into(),
            ));
        };
        let raw_ip = &host_port[1..end];
        let v6: Ipv6Addr = raw_ip
            .parse()
            .map_err(|_| WireError::InvalidUrl(format!("invalid IPv6 proxy host '{raw_ip}'")))?;
        let after = &host_port[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            parse_nonzero_port(p_str)?
        } else {
            return Err(WireError::InvalidUrl(
                "unexpected characters after ']' in proxy host".into(),
            ));
        };
        return Ok((v6.to_string(), port));
    }

    if host_port.contains(['[', ']']) {
        return Err(WireError::InvalidUrl(
            "unexpected bracket in proxy host".into(),
        ));
    }

    let (raw_host, port) = if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            return Err(WireError::InvalidUrl(
                "IPv6 proxy host must be enclosed in brackets '[...]'".into(),
            ));
        }
        (h, parse_nonzero_port(p_str)?)
    } else {
        (host_port, default_port)
    };

    if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
        return Ok((v4.to_string(), port));
    }
    if raw_host.starts_with('.') || raw_host.contains("..") {
        return Err(WireError::InvalidUrl(
            "proxy hostname contains empty DNS label".into(),
        ));
    }
    let ascii = idna_to_ascii(raw_host)?;
    if !ascii
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WireError::InvalidUrl(
            "proxy hostname contains invalid characters".into(),
        ));
    }
    Ok((ascii, port))
}

fn parse_nonzero_port(p_str: &str) -> Result<u16, WireError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WireError::InvalidUrl(format!(
            "invalid proxy port '{p_str}'"
        )));
    }
    let port = p_str
        .parse::<u16>()
        .map_err(|_| WireError::InvalidUrl(format!("invalid proxy port '{p_str}'")))?;
    if port == 0 {
        return Err(WireError::InvalidUrl(
            "proxy port must be in 1..=65535".into(),
        ));
    }
    Ok(port)
}

/// Parses WHATWG / `inet_aton` non-canonical IPv4 literals (`2130706433`, `0x7f000001`,
/// `0177.0.0.1`, `127.1`) so SSRF checks cannot be bypassed via remote proxy resolvers.
/// Returns `None` for any real domain name with an alphabetic/punycode label.
fn parse_legacy_ipv4_literal(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        nums.push(parse_ipv4_number_part(part)?);
    }
    // Check per-octet bounds for leading parts (all but the last must be <= 255).
    for &n in &nums[..nums.len() - 1] {
        if n > 255 {
            return None;
        }
    }
    let last = *nums.last()?;
    let combined: u32 = match nums.len() {
        1 => u32::try_from(last).ok()?,
        2 => {
            if last > 0x00FF_FFFF {
                return None;
            }
            ((nums[0] as u32) << 24) | (last as u32)
        }
        3 => {
            if last > 0xFFFF {
                return None;
            }
            ((nums[0] as u32) << 24) | ((nums[1] as u32) << 16) | (last as u32)
        }
        4 => {
            if last > 255 {
                return None;
            }
            ((nums[0] as u32) << 24)
                | ((nums[1] as u32) << 16)
                | ((nums[2] as u32) << 8)
                | (last as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(combined))
}

fn parse_ipv4_number_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks5h_urls_and_redacts_credentials() {
        let p = Socks5hProxy::parse("socks5h://127.0.0.1:9050").expect("v4 proxy");
        assert_eq!(p.host(), "127.0.0.1");
        assert_eq!(p.port(), 9050);
        assert!(!p.has_auth());
        assert_eq!(p.to_string(), "socks5h://127.0.0.1:9050");

        let p_default = Socks5hProxy::parse("socks5h://proxy.example.com").expect("default port");
        assert_eq!(p_default.host(), "proxy.example.com");
        assert_eq!(p_default.port(), 1080);

        let p_v6 = Socks5hProxy::parse("socks5h://[::1]:1081").expect("v6 proxy");
        assert_eq!(p_v6.host(), "::1");
        assert_eq!(p_v6.port(), 1081);
        assert_eq!(p_v6.to_string(), "socks5h://[::1]:1081");

        let p_auth =
            Socks5hProxy::parse("socks5h://alice%40org:s%3Aecret@127.0.0.1:1080").expect("auth");
        let auth = p_auth.auth().expect("has auth");
        assert_eq!(auth.username(), "alice@org");
        assert_eq!(auth.password(), "s:ecret");
        assert!(!p_auth.to_string().contains("ecret"));
        assert!(!format!("{p_auth:?}").contains("ecret"));
        assert!(!format!("{auth:?}").contains("ecret"));
    }

    #[test]
    fn rejects_non_socks5h_schemes_and_malformed_proxy_urls() {
        for bad in [
            "",
            "socks5://127.0.0.1:1080",
            "http://127.0.0.1:8080",
            "https://127.0.0.1:8443",
            "socks5h://127.0.0.1:0",
            "socks5h://127.0.0.1:99999",
            "socks5h://127.0.0.1:1080/path",
            "socks5h://127.0.0.1:1080?q=1",
            "socks5h://127.0.0.1:1080#frag",
            "socks5h://127.0.0.1:1080\r\n",
            "socks5h://127.0.0.1\0:1080",
            "socks5h://:onlypass@127.0.0.1:1080",
            "socks5h://@127.0.0.1:1080",
            "socks5h://a:b%00c@127.0.0.1:1080",
            "socks5h://a:b%0d%0ac@127.0.0.1:1080",
            "socks5h://::1:1080",
            "socks5h://[not-ipv6]:1080",
        ] {
            assert!(
                Socks5hProxy::parse(bad).is_err(),
                "expected invalid proxy URL to fail: {bad:?}"
            );
        }

        // RFC 1929 255-byte credential limit.
        let long_user = format!("socks5h://{}:pw@127.0.0.1:1080", "u".repeat(256));
        assert!(Socks5hProxy::parse(&long_user).is_err());
        let long_pass = format!("socks5h://u:{}@127.0.0.1:1080", "p".repeat(256));
        assert!(Socks5hProxy::parse(&long_pass).is_err());
    }

    #[test]
    fn validates_targets_oversized_hostnames_and_ssrf_bypasses() {
        assert_eq!(
            Socks5Target::parse("93.184.216.34").expect("v4"),
            Socks5Target::Ipv4(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(
            Socks5Target::parse("[2606:2800:220:1:248:1893:25c8:1946]").expect("v6"),
            Socks5Target::Ipv6("2606:2800:220:1:248:1893:25c8:1946".parse().expect("ip"))
        );
        assert_eq!(
            Socks5Target::parse("Example.COM").expect("dom"),
            Socks5Target::Domain("example.com".into())
        );

        // Oversized (>255 bytes), CRLF, and NUL targets MUST fail.
        let oversized = format!("{}.example.com", "a".repeat(250));
        assert!(oversized.len() > MAX_SOCKS5_DOMAIN_LEN);
        assert!(Socks5Target::parse(&oversized).is_err());
        assert!(Socks5Target::parse("evil.com\r\nX-Inject: 1").is_err());
        assert!(Socks5Target::parse("evil.com\0.example").is_err());
        assert!(Socks5Target::parse("evil..example").is_err());

        // SSRF checks in `block_private_networks = true` mode.
        for blocked in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[64:ff9b::169.254.169.254]",
            "[fc00::1]",
            "[fe80::1]",
            "localhost",
            "sub.localhost",
            "service.internal",
            "printer.local",
            "metadata.google.internal",
            "2130706433", // decimal 127.0.0.1
            "0x7f000001", // hex 127.0.0.1
            "0177.0.0.1", // octal 127.0.0.1
            "127.1",      // shorthand 127.0.0.1
        ] {
            let tgt = Socks5Target::parse(blocked).expect("parse blocked target");
            assert!(
                validate_proxied_target_ssrf(&tgt, true).is_err(),
                "SSRF guard MUST block proxied target {blocked}"
            );
            assert!(
                validate_proxied_target_ssrf(&tgt, false).is_ok(),
                "permissive mode should allow {blocked}"
            );
        }

        // Public targets pass SSRF validation without DNS resolution.
        for allowed in [
            "93.184.216.34",
            "[2606:2800:220:1:248:1893:25c8:1946]",
            "example.com",
            "unresolvable.invalid",
        ] {
            let tgt = Socks5Target::parse(allowed).expect("parse public target");
            assert!(validate_proxied_target_ssrf(&tgt, true).is_ok());
        }
    }
}
