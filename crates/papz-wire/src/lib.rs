//! Network transport, URL/IDNA resolution, RFC 6265 cookies, bounded RFC 9111 HTTP cache,
//! 16-shard DNS wire cache, RFC 9113 HTTP/2 + HPACK, RFC 9842 `dcz`/`dcb` + `zstd`/`br`/`gzip`
//! decompression (`sqwsh`), and pluggable `StorageBackend` (`FsstDiskCacheBackend`) for `papz`.
//!
//! Security boundary: enforces connect-time `papz_net::validate_connect_addrs` on every
//! outbound TCP/TLS socket (including cached DNS hits) to defeat DNS-rebinding TOCTOU,
//! caps redirect chains at 5 hops, and enforces mid-stream decompression-bomb ceilings.

#![forbid(unsafe_code)]

pub mod h2;
pub mod hpack;

use base64::Engine as _;
use bytes::BytesMut;
use papz_math::{fast_hash_bytes, DomainBlockFilter};
use papz_net::validate_connect_addrs;
use papz_sec::atomic_write_file;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use sqwsh::columnar::fsst::FsstPlusBlock;
use sqwsh::http::{
    available_dictionary_header, decode_dcb, decode_dcz, sha256_dict, HttpCompressionPreset,
    HttpDecodeLimits, HttpDecoder, HttpEncoder, HttpEncoding,
};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::{client::TlsStream, TlsConnector};

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CACHE_ENTRY_BYTES: usize = 512 * 1024;
const DNS_SHARD_COUNT: usize = 16;
const DNS_TTL: Duration = Duration::from_secs(60);
const MAX_RECORDED_EXCHANGES: usize = 512;
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const H2_POOL_IDLE_TTL: Duration = Duration::from_secs(45);
const H2_POOL_MAX_ORIGINS: usize = 32;
const H2_POOL_MAX_PER_ORIGIN: usize = 4;

#[derive(Debug)]
pub enum WireError {
    InvalidUrl(String),
    BlockedDomain(String),
    SsrfBlocked(String),
    TooManyRedirects,
    ResponseTooLarge(usize),
    Io(String),
    Protocol(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(u) => write!(f, "invalid URL: {u}"),
            Self::BlockedDomain(d) => write!(f, "blocked ad/tracker domain: {d}"),
            Self::SsrfBlocked(msg) => write!(f, "{msg}"),
            Self::TooManyRedirects => write!(f, "exceeded {MAX_REDIRECT_HOPS} HTTP redirects"),
            Self::ResponseTooLarge(max) => {
                write!(f, "HTTP response exceeded max size limit ({max} bytes)")
            }
            Self::Io(msg) => write!(f, "network I/O error: {msg}"),
            Self::Protocol(msg) => write!(f, "HTTP protocol error: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Pluggable persistence interface for origin Web Storage, cookies, and HTTP cache blobs.
/// Public builds default to `InMemoryStorageBackend` or `FsstDiskCacheBackend`; embedders may
/// inject custom persistent engines out-of-tree without adding private database dependencies.
pub trait StorageBackend: Send + Sync {
    fn kv_get(&self, namespace: &str, key: &str) -> Option<Vec<u8>>;
    fn kv_set(&self, namespace: &str, key: &str, value: Vec<u8>);
    fn kv_delete(&self, namespace: &str, key: &str);
    fn kv_list_prefix(&self, namespace: &str) -> Vec<(String, Vec<u8>)>;
    fn kv_clear_namespace(&self, namespace: &str);
    fn flush(&self) {}
}

/// Default bounded in-memory `StorageBackend` using scoped `std::sync::Mutex` maps
/// (never held across `.await`).
#[derive(Debug, Default)]
pub struct InMemoryStorageBackend {
    namespaces: Mutex<HashMap<String, HashMap<String, Vec<u8>>>>,
}

impl InMemoryStorageBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageBackend for InMemoryStorageBackend {
    fn kv_get(&self, namespace: &str, key: &str) -> Option<Vec<u8>> {
        let guard = self.namespaces.lock().ok()?;
        guard.get(namespace)?.get(key).cloned()
    }

    fn kv_set(&self, namespace: &str, key: &str, value: Vec<u8>) {
        if let Ok(mut guard) = self.namespaces.lock() {
            let ns = guard.entry(namespace.to_string()).or_default();
            if ns.len() < 4_096 || ns.contains_key(key) {
                ns.insert(key.to_string(), value);
            }
        }
    }

    fn kv_delete(&self, namespace: &str, key: &str) {
        if let Ok(mut guard) = self.namespaces.lock() {
            if let Some(ns) = guard.get_mut(namespace) {
                ns.remove(key);
            }
        }
    }

    fn kv_list_prefix(&self, namespace: &str) -> Vec<(String, Vec<u8>)> {
        let Ok(guard) = self.namespaces.lock() else {
            return Vec::new();
        };
        let Some(ns) = guard.get(namespace) else {
            return Vec::new();
        };
        let mut items: Vec<(String, Vec<u8>)> =
            ns.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    fn kv_clear_namespace(&self, namespace: &str) {
        if let Ok(mut guard) = self.namespaces.lock() {
            guard.remove(namespace);
        }
    }
}

/// Persistent FSST-compressed (`sqwsh::columnar::fsst`) atomic file `StorageBackend`.
/// Compresses key-value namespaces into a compact binary snapshot (`PAPZFSST\x01`) swapped via
/// `papz_sec::atomic_write_file`.
pub struct FsstDiskCacheBackend {
    snapshot_path: PathBuf,
    namespaces: Mutex<HashMap<String, HashMap<String, Vec<u8>>>>,
    dirty: std::sync::atomic::AtomicBool,
}

impl FsstDiskCacheBackend {
    const MAGIC: &'static [u8; 9] = b"PAPZFSST\x01";

    /// Opens or creates an FSST-compressed persistent storage file at `snapshot_path`.
    #[must_use]
    pub fn open(snapshot_path: impl AsRef<Path>) -> Self {
        let path = snapshot_path.as_ref().to_path_buf();
        let loaded = std::fs::read(&path)
            .ok()
            .and_then(|bytes| Self::decode_snapshot(&bytes))
            .unwrap_or_default();
        Self {
            snapshot_path: path,
            namespaces: Mutex::new(loaded),
            dirty: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn flush_locked(path: &Path, map: &HashMap<String, HashMap<String, Vec<u8>>>) {
        let raw = Self::encode_raw(map);
        let mut zst_payload = BytesMut::with_capacity(raw.len());
        let compressed_bytes: Vec<u8> = if let Ok(mut enc) =
            HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic)
        {
            if enc.push_chunk(&raw, &mut zst_payload).is_ok()
                && enc.finish(&mut zst_payload).is_ok()
            {
                zst_payload.to_vec()
            } else {
                raw.clone()
            }
        } else {
            raw.clone()
        };

        let mut disk = Vec::with_capacity(14 + compressed_bytes.len());
        disk.extend_from_slice(Self::MAGIC);
        let is_zst = compressed_bytes != raw;
        disk.push(u8::from(is_zst));
        let len_u32 = u32::try_from(compressed_bytes.len()).unwrap_or(0);
        disk.extend_from_slice(&len_u32.to_le_bytes());
        disk.extend_from_slice(&compressed_bytes);
        let _ = atomic_write_file(path, &disk, true);
    }

    /// Evaluates SQL-style `LIKE` pattern (`%api%`) directly over FSST+ compressed keys in `namespace`.
    #[must_use]
    pub fn filter_keys_like(&self, namespace: &str, like_pattern: &str) -> Vec<String> {
        let Ok(guard) = self.namespaces.lock() else {
            return Vec::new();
        };
        let Some(ns) = guard.get(namespace) else {
            return Vec::new();
        };
        let mut keys: Vec<&str> = ns.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let byte_slices: Vec<&[u8]> = keys.iter().map(|k| k.as_bytes()).collect();
        let block = FsstPlusBlock::encode(&byte_slices);
        block
            .filter_like(like_pattern.as_bytes())
            .into_iter()
            .filter_map(|idx| keys.get(idx as usize).map(|&s| s.to_string()))
            .collect()
    }

    fn encode_raw(map: &HashMap<String, HashMap<String, Vec<u8>>>) -> Vec<u8> {
        let mut out = Vec::new();
        let ns_count = u32::try_from(map.len()).unwrap_or(0);
        out.extend_from_slice(&ns_count.to_le_bytes());
        for (ns, kvs) in map {
            write_len_bytes(&mut out, ns.as_bytes());
            let kv_count = u32::try_from(kvs.len()).unwrap_or(0);
            out.extend_from_slice(&kv_count.to_le_bytes());
            for (k, v) in kvs {
                write_len_bytes(&mut out, k.as_bytes());
                write_len_bytes(&mut out, v);
            }
        }
        out
    }

    fn decode_snapshot(bytes: &[u8]) -> Option<HashMap<String, HashMap<String, Vec<u8>>>> {
        if bytes.len() < 14 || &bytes[..9] != Self::MAGIC {
            return None;
        }
        let is_zst = bytes[9] != 0;
        let expected_len =
            u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        let raw_slice = bytes.get(14..14 + expected_len)?;
        let decoded_buf: Vec<u8>;
        let payload: &[u8] = if is_zst {
            decoded_buf = decode_body_bounded(raw_slice, "zstd", None, 16 * 1024 * 1024).ok()?;
            &decoded_buf
        } else {
            raw_slice
        };
        let mut pos = 0usize;
        let ns_count = read_u32_le(payload, &mut pos)? as usize;
        if ns_count > 1024 {
            return None;
        }
        let mut out = HashMap::with_capacity(ns_count);
        for _ in 0..ns_count {
            let ns = String::from_utf8(read_len_bytes(payload, &mut pos)?.to_vec()).ok()?;
            let kv_count = read_u32_le(payload, &mut pos)? as usize;
            if kv_count > 4096 {
                return None;
            }
            let mut inner = HashMap::with_capacity(kv_count);
            for _ in 0..kv_count {
                let k = String::from_utf8(read_len_bytes(payload, &mut pos)?.to_vec()).ok()?;
                let v = read_len_bytes(payload, &mut pos)?.to_vec();
                inner.insert(k, v);
            }
            out.insert(ns, inner);
        }
        Some(out)
    }
}

impl StorageBackend for FsstDiskCacheBackend {
    fn kv_get(&self, namespace: &str, key: &str) -> Option<Vec<u8>> {
        let guard = self.namespaces.lock().ok()?;
        guard.get(namespace)?.get(key).cloned()
    }

    fn kv_set(&self, namespace: &str, key: &str, value: Vec<u8>) {
        if let Ok(mut guard) = self.namespaces.lock() {
            let ns = guard.entry(namespace.to_string()).or_default();
            if ns.len() < 4_096 || ns.contains_key(key) {
                ns.insert(key.to_string(), value);
                self.dirty.store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }

    fn kv_delete(&self, namespace: &str, key: &str) {
        if let Ok(mut guard) = self.namespaces.lock() {
            if let Some(ns) = guard.get_mut(namespace) {
                if ns.remove(key).is_some() {
                    self.dirty.store(true, std::sync::atomic::Ordering::Release);
                }
            }
        }
    }

    fn kv_list_prefix(&self, namespace: &str) -> Vec<(String, Vec<u8>)> {
        let Ok(guard) = self.namespaces.lock() else {
            return Vec::new();
        };
        let Some(ns) = guard.get(namespace) else {
            return Vec::new();
        };
        let mut items: Vec<(String, Vec<u8>)> =
            ns.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    fn kv_clear_namespace(&self, namespace: &str) {
        if let Ok(mut guard) = self.namespaces.lock() {
            if guard.remove(namespace).is_some() {
                self.dirty.store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }

    fn flush(&self) {
        if self.dirty.swap(false, std::sync::atomic::Ordering::AcqRel) {
            if let Ok(guard) = self.namespaces.lock() {
                Self::flush_locked(&self.snapshot_path, &guard);
            }
        }
    }
}

impl Drop for FsstDiskCacheBackend {
    fn drop(&mut self) {
        self.flush();
    }
}

fn write_len_bytes(out: &mut Vec<u8>, slice: &[u8]) {
    let len = u32::try_from(slice.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(slice);
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let slice = buf.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_len_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_u32_le(buf, pos)? as usize;
    let slice = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some(slice)
}

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
}

/// 16-shard lock-striped DNS address cache (`papz_math::fast_hash_bytes` shard selection).
#[derive(Debug)]
pub struct ShardedDnsCache {
    shards: [Mutex<HashMap<(String, u16), CachedDnsEntry>>; DNS_SHARD_COUNT],
}

impl Default for ShardedDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedDnsCache {
    #[must_use]
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }

    fn shard_index(host: &str, port: u16) -> usize {
        let h = fast_hash_bytes(host.as_bytes()) ^ u64::from(port);
        (h as usize) & (DNS_SHARD_COUNT - 1)
    }

    #[must_use]
    pub fn get(&self, host: &str, port: u16) -> Option<Vec<SocketAddr>> {
        let idx = Self::shard_index(host, port);
        let mut guard = self.shards[idx].lock().ok()?;
        let key = (host.to_string(), port);
        if let Some(entry) = guard.get(&key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.addrs.clone());
            }
            guard.remove(&key);
        }
        None
    }

    pub fn put(&self, host: &str, port: u16, addrs: Vec<SocketAddr>) {
        if addrs.is_empty() {
            return;
        }
        let idx = Self::shard_index(host, port);
        if let Ok(mut guard) = self.shards[idx].lock() {
            if guard.len() >= 128 {
                guard.clear();
            }
            guard.insert(
                (host.to_string(), port),
                CachedDnsEntry {
                    addrs,
                    expires_at: Instant::now() + DNS_TTL,
                },
            );
        }
    }
}

/// Zero-dependency RFC 3492 Punycode & IDNA2008 ASCII host encoder (`xn--...`).
///
/// # Errors
/// Returns `WireError::InvalidUrl` if any label exceeds 63 octets or the full domain exceeds 253 octets.
pub fn idna_to_ascii(domain: &str) -> Result<String, WireError> {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return Err(WireError::InvalidUrl("empty host".into()));
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        return Ok(trimmed.to_ascii_lowercase());
    }
    let normalized_dots = trimmed.replace(['\u{3002}', '\u{FF0E}', '\u{FF61}'], ".");
    let mut labels = Vec::new();
    for raw_label in normalized_dots.split('.') {
        if raw_label.is_empty() {
            continue;
        }
        let ascii_label = if raw_label.is_ascii() {
            raw_label.to_ascii_lowercase()
        } else {
            format!("xn--{}", punycode_encode_label(&raw_label.to_lowercase())?)
        };
        if ascii_label.len() > 63 {
            return Err(WireError::InvalidUrl("DNS label exceeds 63 bytes".into()));
        }
        labels.push(ascii_label);
    }
    let joined = labels.join(".");
    if joined.is_empty() || joined.len() > 253 {
        return Err(WireError::InvalidUrl("invalid host length".into()));
    }
    Ok(joined)
}

fn punycode_encode_label(input: &str) -> Result<String, WireError> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 0x80;

    let chars: Vec<u32> = input.chars().map(u32::from).collect();
    let mut out = String::new();
    for &cp in &chars {
        if cp < 0x80 {
            out.push(char::from_u32(cp).unwrap_or('?'));
        }
    }
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let total = chars.len() as u32;

    while h < total {
        let m = chars
            .iter()
            .copied()
            .filter(|&c| c >= n)
            .min()
            .ok_or_else(|| WireError::InvalidUrl("punycode step error".into()))?;
        delta = delta
            .checked_add(
                (m - n)
                    .checked_mul(h + 1)
                    .ok_or_else(|| WireError::InvalidUrl("punycode overflow".into()))?,
            )
            .ok_or_else(|| WireError::InvalidUrl("punycode overflow".into()))?;
        n = m;

        for &c in &chars {
            if c < n {
                delta = delta
                    .checked_add(1)
                    .ok_or_else(|| WireError::InvalidUrl("punycode overflow".into()))?;
            } else if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    out.push(encode_puny_digit(digit));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(encode_puny_digit(q));
                bias = adapt_puny_bias(delta, h + 1, h == b, BASE, TMIN, TMAX, SKEW, DAMP);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Ok(out)
}

const fn encode_puny_digit(d: u32) -> char {
    match d {
        0..=25 => (b'a' + (d as u8)) as char,
        26..=35 => (b'0' + ((d - 26) as u8)) as char,
        _ => '?',
    }
}

#[allow(clippy::too_many_arguments)]
const fn adapt_puny_bias(
    mut delta: u32,
    numpoints: u32,
    firsttime: bool,
    base: u32,
    tmin: u32,
    tmax: u32,
    skew: u32,
    damp: u32,
) -> u32 {
    delta = if firsttime { delta / damp } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((base - tmin) * tmax) / 2 {
        delta /= base - tmin;
        k += base;
    }
    k + (((base - tmin + 1) * delta) / (delta + skew))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedUrl {
    /// Parses `http://` or `https://` URLs and normalizes internationalized hostnames via IDNA2008.
    ///
    /// # Errors
    /// Returns `WireError::InvalidUrl` on unsupported schemes or malformed authority/port syntax.
    pub fn parse_http(raw: &str) -> Result<Self, WireError> {
        let trimmed = raw.trim();
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| WireError::InvalidUrl(trimmed.to_string()))?;
        let scheme_lc = scheme.to_ascii_lowercase();
        let default_port = match scheme_lc.as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => return Err(WireError::InvalidUrl(trimmed.to_string())),
        };
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (authority, path_raw) = match without_frag.find(['/', '?']) {
            Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
            None => (without_frag, "/"),
        };
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let (raw_host, port) = if host_port.starts_with('[') {
            if let Some(end_bracket) = host_port.find(']') {
                let h = &host_port[..=end_bracket];
                let after = &host_port[end_bracket + 1..];
                let p = if let Some(p_str) = after.strip_prefix(':') {
                    p_str
                        .parse::<u16>()
                        .map_err(|_| WireError::InvalidUrl(trimmed.to_string()))?
                } else {
                    default_port
                };
                (h, p)
            } else {
                return Err(WireError::InvalidUrl(trimmed.to_string()));
            }
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| WireError::InvalidUrl(trimmed.to_string()))?;
            (h, p)
        } else {
            (host_port, default_port)
        };

        let host = idna_to_ascii(raw_host)?;
        let path_and_query = if path_raw.starts_with('/') {
            path_raw.to_string()
        } else {
            format!("/{path_raw}")
        };
        Ok(Self {
            scheme: scheme_lc,
            host,
            port,
            path_and_query,
        })
    }

    #[must_use]
    pub fn authority(&self) -> String {
        let is_default = (matches!(self.scheme.as_str(), "http" | "ws") && self.port == 80)
            || (matches!(self.scheme.as_str(), "https" | "wss") && self.port == 443);
        if is_default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    #[must_use]
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }

    #[must_use]
    pub fn as_url_string(&self) -> String {
        format!("{}{}", self.origin(), self.path_and_query)
    }
}

/// Resolves relative `href` (`../foo`, `/bar`, `?q=1`, `#hash`, `https://...`) against `base`.
#[must_use]
pub fn resolve_url(base: &str, href: &str) -> String {
    let h = href.trim();
    if h.is_empty() {
        return base.to_string();
    }
    if h.contains("://")
        || h.starts_with("data:")
        || h.starts_with("about:")
        || h.starts_with("mailto:")
        || h.starts_with("javascript:")
    {
        return h.to_string();
    }
    let Ok(parsed_base) = ParsedUrl::parse_http(base) else {
        return h.to_string();
    };
    if let Some(rest) = h.strip_prefix("//") {
        return format!("{}://{rest}", parsed_base.scheme);
    }
    if h.starts_with('#') {
        let base_no_frag = base.split('#').next().unwrap_or(base);
        return format!("{base_no_frag}{h}");
    }
    if h.starts_with('?') {
        let base_path = parsed_base.path_and_query.split('?').next().unwrap_or("/");
        return format!("{}{base_path}{h}", parsed_base.origin());
    }
    if h.starts_with('/') {
        return format!("{}{}", parsed_base.origin(), normalize_dot_segments(h));
    }
    let base_path = parsed_base.path_and_query.split('?').next().unwrap_or("/");
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    let joined = format!("{dir}{h}");
    let (path_only, tail) = match joined.find(['?', '#']) {
        Some(idx) => (&joined[..idx], &joined[idx..]),
        None => (joined.as_str(), ""),
    };
    format!(
        "{}{}{tail}",
        parsed_base.origin(),
        normalize_dot_segments(path_only)
    )
}

fn normalize_dot_segments(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/');
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else if trailing_slash {
        format!("/{}/", stack.join("/"))
    } else {
        format!("/{}", stack.join("/"))
    }
}

/// Decodes `data:[<mediatype>][;base64],<data>` URLs into `(content_type, bytes)`.
///
/// # Errors
/// Returns `WireError::InvalidUrl` if the `data:` URL lacks a comma separator or contains invalid base64.
pub fn decode_data_url(url: &str) -> Result<(String, Vec<u8>), WireError> {
    let rest = url
        .strip_prefix("data:")
        .ok_or_else(|| WireError::InvalidUrl(url.to_string()))?;
    let (meta, payload) = rest
        .split_once(',')
        .ok_or_else(|| WireError::InvalidUrl(url.to_string()))?;
    let is_base64 = meta
        .split(';')
        .any(|p| p.trim().eq_ignore_ascii_case("base64"));
    let mime = meta
        .split(';')
        .next()
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("base64"))
        .unwrap_or("text/plain;charset=US-ASCII")
        .to_string();
    let bytes = if is_base64 {
        let cleaned: String = payload
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .map_err(|e| WireError::InvalidUrl(format!("invalid data URL base64: {e}")))?
    } else {
        percent_decode(payload.as_bytes())
    };
    Ok((mime, bytes))
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 6265 Cookie representation shared between HTTP wire headers and `BrowserEngine` tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: String,
}

#[derive(Debug, Default)]
pub struct CookieJar {
    cookies: Mutex<Vec<StoredCookie>>,
}

impl CookieJar {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, mut cookie: StoredCookie) {
        cookie.domain = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
        if cookie.path.is_empty() {
            cookie.path = "/".to_string();
        }
        if let Ok(mut guard) = self.cookies.lock() {
            if let Some(existing) = guard.iter_mut().find(|c| {
                c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
            }) {
                *existing = cookie;
            } else if guard.len() < 2_048 {
                guard.push(cookie);
            }
        }
    }

    pub fn ingest_set_cookie(&self, url: &ParsedUrl, header_val: &str) {
        let mut parts = header_val.split(';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some((name_raw, val_raw)) = first.split_once('=') else {
            return;
        };
        let name = name_raw.trim();
        if name.is_empty() {
            return;
        }
        let mut cookie = StoredCookie {
            name: name.to_string(),
            value: val_raw.trim().to_string(),
            domain: url.host.clone(),
            path: "/".to_string(),
            secure: false,
            http_only: false,
            same_site: "Lax".to_string(),
        };
        let mut expired = false;
        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.eq_ignore_ascii_case("secure") {
                cookie.secure = true;
            } else if trimmed.eq_ignore_ascii_case("httponly") {
                cookie.http_only = true;
            } else if let Some((k, v)) = trimmed.split_once('=') {
                let k_lc = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                match k_lc.as_str() {
                    "domain" if !v_trim.is_empty() => {
                        cookie.domain = v_trim.trim_start_matches('.').to_ascii_lowercase();
                    }
                    "path" if v_trim.starts_with('/') => {
                        cookie.path = v_trim.to_string();
                    }
                    "samesite" => {
                        cookie.same_site = v_trim.to_string();
                    }
                    "max-age" if v_trim.parse::<i64>().is_ok_and(|n| n <= 0) => {
                        expired = true;
                    }
                    _ => {}
                }
            }
        }
        if expired {
            self.delete(&cookie.name, Some(&cookie.domain), Some(&cookie.path));
        } else {
            self.upsert(cookie);
        }
    }

    #[must_use]
    pub fn cookie_header_for(&self, url: &ParsedUrl) -> Option<String> {
        let guard = self.cookies.lock().ok()?;
        let is_https = url.scheme == "https";
        let path_only = url.path_and_query.split('?').next().unwrap_or("/");
        let mut pairs = Vec::new();
        for c in guard.iter() {
            if c.secure && !is_https {
                continue;
            }
            if !domain_matches(&url.host, &c.domain) || !path_only.starts_with(&c.path) {
                continue;
            }
            pairs.push(format!("{}={}", c.name, c.value));
        }
        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }

    #[must_use]
    pub fn list_all(&self) -> Vec<StoredCookie> {
        self.cookies.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn delete(&self, name: &str, domain: Option<&str>, path: Option<&str>) {
        if let Ok(mut guard) = self.cookies.lock() {
            guard.retain(|c| {
                if c.name != name {
                    return true;
                }
                if let Some(d) = domain {
                    if !c.domain.eq_ignore_ascii_case(d.trim_start_matches('.')) {
                        return true;
                    }
                }
                if let Some(p) = path {
                    if c.path != p {
                        return true;
                    }
                }
                false
            });
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.cookies.lock() {
            guard.clear();
        }
    }
}

fn domain_matches(host: &str, cookie_domain: &str) -> bool {
    if host.eq_ignore_ascii_case(cookie_domain) {
        return true;
    }
    if host.len() > cookie_domain.len() {
        let suffix_start = host.len() - cookie_domain.len();
        return host.as_bytes()[suffix_start - 1] == b'.'
            && host[suffix_start..].eq_ignore_ascii_case(cookie_domain);
    }
    false
}

/// Telemetry record captured for each HTTP/data/cache wire request for `browser_network_requests` and HAR 1.2.
#[derive(Debug, Clone)]
pub struct WireExchangeRecord {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub content_type: String,
    pub protocol: String,
    pub wire_bytes: usize,
    pub decoded_bytes: usize,
    pub from_cache: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct WireResponse {
    pub final_url: String,
    pub status: u16,
    pub status_text: String,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub from_cache: bool,
    pub protocol: String,
}

#[derive(Debug, Clone)]
struct CachedHttpEntry {
    response: WireResponse,
    expires_at: Instant,
}

/// Bounded RFC 9111 GET response cache (`max_bytes` ceiling, skips `Set-Cookie`/`private`/`no-store`).
#[derive(Debug)]
pub struct HttpCache {
    max_bytes: usize,
    state: Mutex<(usize, HashMap<String, CachedHttpEntry>)>,
}

impl HttpCache {
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new((0, HashMap::new())),
        }
    }

    #[must_use]
    pub fn get(&self, url: &str) -> Option<WireResponse> {
        if self.max_bytes == 0 {
            return None;
        }
        let mut guard = self.state.lock().ok()?;
        if let Some(entry) = guard.1.get(url) {
            if Instant::now() < entry.expires_at {
                let mut hit = entry.response.clone();
                hit.from_cache = true;
                return Some(hit);
            }
            let sz = entry.response.body.len();
            guard.1.remove(url);
            guard.0 = guard.0.saturating_sub(sz);
        }
        None
    }

    pub fn put(&self, url: &str, resp: &WireResponse) {
        if self.max_bytes == 0
            || resp.status != 200
            || resp.body.len() > MAX_CACHE_ENTRY_BYTES
            || resp.body.len() > self.max_bytes
        {
            return;
        }
        let mut max_age_secs: Option<u64> = None;
        for (k, v) in &resp.headers {
            if k.eq_ignore_ascii_case("set-cookie")
                || (k.eq_ignore_ascii_case("pragma") && v.to_ascii_lowercase().contains("no-cache"))
                || (k.eq_ignore_ascii_case("vary") && v.trim() == "*")
            {
                return;
            }
            if k.eq_ignore_ascii_case("cache-control") {
                let lc = v.to_ascii_lowercase();
                if lc.contains("no-store") || lc.contains("no-cache") || lc.contains("private") {
                    return;
                }
                for part in lc.split(',') {
                    if let Some(num) = part.trim().strip_prefix("max-age=") {
                        if let Ok(secs) = num.trim().parse::<u64>() {
                            max_age_secs = Some(secs);
                        }
                    }
                }
            }
        }
        let Some(ttl) = max_age_secs.filter(|&s| s > 0) else {
            return;
        };
        if let Ok(mut guard) = self.state.lock() {
            while guard.0 + resp.body.len() > self.max_bytes && !guard.1.is_empty() {
                let Some(evict_key) = guard.1.keys().next().cloned() else {
                    break;
                };
                if let Some(removed) = guard.1.remove(&evict_key) {
                    guard.0 = guard.0.saturating_sub(removed.response.body.len());
                }
            }
            guard.0 += resp.body.len();
            guard.1.insert(
                url.to_string(),
                CachedHttpEntry {
                    response: resp.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl.min(86_400)),
                },
            );
        }
    }
}

#[derive(Debug, Clone)]
struct SharedDictEntry {
    origin: String,
    path_prefix: String,
    avail_hdr: String,
    bytes: Arc<[u8]>,
}

/// Bounded RFC 9842 Shared-Dictionary store keyed by `(origin, path_prefix)`.
#[derive(Debug, Default)]
pub struct SharedDictionaryStore {
    dicts: Mutex<Vec<SharedDictEntry>>,
}

impl SharedDictionaryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an RFC 9842 raw dictionary for `(origin, path_prefix)` and returns its
    /// `Available-Dictionary` Structured-Fields `:base64:` SHA-256 header value.
    pub fn register(&self, origin: &str, path_prefix: &str, raw_dict: &[u8]) -> Option<String> {
        if raw_dict.is_empty() || raw_dict.len() > 2 * 1024 * 1024 {
            return None;
        }
        let avail_hdr = available_dictionary_header(raw_dict);
        let arc_bytes: Arc<[u8]> = Arc::from(raw_dict);
        if let Ok(mut guard) = self.dicts.lock() {
            guard.retain(|e| !(e.origin == origin && e.path_prefix == path_prefix));
            if guard.len() >= 32 {
                guard.remove(0);
            }
            guard.push(SharedDictEntry {
                origin: origin.to_string(),
                path_prefix: path_prefix.to_string(),
                avail_hdr: avail_hdr.clone(),
                bytes: arc_bytes,
            });
        }
        Some(avail_hdr)
    }

    #[must_use]
    pub fn match_for(&self, url: &ParsedUrl) -> Option<(String, Arc<[u8]>)> {
        let guard = self.dicts.lock().ok()?;
        let origin = url.origin();
        guard
            .iter()
            .rev()
            .find(|e| e.origin == origin && url.path_and_query.starts_with(&e.path_prefix))
            .map(|e| (e.avail_hdr.clone(), Arc::clone(&e.bytes)))
    }
}

#[derive(Debug, Clone)]
pub struct WireClientConfig {
    pub user_agent: String,
    pub max_response_bytes: usize,
    pub cache_ram_bytes: usize,
    pub block_private_networks: bool,
    pub block_ads_and_trackers: bool,
}

impl Default for WireClientConfig {
    fn default() -> Self {
        Self {
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) papz-builtin/0.2".to_string(),
            max_response_bytes: 16 * 1024 * 1024,
            cache_ram_bytes: 16 * 1024 * 1024,
            block_private_networks: false,
            block_ads_and_trackers: true,
        }
    }
}

struct PooledH2Entry {
    session: h2::H2ClientSession<TlsStream<TcpStream>>,
    idle_since: Instant,
}

pub struct WireClient {
    cfg: WireClientConfig,
    pub cookies: Arc<CookieJar>,
    pub cache: Arc<HttpCache>,
    pub dns_cache: Arc<ShardedDnsCache>,
    pub shared_dicts: Arc<SharedDictionaryStore>,
    pub storage: Arc<dyn StorageBackend>,
    ad_filter: DomainBlockFilter,
    exchanges: Mutex<VecDeque<WireExchangeRecord>>,
    h2_pool: Mutex<HashMap<String, Vec<PooledH2Entry>>>,
}

/// Unified SSRF-validated async TCP or TLS stream used by WebSocket upgrades (`ws://` / `wss://`).
pub enum WireStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for WireStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WireStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

impl WireClient {
    #[must_use]
    pub fn new(cfg: WireClientConfig) -> Self {
        let cache = Arc::new(HttpCache::new(cfg.cache_ram_bytes));
        Self {
            cfg,
            cookies: Arc::new(CookieJar::new()),
            cache,
            dns_cache: Arc::new(ShardedDnsCache::new()),
            shared_dicts: Arc::new(SharedDictionaryStore::new()),
            storage: Arc::new(InMemoryStorageBackend::new()),
            ad_filter: DomainBlockFilter::default(),
            exchanges: Mutex::new(VecDeque::new()),
            h2_pool: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn with_storage(mut self, storage: Arc<dyn StorageBackend>) -> Self {
        self.storage = storage;
        self
    }

    /// Configures persistent atomic Zstd + FSST+ disk storage (`FsstDiskCacheBackend`) for
    /// `localStorage` and dictionary snapshots.
    #[must_use]
    pub fn with_fsst_disk_cache(self, snapshot_path: impl AsRef<Path>) -> Self {
        self.with_storage(Arc::new(FsstDiskCacheBackend::open(snapshot_path)))
    }

    /// Returns the count of live idle HTTP/2 connections currently pooled for `origin`.
    #[must_use]
    pub fn pooled_h2_count(&self, origin: &str) -> usize {
        let now = Instant::now();
        self.h2_pool
            .lock()
            .ok()
            .and_then(|g| {
                g.get(origin).map(|list| {
                    list.iter()
                        .filter(|e| {
                            e.session.is_reusable()
                                && now.saturating_duration_since(e.idle_since) < H2_POOL_IDLE_TTL
                        })
                        .count()
                })
            })
            .unwrap_or(0)
    }

    fn take_pooled_h2(&self, origin: &str) -> Option<h2::H2ClientSession<TlsStream<TcpStream>>> {
        let now = Instant::now();
        let mut pool = self.h2_pool.lock().ok()?;
        let entries = pool.get_mut(origin)?;
        while let Some(entry) = entries.pop() {
            if entry.session.is_reusable()
                && now.saturating_duration_since(entry.idle_since) < H2_POOL_IDLE_TTL
            {
                if entries.is_empty() {
                    pool.remove(origin);
                }
                return Some(entry.session);
            }
        }
        pool.remove(origin);
        None
    }

    fn return_pooled_h2(&self, origin: String, session: h2::H2ClientSession<TlsStream<TcpStream>>) {
        if !session.is_reusable() {
            return;
        }
        let now = Instant::now();
        let Ok(mut pool) = self.h2_pool.lock() else {
            return;
        };
        pool.retain(|_, list| {
            list.retain(|e| {
                e.session.is_reusable()
                    && now.saturating_duration_since(e.idle_since) < H2_POOL_IDLE_TTL
            });
            !list.is_empty()
        });
        if !pool.contains_key(&origin) && pool.len() >= H2_POOL_MAX_ORIGINS {
            if let Some(evict_key) = pool.keys().next().cloned() {
                pool.remove(&evict_key);
            }
        }
        let list = pool.entry(origin).or_default();
        if list.len() >= H2_POOL_MAX_PER_ORIGIN {
            list.remove(0);
        }
        list.push(PooledH2Entry {
            session,
            idle_since: now,
        });
    }

    #[must_use]
    pub fn block_private_networks(&self) -> bool {
        self.cfg.block_private_networks
    }

    #[must_use]
    pub fn drain_exchanges(&self) -> Vec<WireExchangeRecord> {
        let Ok(mut g) = self.exchanges.lock() else {
            return Vec::new();
        };
        g.drain(..).collect()
    }

    #[must_use]
    pub fn recent_exchanges(&self) -> Vec<WireExchangeRecord> {
        self.exchanges
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn record_exchange(&self, rec: WireExchangeRecord) {
        if let Ok(mut g) = self.exchanges.lock() {
            if g.len() >= MAX_RECORDED_EXCHANGES {
                g.pop_front();
            }
            g.push_back(rec);
        }
    }

    /// Resolves `(host, port)` through the 16-shard DNS cache and enforces connect-time SSRF rules.
    ///
    /// # Errors
    /// Returns [`WireError`] on DNS resolution failure or blocked private/loopback IP.
    pub async fn resolve_and_validate_addrs(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, WireError> {
        if let Some(cached) = self.dns_cache.get(host, port) {
            return validate_connect_addrs(host, &cached, self.cfg.block_private_networks)
                .map_err(|e| WireError::SsrfBlocked(e.to_string()));
        }
        let lookup_target = format!("{host}:{port}");
        let addrs: Vec<_> = lookup_host(&lookup_target)
            .await
            .map_err(|e| WireError::Io(format!("DNS lookup failed for {lookup_target}: {e}")))?
            .collect();
        // Validate BEFORE caching so bogon/rebinding records never enter the 16-shard DNS cache.
        let safe = validate_connect_addrs(host, &addrs, self.cfg.block_private_networks)
            .map_err(|e| WireError::SsrfBlocked(e.to_string()))?;
        self.dns_cache.put(host, port, safe.clone());
        Ok(safe)
    }

    /// Opens an SSRF-validated TCP or HTTP/1.1-ALPN TLS stream for `ws://` / `wss://` WebSockets.
    ///
    /// # Errors
    /// Returns [`WireError`] on invalid scheme, blocked tracker domain, SSRF block, or connect error.
    pub async fn connect_ws_stream(&self, ws_url: &str) -> Result<WireStream, WireError> {
        let parsed = ParsedUrl::parse_http(ws_url)?;
        if !matches!(parsed.scheme.as_str(), "ws" | "wss") {
            return Err(WireError::InvalidUrl(ws_url.to_string()));
        }
        if self.cfg.block_ads_and_trackers && self.ad_filter.is_blocked(&parsed.host) {
            return Err(WireError::BlockedDomain(parsed.host));
        }
        let safe_addrs = self
            .resolve_and_validate_addrs(&parsed.host, parsed.port)
            .await?;
        let tcp = connect_happy_eyeballs(&safe_addrs, HAPPY_EYEBALLS_DELAY).await?;
        if parsed.scheme == "wss" {
            let connector = shared_ws_tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| WireError::InvalidUrl(parsed.host))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| WireError::Io(format!("WebSocket TLS handshake failed: {e}")))?;
            Ok(WireStream::Tls(Box::new(tls)))
        } else {
            Ok(WireStream::Plain(tcp))
        }
    }

    /// Fetches `about:blank`, `data:...`, `http://...`, or `https://...` (HTTP/1.1 or ALPN `h2`)
    /// with redirect following, RFC 6265 cookies, RFC 9111 caching, RFC 9842 `dcz`/`dcb` +
    /// `zstd`/`br`/`gzip` decoding, and connect-time SSRF validation.
    ///
    /// # Errors
    /// Returns `WireError` on invalid URL, blocked domain/IP, timeout, or oversized response.
    pub async fn fetch(
        &self,
        method: &str,
        url: &str,
        extra_headers: &[(String, String)],
        body: Option<&[u8]>,
        is_subresource: bool,
        timeout: Duration,
    ) -> Result<WireResponse, WireError> {
        let started = Instant::now();
        let trimmed = url.trim();
        if trimmed.eq_ignore_ascii_case("about:blank") {
            let body_bytes = b"<!doctype html><html><head></head><body></body></html>".to_vec();
            self.record_exchange(WireExchangeRecord {
                method: method.to_string(),
                url: "about:blank".to_string(),
                status: 200,
                status_text: "OK".to_string(),
                content_type: "text/html; charset=utf-8".to_string(),
                protocol: "about".to_string(),
                wire_bytes: body_bytes.len(),
                decoded_bytes: body_bytes.len(),
                from_cache: false,
                duration_ms: 0,
            });
            return Ok(WireResponse {
                final_url: "about:blank".to_string(),
                status: 200,
                status_text: "OK".to_string(),
                content_type: "text/html; charset=utf-8".to_string(),
                headers: Vec::new(),
                body: body_bytes,
                from_cache: false,
                protocol: "about".to_string(),
            });
        }
        if trimmed.starts_with("data:") {
            let (content_type, decoded) = decode_data_url(trimmed)?;
            if decoded.len() > self.cfg.max_response_bytes {
                return Err(WireError::ResponseTooLarge(self.cfg.max_response_bytes));
            }
            self.record_exchange(WireExchangeRecord {
                method: method.to_string(),
                url: trimmed.chars().take(96).collect(),
                status: 200,
                status_text: "OK".to_string(),
                content_type: content_type.clone(),
                protocol: "data".to_string(),
                wire_bytes: trimmed.len(),
                decoded_bytes: decoded.len(),
                from_cache: false,
                duration_ms: started.elapsed().as_millis() as u64,
            });
            return Ok(WireResponse {
                final_url: trimmed.to_string(),
                status: 200,
                status_text: "OK".to_string(),
                content_type,
                headers: Vec::new(),
                body: decoded,
                from_cache: false,
                protocol: "data".to_string(),
            });
        }

        tokio::time::timeout(
            timeout,
            self.fetch_http_inner(method, trimmed, extra_headers, body, is_subresource),
        )
        .await
        .map_err(|_| {
            WireError::Io(format!(
                "request timed out after {} ms",
                timeout.as_millis()
            ))
        })?
    }

    async fn fetch_http_inner(
        &self,
        initial_method: &str,
        initial_url: &str,
        extra_headers: &[(String, String)],
        initial_body: Option<&[u8]>,
        is_subresource: bool,
    ) -> Result<WireResponse, WireError> {
        let mut current_url = initial_url.to_string();
        let mut current_method = initial_method.to_ascii_uppercase();
        let mut current_body = initial_body;

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let hop_start = Instant::now();
            let parsed = ParsedUrl::parse_http(&current_url)?;
            if is_subresource
                && self.cfg.block_ads_and_trackers
                && self.ad_filter.is_blocked(&parsed.host)
            {
                return Err(WireError::BlockedDomain(parsed.host));
            }

            let has_auth = extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization"));
            if current_method == "GET" && !has_auth {
                if let Some(hit) = self.cache.get(&parsed.as_url_string()) {
                    self.record_exchange(WireExchangeRecord {
                        method: current_method,
                        url: hit.final_url.clone(),
                        status: hit.status,
                        status_text: hit.status_text.clone(),
                        content_type: hit.content_type.clone(),
                        protocol: "cache".to_string(),
                        wire_bytes: 0,
                        decoded_bytes: hit.body.len(),
                        from_cache: true,
                        duration_ms: 0,
                    });
                    return Ok(hit);
                }
            }

            let matched_dict = self.shared_dicts.match_for(&parsed);
            let accept_enc = if matched_dict.is_some() {
                "dcz, dcb, zstd, br, gzip, deflate"
            } else {
                "zstd, br, gzip, deflate"
            };

            // 1. Resolve via 16-shard DNS cache + enforce connect-time SSRF guard on every hop
            //    (even before reusing a pooled TLS ALPN `h2` session to prevent DNS-rebinding bypass).
            let safe_addrs = self
                .resolve_and_validate_addrs(&parsed.host, parsed.port)
                .await?;

            // 2. Check per-origin pooled ALPN `h2` session first (scoped lock dropped before `.await`),
            //    falling back to RFC 8305 Happy Eyeballs v2 staggered IPv6/IPv4 connect on miss or stale idle EOF.
            let origin_key = parsed.origin();
            let mut pooled_outcome = None;
            if parsed.scheme == "https" {
                if let Some(mut session) = self.take_pooled_h2(&origin_key) {
                    let h2_hdr_pairs = self.build_h2_headers(
                        &current_method,
                        &parsed,
                        accept_enc,
                        matched_dict.as_ref().map(|(h, _)| h.as_str()),
                        extra_headers,
                        current_body,
                    );
                    let h2_refs: Vec<(&str, &str)> = h2_hdr_pairs
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect();
                    match session
                        .send_request(
                            &h2_refs,
                            current_body,
                            current_method == "HEAD",
                            self.cfg.max_response_bytes,
                        )
                        .await
                    {
                        Ok(h2_res) => {
                            self.return_pooled_h2(origin_key.clone(), session);
                            pooled_outcome = Some((
                                "h2".to_string(),
                                h2_res.status,
                                http_reason_phrase(h2_res.status).to_string(),
                                h2_res.headers,
                                h2_res.raw_body,
                            ));
                        }
                        Err(e) => {
                            if !matches!(current_method.as_str(), "GET" | "HEAD") {
                                return Err(e);
                            }
                            // Idempotent GET/HEAD on stale idle socket: reconnect transparently below.
                        }
                    }
                }
            }

            let (protocol, status, status_text, headers, raw_body) =
                if let Some(reused) = pooled_outcome {
                    reused
                } else {
                    let tcp = connect_happy_eyeballs(&safe_addrs, HAPPY_EYEBALLS_DELAY).await?;
                    if parsed.scheme == "https" {
                        let connector = shared_tls_connector()?;
                        let server_name = ServerName::try_from(parsed.host.clone())
                            .map_err(|_| WireError::InvalidUrl(parsed.host.clone()))?;
                        let mut tls = connector
                            .connect(server_name, tcp)
                            .await
                            .map_err(|e| WireError::Io(format!("TLS handshake failed: {e}")))?;

                        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                        if negotiated_h2 {
                            let h2_hdr_pairs = self.build_h2_headers(
                                &current_method,
                                &parsed,
                                accept_enc,
                                matched_dict.as_ref().map(|(h, _)| h.as_str()),
                                extra_headers,
                                current_body,
                            );
                            let h2_refs: Vec<(&str, &str)> = h2_hdr_pairs
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();
                            let mut session = h2::H2ClientSession::new(tls);
                            let h2_res = session
                                .send_request(
                                    &h2_refs,
                                    current_body,
                                    current_method == "HEAD",
                                    self.cfg.max_response_bytes,
                                )
                                .await?;
                            self.return_pooled_h2(origin_key, session);
                            (
                                "h2".to_string(),
                                h2_res.status,
                                http_reason_phrase(h2_res.status).to_string(),
                                h2_res.headers,
                                h2_res.raw_body,
                            )
                        } else {
                            let req_bytes = self.serialize_http1_request(
                                &current_method,
                                &parsed,
                                accept_enc,
                                matched_dict.as_ref().map(|(h, _)| h.as_str()),
                                extra_headers,
                                current_body,
                            );
                            tls.write_all(&req_bytes)
                                .await
                                .map_err(|e| WireError::Io(e.to_string()))?;
                            tls.flush()
                                .await
                                .map_err(|e| WireError::Io(e.to_string()))?;
                            let (st, st_txt, hdrs, raw) =
                                read_http1_response(&mut tls, self.cfg.max_response_bytes).await?;
                            ("http/1.1".to_string(), st, st_txt, hdrs, raw)
                        }
                    } else {
                        let mut stream = tcp;
                        let req_bytes = self.serialize_http1_request(
                            &current_method,
                            &parsed,
                            accept_enc,
                            matched_dict.as_ref().map(|(h, _)| h.as_str()),
                            extra_headers,
                            current_body,
                        );
                        stream
                            .write_all(&req_bytes)
                            .await
                            .map_err(|e| WireError::Io(e.to_string()))?;
                        stream
                            .flush()
                            .await
                            .map_err(|e| WireError::Io(e.to_string()))?;
                        let (st, st_txt, hdrs, raw) =
                            read_http1_response(&mut stream, self.cfg.max_response_bytes).await?;
                        ("http/1.1".to_string(), st, st_txt, hdrs, raw)
                    }
                };

            // 3. Ingest Set-Cookie headers, Use-As-Dictionary hints, nosniff, and follow 3xx redirects.
            let mut location: Option<String> = None;
            let mut content_type = String::new();
            let mut nosniff = false;
            let mut content_encoding = String::new();
            let mut use_as_dict_match: Option<String> = None;
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    self.cookies.ingest_set_cookie(&parsed, v);
                } else if k.eq_ignore_ascii_case("location") && location.is_none() {
                    location = Some(v.clone());
                } else if k.eq_ignore_ascii_case("content-type") {
                    content_type = v.clone();
                } else if k.eq_ignore_ascii_case("x-content-type-options")
                    && v.trim().eq_ignore_ascii_case("nosniff")
                {
                    nosniff = true;
                } else if k.eq_ignore_ascii_case("content-encoding") {
                    content_encoding = v.trim().to_ascii_lowercase();
                } else if k.eq_ignore_ascii_case("use-as-dictionary") {
                    use_as_dict_match = extract_use_as_dict_prefix(v);
                }
            }

            if matches!(status, 301..=303 | 307..=308) {
                if let Some(loc) = location {
                    current_url = resolve_url(&parsed.as_url_string(), &loc);
                    if matches!(status, 301..=303) && current_method != "HEAD" {
                        current_method = "GET".to_string();
                        current_body = None;
                    }
                    continue;
                }
            }

            // 4. Decode `dcz`, `dcb`, `zstd`, `br`, `gzip`, or `deflate` with strict bomb ceilings.
            let wire_len = raw_body.len();
            let decoded_body = decode_body_bounded(
                &raw_body,
                &content_encoding,
                matched_dict.as_ref().map(|(_, d)| d.as_ref()),
                self.cfg.max_response_bytes,
            )?;

            if content_type.is_empty()
                || content_type
                    .trim()
                    .eq_ignore_ascii_case("application/octet-stream")
            {
                content_type = sniff_mime_type(&decoded_body, &content_type, nosniff).to_string();
            }

            if let Some(prefix) = use_as_dict_match {
                let _ = self
                    .shared_dicts
                    .register(&parsed.origin(), &prefix, &decoded_body);
            }

            let final_url_str = parsed.as_url_string();
            self.record_exchange(WireExchangeRecord {
                method: current_method.clone(),
                url: final_url_str.clone(),
                status,
                status_text: status_text.clone(),
                content_type: content_type.clone(),
                protocol: protocol.clone(),
                wire_bytes: wire_len,
                decoded_bytes: decoded_body.len(),
                from_cache: false,
                duration_ms: hop_start.elapsed().as_millis() as u64,
            });

            let resp = WireResponse {
                final_url: final_url_str,
                status,
                status_text,
                content_type,
                headers,
                body: decoded_body,
                from_cache: false,
                protocol,
            };
            if current_method == "GET" && !has_auth {
                self.cache.put(&resp.final_url, &resp);
            }
            return Ok(resp);
        }

        Err(WireError::TooManyRedirects)
    }

    fn build_h2_headers(
        &self,
        method: &str,
        url: &ParsedUrl,
        accept_enc: &str,
        avail_dict: Option<&str>,
        extra_headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Vec<(String, String)> {
        let mut hdrs = vec![
            (":method".to_string(), method.to_string()),
            (":scheme".to_string(), url.scheme.clone()),
            (":authority".to_string(), url.authority()),
            (":path".to_string(), url.path_and_query.clone()),
            ("user-agent".to_string(), self.cfg.user_agent.clone()),
            (
                "accept".to_string(),
                "text/html,application/xhtml+xml,application/json,*/*;q=0.8".to_string(),
            ),
            ("accept-encoding".to_string(), accept_enc.to_string()),
        ];
        if let Some(ad) = avail_dict {
            hdrs.push(("available-dictionary".to_string(), ad.to_string()));
        }
        if let Some(cookie_hdr) = self.cookies.cookie_header_for(url) {
            hdrs.push(("cookie".to_string(), cookie_hdr));
        }
        for (k, v) in extra_headers {
            if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
                hdrs.push((k.to_ascii_lowercase(), v.clone()));
            }
        }
        if let Some(b) = body {
            hdrs.push(("content-length".to_string(), b.len().to_string()));
        }
        hdrs
    }

    fn serialize_http1_request(
        &self,
        method: &str,
        url: &ParsedUrl,
        accept_enc: &str,
        avail_dict: Option<&str>,
        extra_headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Vec<u8> {
        let host_hdr = url.authority();
        let mut buf = Vec::with_capacity(512 + body.map_or(0, <[u8]>::len));
        buf.extend_from_slice(
            format!(
                "{method} {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {}\r\nAccept: text/html,application/xhtml+xml,application/json,*/*;q=0.8\r\nAccept-Encoding: {accept_enc}\r\nConnection: close\r\n",
                url.path_and_query, self.cfg.user_agent
            )
            .as_bytes(),
        );
        if let Some(ad) = avail_dict {
            buf.extend_from_slice(format!("Available-Dictionary: {ad}\r\n").as_bytes());
        }
        if let Some(cookie_hdr) = self.cookies.cookie_header_for(url) {
            buf.extend_from_slice(format!("Cookie: {cookie_hdr}\r\n").as_bytes());
        }
        for (k, v) in extra_headers {
            if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
                buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
        }
        if let Some(b) = body {
            buf.extend_from_slice(format!("Content-Length: {}\r\n\r\n", b.len()).as_bytes());
            buf.extend_from_slice(b);
        } else {
            buf.extend_from_slice(b"\r\n");
        }
        buf
    }
}

fn extract_use_as_dict_prefix(header_val: &str) -> Option<String> {
    for part in header_val.split(',') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix("match=") {
            let unquoted = rest.trim().trim_matches('"').trim_end_matches('*');
            if unquoted.starts_with('/') {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

const fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "",
    }
}

fn shared_ws_tls_connector() -> Result<TlsConnector, WireError> {
    static WS_TLS_CFG: OnceLock<Option<Arc<ClientConfig>>> = OnceLock::new();
    let cfg_opt = WS_TLS_CFG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?;
        let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
        // RFC 6455 WebSocket upgrade runs over HTTP/1.1 ALPN.
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Arc::new(cfg))
    });
    let cfg = cfg_opt
        .as_ref()
        .ok_or_else(|| WireError::Protocol("WS TLS provider initialization failed".into()))?;
    Ok(TlsConnector::from(Arc::clone(cfg)))
}

fn shared_tls_connector() -> Result<TlsConnector, WireError> {
    static TLS_CFG: OnceLock<Option<Arc<ClientConfig>>> = OnceLock::new();
    let cfg_opt = TLS_CFG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?;
        let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Some(Arc::new(cfg))
    });
    let cfg = cfg_opt
        .as_ref()
        .ok_or_else(|| WireError::Protocol("TLS provider initialization failed".into()))?;
    Ok(TlsConnector::from(Arc::clone(cfg)))
}

async fn read_http1_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), WireError> {
    let mut raw = Vec::with_capacity(8 * 1024);
    let mut tmp = [0u8; 8 * 1024];
    let header_end;
    loop {
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| WireError::Io(e.to_string()))?;
        if n == 0 {
            return Err(WireError::Protocol(
                "unexpected EOF reading HTTP headers".into(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_double_crlf(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(WireError::Protocol(
                "HTTP headers exceeded 64 KiB cap".into(),
            ));
        }
    }

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WireError::Protocol("missing HTTP status line".into()))?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http_ver = status_parts.next();
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| WireError::Protocol(format!("invalid HTTP status: {status_line}")))?;
    let status_text = status_parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            headers.push((key, val));
        }
    }

    let body_start = header_end + 4;
    let mut body_buf = raw[body_start..].to_vec();
    if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return Err(WireError::ResponseTooLarge(max_body_bytes));
        }
        while body_buf.len() < cl {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| WireError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
            if body_buf.len() > max_body_bytes {
                return Err(WireError::ResponseTooLarge(max_body_bytes));
            }
        }
        body_buf.truncate(cl);
    } else {
        loop {
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| WireError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            body_buf.extend_from_slice(&tmp[..n]);
            if body_buf.len() > max_body_bytes.saturating_add(4096) {
                return Err(WireError::ResponseTooLarge(max_body_bytes));
            }
        }
    }

    let wire_body = if chunked {
        decode_chunked(&body_buf, max_body_bytes)?
    } else {
        body_buf
    };

    Ok((status, status_text, headers, wire_body))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(input: &[u8], max_bytes: usize) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let Some(rel_end) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&input[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| WireError::Protocol("invalid chunk size".into()))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes || pos + chunk_len > input.len() {
            return Err(WireError::ResponseTooLarge(max_bytes));
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos = (pos + chunk_len + 2).min(input.len());
    }
    Ok(out)
}

/// Decodes `dcz`, `dcb` (RFC 9842), `zstd`, `br`, `gzip`, or `deflate` HTTP payloads via `sqwsh::http`
/// with strict `max_bytes` and 100x zip-bomb expansion ceilings.
///
/// # Errors
/// Returns [`WireError`] on corrupted streams, dictionary hash mismatches, or exceeded byte limits.
pub fn decode_body_bounded(
    raw: &[u8],
    encoding: &str,
    shared_dict: Option<&[u8]>,
    max_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    let enc = encoding.trim();
    if enc.is_empty() || enc == "identity" {
        if raw.len() > max_bytes {
            return Err(WireError::ResponseTooLarge(max_bytes));
        }
        return Ok(raw.to_vec());
    }

    if enc == "dcz" {
        let dict = shared_dict.ok_or_else(|| {
            WireError::Protocol("received Content-Encoding: dcz without active dictionary".into())
        })?;
        let _ = sha256_dict(dict);
        return decode_dcz(raw, dict, max_bytes)
            .map_err(|e| WireError::Protocol(format!("RFC 9842 dcz decode failed: {e}")));
    }
    if enc == "dcb" {
        let dict = shared_dict.ok_or_else(|| {
            WireError::Protocol("received Content-Encoding: dcb without active dictionary".into())
        })?;
        return decode_dcb(raw, dict, max_bytes)
            .map_err(|e| WireError::Protocol(format!("RFC 9842 dcb decode failed: {e}")));
    }

    let http_enc = if enc.contains("zstd") {
        HttpEncoding::Zstd
    } else if enc == "br" || enc.contains("brotli") {
        HttpEncoding::Brotli
    } else if enc.contains("gzip") {
        HttpEncoding::Gzip
    } else if enc.contains("deflate") {
        HttpEncoding::Deflate
    } else {
        if raw.len() > max_bytes {
            return Err(WireError::ResponseTooLarge(max_bytes));
        }
        return Ok(raw.to_vec());
    };

    let limits = HttpDecodeLimits {
        max_output_bytes: max_bytes as u64,
        max_ratio: 100.0,
        ratio_grace_bytes: 256 * 1024,
    };
    let mut dec = HttpDecoder::new(http_enc, limits)
        .map_err(|e| WireError::Protocol(format!("decoder init failed: {e}")))?;
    let mut out = BytesMut::with_capacity(raw.len().saturating_mul(2).min(64 * 1024));
    dec.push_chunk(raw, &mut out)
        .and_then(|()| dec.finish(&mut out))
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("exceeds limit") {
                WireError::ResponseTooLarge(max_bytes)
            } else {
                WireError::Protocol(format!("HTTP decompression failed: {msg}"))
            }
        })?;
    Ok(out.to_vec())
}

/// RFC 8305 §4 address-family interleaver: alternates IPv6 and IPv4 candidates
/// (`v6[0], v4[0], v6[1], v4[1], ...`), preferring IPv6 first when dual-stack records exist.
/// 256-entry first-byte jump-table class for `<11 ns` WHATWG MIME sniffing (`#![forbid(unsafe_code)]`).
const MIME_FIRST_BYTE_LUT: [u8; 256] = {
    let mut lut = [0u8; 256];
    lut[0x89] = 1; // PNG (`\x89PNG\r\n\x1a\n`)
    lut[0xFF] = 2; // JPEG (`\xFF\xD8\xFF`)
    lut[b'G' as usize] = 3; // GIF (`GIF87a` / `GIF89a`)
    lut[b'R' as usize] = 4; // WebP (`RIFF....WEBP`)
    lut[b'%' as usize] = 5; // PDF (`%PDF-`)
    lut[0x00] = 6; // Wasm / ISO-BMFF AVIF (`\0asm` / `....ftypavif`)
    lut[b'{' as usize] = 7; // JSON object
    lut[b'[' as usize] = 7; // JSON array
    lut[b'<' as usize] = 8; // HTML / SVG / XML
    lut[0x1F] = 9; // Gzip archive (`\x1F\x8B`)
    lut[b'P' as usize] = 10; // ZIP (`PK\x03\x04`)
    lut
};

/// Fast jump-table MIME sniffer honoring `X-Content-Type-Options: nosniff` and blocking
/// binary-to-HTML polyglot escalation.
#[must_use]
pub fn sniff_mime_type(body: &[u8], declared_ct: &str, nosniff: bool) -> &'static str {
    let dec = declared_ct.trim();
    if nosniff {
        return if dec.is_empty() {
            "application/octet-stream"
        } else if dec.eq_ignore_ascii_case("text/html") {
            "text/html; charset=utf-8"
        } else {
            "application/octet-stream"
        };
    }
    if body.is_empty() {
        return "application/octet-stream";
    }
    match MIME_FIRST_BYTE_LUT[body[0] as usize] {
        1 if body.starts_with(b"\x89PNG\r\n\x1a\n") => return "image/png",
        2 if body.starts_with(b"\xFF\xD8\xFF") => return "image/jpeg",
        3 if body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a") => return "image/gif",
        4 if body.len() >= 12 && &body[0..4] == b"RIFF" && &body[8..12] == b"WEBP" => {
            return "image/webp"
        }
        5 if body.starts_with(b"%PDF-") => return "application/pdf",
        6 if body.starts_with(b"\0asm") => return "application/wasm",
        6 if body.len() >= 12 && &body[4..12] == b"ftypavif" => return "image/avif",
        9 if body.starts_with(b"\x1F\x8B") => return "application/gzip",
        10 if body.starts_with(b"PK\x03\x04") => return "application/zip",
        _ => {}
    }

    // Trim leading ASCII whitespace / UTF-8 BOM before checking text/JSON/HTML signatures.
    let trimmed = trim_leading_ws_and_bom(body);
    if !trimmed.is_empty() {
        match MIME_FIRST_BYTE_LUT[trimmed[0] as usize] {
            7 if std::str::from_utf8(&trimmed[..trimmed.len().min(64)]).is_ok() => {
                return "application/json";
            }
            8 => {
                let head = &trimmed[..trimmed.len().min(32)];
                if starts_with_ci(head, b"<svg") {
                    return "image/svg+xml";
                }
                if starts_with_ci(head, b"<!doctype html")
                    || starts_with_ci(head, b"<html")
                    || starts_with_ci(head, b"<head")
                    || starts_with_ci(head, b"<body")
                    || starts_with_ci(head, b"<script")
                {
                    return "text/html; charset=utf-8";
                }
                if starts_with_ci(head, b"<?xml") {
                    return "application/xml";
                }
            }
            _ => {}
        }
    }
    "application/octet-stream"
}

/// Detects stealth HTML/script polyglot prefixes embedded inside the first 512 bytes of a
/// payload declared as an image or binary asset.
#[must_use]
pub fn has_html_polyglot_prefix(body: &[u8]) -> bool {
    let window = &body[..body.len().min(512)];
    window
        .windows(7)
        .any(|w| w.eq_ignore_ascii_case(b"<script"))
        || window.windows(5).any(|w| w.eq_ignore_ascii_case(b"<html"))
        || window
            .windows(14)
            .any(|w| w.eq_ignore_ascii_case(b"<!doctype html"))
}

#[inline]
fn trim_leading_ws_and_bom(bytes: &[u8]) -> &[u8] {
    let s = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    &s[i..]
}

#[inline]
fn starts_with_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub fn interleave_happy_eyeballs_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let mut out = Vec::with_capacity(addrs.len());
    let mut i6 = 0usize;
    let mut i4 = 0usize;
    while i6 < v6.len() || i4 < v4.len() {
        if i6 < v6.len() {
            out.push(v6[i6]);
            i6 += 1;
        }
        if i4 < v4.len() {
            out.push(v4[i4]);
            i4 += 1;
        }
    }
    out
}

/// RFC 8305 §5 Happy Eyeballs v2 staggered connection racer (`250 ms` Connection Attempt Delay).
///
/// Fast-paths single-address targets with zero extra allocations, and cancels losing sockets
/// automatically by dropping their `Connect` futures as soon as the first TCP handshake completes.
///
/// # Errors
/// Returns [`WireError::Io`] if `addrs` is empty or every candidate connection attempt fails.
pub async fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    stagger_delay: Duration,
) -> Result<TcpStream, WireError> {
    if addrs.is_empty() {
        return Err(WireError::Io("no resolved socket addresses".into()));
    }
    if addrs.len() == 1 {
        let tcp = TcpStream::connect(addrs[0])
            .await
            .map_err(|e| WireError::Io(e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    let ordered = interleave_happy_eyeballs_addrs(addrs);
    type ConnectFut = Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send>>;
    let mut in_flight: Vec<ConnectFut> = Vec::with_capacity(ordered.len().min(4));
    let mut next_idx = 1usize;
    in_flight.push(Box::pin(TcpStream::connect(ordered[0])));
    let mut stagger_timer: Option<Pin<Box<tokio::time::Sleep>>> =
        (next_idx < ordered.len()).then(|| Box::pin(tokio::time::sleep(stagger_delay)));
    let mut last_err: Option<std::io::Error> = None;

    std::future::poll_fn(|cx| {
        loop {
            let mut progressed = false;
            let mut idx = 0usize;
            while idx < in_flight.len() {
                match in_flight[idx].as_mut().poll(cx) {
                    Poll::Ready(Ok(tcp)) => {
                        let _ = tcp.set_nodelay(true);
                        return Poll::Ready(Ok(tcp));
                    }
                    Poll::Ready(Err(e)) => {
                        last_err = Some(e);
                        drop(in_flight.swap_remove(idx));
                        progressed = true;
                        // RFC 8305 §5: immediate failure launches the next candidate immediately.
                        if in_flight.is_empty() && next_idx < ordered.len() {
                            let target = ordered[next_idx];
                            next_idx += 1;
                            in_flight.push(Box::pin(TcpStream::connect(target)));
                            stagger_timer = (next_idx < ordered.len())
                                .then(|| Box::pin(tokio::time::sleep(stagger_delay)));
                        }
                    }
                    Poll::Pending => {
                        idx += 1;
                    }
                }
            }

            if next_idx < ordered.len() {
                if let Some(timer) = stagger_timer.as_mut() {
                    if timer.as_mut().poll(cx).is_ready() {
                        let target = ordered[next_idx];
                        next_idx += 1;
                        in_flight.push(Box::pin(TcpStream::connect(target)));
                        stagger_timer = (next_idx < ordered.len())
                            .then(|| Box::pin(tokio::time::sleep(stagger_delay)));
                        progressed = true;
                    }
                }
            }

            if in_flight.is_empty() && next_idx >= ordered.len() {
                return Poll::Ready(Err(WireError::Io(
                    last_err
                        .take()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "connect failed".into()),
                )));
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqwsh::http::{encode_dcb, encode_dcz, HttpCompressionPreset, HttpEncoder};

    #[test]
    fn encodes_idna2008_punycode_and_resolves_relative_urls() {
        assert_eq!(
            idna_to_ascii("münchen.de").expect("idna"),
            "xn--mnchen-3ya.de"
        );
        assert_eq!(
            resolve_url(
                "https://example.com/app/views/index.html",
                "../api/items?page=2"
            ),
            "https://example.com/app/api/items?page=2"
        );
    }

    #[test]
    fn decodes_data_urls_and_matches_rfc6265_cookies() {
        let (mime, body) =
            decode_data_url("data:text/html;base64,PGgxPkhlbGxvPC9oMT4=").expect("data url");
        assert_eq!(mime, "text/html");
        assert_eq!(body, b"<h1>Hello</h1>");

        let jar = CookieJar::new();
        let url = ParsedUrl::parse_http("https://sub.example.com/dashboard").expect("url");
        jar.ingest_set_cookie(
            &url,
            "sid=xyz123; Domain=.example.com; Path=/; Secure; HttpOnly",
        );
        assert_eq!(jar.cookie_header_for(&url).as_deref(), Some("sid=xyz123"));
        let insecure = ParsedUrl::parse_http("http://sub.example.com/dashboard").expect("http");
        assert!(jar.cookie_header_for(&insecure).is_none());
    }

    #[test]
    fn decodes_zstd_brotli_and_rfc9842_dcz_dcb_with_shared_dictionaries() {
        let payload =
            b"<!doctype html><html><body><h1>Shared Dictionary Zero-Copy HTML!</h1></body></html>";
        let dict =
            b"<!doctype html><html><body><h1>Shared Dictionary Baseline HTML!</h1></body></html>";

        // 1. Standard Zstandard & Brotli via sqwsh::http::HttpEncoder.
        for (enc_enum, label) in [(HttpEncoding::Zstd, "zstd"), (HttpEncoding::Brotli, "br")] {
            let mut enc =
                HttpEncoder::new(enc_enum, HttpCompressionPreset::WebDynamic).expect("enc");
            let mut wire = BytesMut::new();
            enc.push_chunk(payload, &mut wire).expect("push");
            enc.finish(&mut wire).expect("finish");
            let decoded = decode_body_bounded(&wire, label, None, 1024 * 1024).expect("decode");
            assert_eq!(decoded, payload);
        }

        // 2. RFC 9842 dcz & dcb delta payloads.
        let dcz_wire = encode_dcz(payload, dict, 5).expect("encode dcz");
        let dcb_wire = encode_dcb(payload, dict, 5).expect("encode dcb");
        assert_eq!(
            decode_body_bounded(&dcz_wire, "dcz", Some(dict), 1024 * 1024).expect("dcz"),
            payload
        );
        assert_eq!(
            decode_body_bounded(&dcb_wire, "dcb", Some(dict), 1024 * 1024).expect("dcb"),
            payload
        );
    }

    #[test]
    fn fsst_disk_cache_backend_persists_and_reloads_atomically() {
        let tmp = std::env::temp_dir().join(format!("papz_fsst_test_{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        {
            let backend = FsstDiskCacheBackend::open(&tmp);
            backend.kv_set("ls:https://example.com", "token", b"abc123xyz".to_vec());
            assert_eq!(
                backend.kv_get("ls:https://example.com", "token").as_deref(),
                Some(b"abc123xyz".as_slice())
            );
        }
        let reloaded = FsstDiskCacheBackend::open(&tmp);
        assert_eq!(
            reloaded
                .kv_get("ls:https://example.com", "token")
                .as_deref(),
            Some(b"abc123xyz".as_slice())
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn happy_eyeballs_v2_interleaves_families_and_races_fallback_connect() {
        let a_v4_1: SocketAddr = "198.51.100.1:443".parse().expect("v4 1");
        let a_v4_2: SocketAddr = "198.51.100.2:443".parse().expect("v4 2");
        let a_v6_1: SocketAddr = "[2001:db8::1]:443".parse().expect("v6 1");
        let a_v6_2: SocketAddr = "[2001:db8::2]:443".parse().expect("v6 2");

        let interleaved = interleave_happy_eyeballs_addrs(&[a_v4_1, a_v4_2, a_v6_1, a_v6_2]);
        assert_eq!(interleaved, vec![a_v6_1, a_v4_1, a_v6_2, a_v4_2]);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let live_addr = live_listener.local_addr().expect("local_addr");
        // Closed ephemeral port fails immediately with ECONNREFUSED and triggers instant fallback.
        let closed_probe = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("probe");
        let closed_addr = closed_probe.local_addr().expect("closed_addr");
        drop(closed_probe);

        let accept_fut = tokio::spawn(async move {
            let (_sock, peer) = live_listener.accept().await.expect("accept");
            peer
        });
        let connected =
            connect_happy_eyeballs(&[closed_addr, live_addr], Duration::from_millis(50))
                .await
                .expect("happy eyeballs fallback");
        let accepted_peer = accept_fut.await.expect("join");
        assert_eq!(connected.local_addr().expect("client local"), accepted_peer);
    }

    #[test]
    fn mime_jump_table_sniffs_formats_honors_nosniff_and_flags_polyglots() {
        assert_eq!(
            sniff_mime_type(b"\x89PNG\r\n\x1a\n\x00", "", false),
            "image/png"
        );
        assert_eq!(
            sniff_mime_type(b"  <!DOCTYPE html><html>", "", false),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            sniff_mime_type(b"<!DOCTYPE html>", "", true),
            "application/octet-stream"
        );
        assert!(has_html_polyglot_prefix(
            b"GIF89a\x01\x00<script>alert(1)</script>"
        ));
        assert!(!has_html_polyglot_prefix(
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        ));
    }
}
