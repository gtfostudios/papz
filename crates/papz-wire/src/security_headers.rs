//! Web platform security header evaluators for `papz-wire` (`#![forbid(unsafe_code)]`):
//! - WHATWG Fetch CORS request classification, preflight checks, and response validation
//! - W3C Fetch Metadata (`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`)
//! - W3C Content Security Policy (CSP Level 3) directive parser & source-list matcher
//! - W3C Referrer Policy header computation (`strict-origin-when-cross-origin` default)
//! - W3C Subresource Integrity (SRI `sha256-` / `sha384-` / `sha512-`) pure-Rust verifier
//! - W3C Mixed Content active-subresource blocker

#![forbid(unsafe_code)]

use crate::psl::is_schemeful_same_site;
use crate::ParsedUrl;
use base64::Engine as _;
use std::collections::HashMap;

/// WHATWG Fetch request mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchMode {
    Navigate,
    SameOrigin,
    Cors,
    NoCors,
}

impl FetchMode {
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Navigate => "navigate",
            Self::SameOrigin => "same-origin",
            Self::Cors => "cors",
            Self::NoCors => "no-cors",
        }
    }
}

/// WHATWG Fetch credentials mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchCredentials {
    Omit,
    SameOrigin,
    Include,
}

/// Computes `Sec-Fetch-Site` per W3C Fetch Metadata §2.1.
#[must_use]
pub fn compute_sec_fetch_site(initiator: Option<&ParsedUrl>, target: &ParsedUrl) -> &'static str {
    let Some(init) = initiator else {
        return "none";
    };
    if init.origin() == target.origin() {
        return "same-origin";
    }
    if is_schemeful_same_site(&init.scheme, &init.host, &target.scheme, &target.host) {
        return "same-site";
    }
    "cross-site"
}

/// Returns `true` if `method` + `headers` qualifies as a CORS-safelisted simple request
/// (requiring no `OPTIONS` preflight) per WHATWG Fetch §4.9.
#[must_use]
pub fn is_cors_safelisted_request(method: &str, headers: &[(String, String)]) -> bool {
    let m = method.to_ascii_uppercase();
    if !matches!(m.as_str(), "GET" | "HEAD" | "POST") {
        return false;
    }
    for (k, v) in headers {
        let kl = k.trim().to_ascii_lowercase();
        match kl.as_str() {
            "accept" | "accept-language" | "content-language" => {
                if v.len() > 128 {
                    return false;
                }
            }
            "content-type" => {
                let essence = v
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if !matches!(
                    essence.as_str(),
                    "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
                ) {
                    return false;
                }
            }
            // Browser-managed headers that do not trigger preflight when set internally
            "origin" | "referer" | "user-agent" | "accept-encoding" | "sec-fetch-site"
            | "sec-fetch-mode" | "sec-fetch-dest" | "range" => {}
            _ => return false,
        }
    }
    true
}

/// Lists non-safelisted header names for `Access-Control-Request-Headers` preflight checks.
#[must_use]
pub fn cors_unsafe_request_headers(headers: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let kl = k.trim().to_ascii_lowercase();
        let safe = match kl.as_str() {
            "accept" | "accept-language" | "content-language" => v.len() <= 128,
            "content-type" => {
                let essence = v
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                matches!(
                    essence.as_str(),
                    "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
                )
            }
            "origin" | "referer" | "user-agent" | "accept-encoding" | "sec-fetch-site"
            | "sec-fetch-mode" | "sec-fetch-dest" => true,
            _ => false,
        };
        if !safe && !out.contains(&kl) {
            out.push(kl);
        }
    }
    out.sort();
    out
}

/// Validates a response's CORS headers (`Access-Control-Allow-Origin` and
/// `Access-Control-Allow-Credentials`) against `request_origin` and `include_credentials`.
///
/// # Errors
/// Returns a descriptive `TypeError`-compatible reason when the CORS check fails.
pub fn validate_cors_response(
    request_origin: &str,
    include_credentials: bool,
    response_headers: &[(String, String)],
) -> Result<(), String> {
    let mut acao: Option<&str> = None;
    let mut acac = false;
    for (k, v) in response_headers {
        if k.eq_ignore_ascii_case("access-control-allow-origin") {
            if acao.is_some() {
                return Err("CORS error: multiple Access-Control-Allow-Origin headers".into());
            }
            acao = Some(v.trim());
        } else if k.eq_ignore_ascii_case("access-control-allow-credentials") && v.trim() == "true" {
            acac = true;
        }
    }
    let Some(allow_origin) = acao else {
        return Err(format!(
            "CORS error: missing Access-Control-Allow-Origin for origin '{request_origin}'"
        ));
    };
    if include_credentials {
        if !acac {
            return Err("CORS error: Access-Control-Allow-Credentials must be 'true'".into());
        }
        if allow_origin == "*" {
            return Err(
                "CORS error: wildcard Access-Control-Allow-Origin '*' forbidden with credentials"
                    .into(),
            );
        }
        if allow_origin != request_origin {
            return Err(format!(
                "CORS error: Access-Control-Allow-Origin '{allow_origin}' does not match '{request_origin}'"
            ));
        }
        return Ok(());
    }
    if allow_origin == "*" || allow_origin == request_origin {
        Ok(())
    } else {
        Err(format!(
            "CORS error: Access-Control-Allow-Origin '{allow_origin}' does not allow '{request_origin}'"
        ))
    }
}

/// Validates a CORS preflight `OPTIONS` response against requested method and headers.
///
/// # Errors
/// Returns a descriptive reason if the preflight status, origin, method, or headers are denied.
pub fn validate_cors_preflight(
    status: u16,
    request_origin: &str,
    include_credentials: bool,
    method: &str,
    unsafe_headers: &[String],
    response_headers: &[(String, String)],
) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!("CORS preflight failed with HTTP status {status}"));
    }
    validate_cors_response(request_origin, include_credentials, response_headers)?;

    let req_method = method.to_ascii_uppercase();
    if !matches!(req_method.as_str(), "GET" | "HEAD" | "POST") {
        let mut allowed_methods: Vec<String> = Vec::new();
        for (k, v) in response_headers {
            if k.eq_ignore_ascii_case("access-control-allow-methods") {
                for tok in v.split(',') {
                    allowed_methods.push(tok.trim().to_ascii_uppercase());
                }
            }
        }
        let ok = allowed_methods
            .iter()
            .any(|m| m == &req_method || (!include_credentials && m == "*"));
        if !ok {
            return Err(format!(
                "CORS preflight error: method '{req_method}' not allowed"
            ));
        }
    }

    if !unsafe_headers.is_empty() {
        let mut allowed_headers: Vec<String> = Vec::new();
        for (k, v) in response_headers {
            if k.eq_ignore_ascii_case("access-control-allow-headers") {
                for tok in v.split(',') {
                    allowed_headers.push(tok.trim().to_ascii_lowercase());
                }
            }
        }
        for hdr in unsafe_headers {
            let ok = allowed_headers
                .iter()
                .any(|h| h == hdr || (!include_credentials && h == "*" && hdr != "authorization"));
            if !ok {
                return Err(format!("CORS preflight error: header '{hdr}' not allowed"));
            }
        }
    }
    Ok(())
}

/// W3C Mixed Content check: blocks active subresources (`script`, `style`, `connect`, `iframe`)
/// loaded over cleartext `http:` from a secure `https:` document (loopback exempt per spec).
#[must_use]
pub fn is_blocked_mixed_content(document_url: &str, target_url: &str, is_active: bool) -> bool {
    if !is_active {
        return false;
    }
    let Ok(doc) = ParsedUrl::parse_http(document_url) else {
        return false;
    };
    if doc.scheme != "https" {
        return false;
    }
    let Ok(target) = ParsedUrl::parse_http(target_url) else {
        return false;
    };
    if target.scheme != "http" {
        return false;
    }
    !is_loopback_host(&target.host)
}

#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "::1"
}

/// W3C Referrer Policy modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReferrerPolicy {
    NoReferrer,
    NoReferrerWhenDowngrade,
    Origin,
    OriginWhenCrossOrigin,
    SameOrigin,
    StrictOrigin,
    #[default]
    StrictOriginWhenCrossOrigin,
    UnsafeUrl,
}

impl ReferrerPolicy {
    #[must_use]
    pub fn parse(header_val: &str) -> Option<Self> {
        // Per W3C Referrer Policy §8.1, the last recognized token wins.
        let mut parsed = None;
        for tok in header_val.split(',') {
            let t = tok.trim().to_ascii_lowercase();
            let hit = match t.as_str() {
                "no-referrer" => Some(Self::NoReferrer),
                "no-referrer-when-downgrade" => Some(Self::NoReferrerWhenDowngrade),
                "origin" => Some(Self::Origin),
                "origin-when-cross-origin" => Some(Self::OriginWhenCrossOrigin),
                "same-origin" => Some(Self::SameOrigin),
                "strict-origin" => Some(Self::StrictOrigin),
                "strict-origin-when-cross-origin" => Some(Self::StrictOriginWhenCrossOrigin),
                "unsafe-url" => Some(Self::UnsafeUrl),
                _ => None,
            };
            if hit.is_some() {
                parsed = hit;
            }
        }
        parsed
    }

    /// Computes the outbound `Referer` header string (or `None` to suppress).
    #[must_use]
    pub fn compute_referer(self, from: &ParsedUrl, to: &ParsedUrl) -> Option<String> {
        let is_downgrade = from.scheme == "https" && to.scheme == "http";
        let same_origin = from.origin() == to.origin();
        let origin_slash = format!("{}/", from.origin());
        let stripped_url = from.as_url_string();

        match self {
            Self::NoReferrer => None,
            Self::NoReferrerWhenDowngrade => {
                if is_downgrade {
                    None
                } else {
                    Some(stripped_url)
                }
            }
            Self::Origin => Some(origin_slash),
            Self::OriginWhenCrossOrigin => {
                if same_origin {
                    Some(stripped_url)
                } else {
                    Some(origin_slash)
                }
            }
            Self::SameOrigin => {
                if same_origin {
                    Some(stripped_url)
                } else {
                    None
                }
            }
            Self::StrictOrigin => {
                if is_downgrade {
                    None
                } else {
                    Some(origin_slash)
                }
            }
            Self::StrictOriginWhenCrossOrigin => {
                if same_origin {
                    Some(stripped_url)
                } else if is_downgrade {
                    None
                } else {
                    Some(origin_slash)
                }
            }
            Self::UnsafeUrl => Some(stripped_url),
        }
    }
}

/// Parsed W3C Content Security Policy (CSP Level 3) set (supports multiple `Content-Security-Policy` headers).
#[derive(Debug, Clone, Default)]
pub struct CspPolicySet {
    policies: Vec<HashMap<String, Vec<String>>>,
}

impl CspPolicySet {
    /// Parses one or more `Content-Security-Policy` response headers (each header may contain
    /// comma-separated policies; all policies must pass per CSP Level 3 §2.2).
    #[must_use]
    pub fn from_headers(headers: &[(String, String)]) -> Self {
        let mut policies = Vec::new();
        for (k, v) in headers {
            if !k.eq_ignore_ascii_case("content-security-policy") {
                continue;
            }
            for raw_policy in v.split(',') {
                let mut map: HashMap<String, Vec<String>> = HashMap::new();
                for dir in raw_policy.split(';') {
                    let mut tokens = dir.split_whitespace();
                    let Some(name_raw) = tokens.next() else {
                        continue;
                    };
                    let name = name_raw.to_ascii_lowercase();
                    // First occurrence of a directive in a policy wins per CSP L3 §2.2.1.
                    map.entry(name)
                        .or_insert_with(|| tokens.map(ToString::to_string).collect());
                }
                if !map.is_empty() {
                    policies.push(map);
                }
            }
        }
        Self { policies }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    /// Evaluates whether an inline `<script>` (with optional `nonce` attribute and `code`) is allowed.
    #[must_use]
    pub fn allows_inline_script(&self, nonce: Option<&str>, code: &str) -> bool {
        for policy in &self.policies {
            let Some(src_list) = policy
                .get("script-src-elem")
                .or_else(|| policy.get("script-src"))
                .or_else(|| policy.get("default-src"))
            else {
                continue;
            };
            if !source_list_allows_inline(src_list, nonce, code.as_bytes()) {
                return false;
            }
        }
        true
    }

    /// Evaluates whether an external URL is permitted under `directive` (e.g. `script-src`,
    /// `style-src`, `connect-src`, `img-src`, `form-action`), falling back to `default-src`
    /// where specified by CSP Level 3 (`form-action` does NOT fall back to `default-src`).
    #[must_use]
    pub fn allows_url(
        &self,
        directive: &str,
        doc_url: &str,
        target_url: &str,
        nonce: Option<&str>,
    ) -> bool {
        let falls_back = !matches!(directive, "form-action" | "frame-ancestors" | "base-uri");
        for policy in &self.policies {
            let src_list = policy.get(directive).or_else(|| {
                if falls_back {
                    policy.get("default-src")
                } else {
                    None
                }
            });
            let Some(list) = src_list else {
                continue;
            };
            if !source_list_allows_url(list, doc_url, target_url, nonce) {
                return false;
            }
        }
        true
    }
}

fn source_list_allows_inline(list: &[String], nonce: Option<&str>, bytes: &[u8]) -> bool {
    let mut has_nonce_or_hash = false;
    let mut has_unsafe_inline = false;
    let mut matched_nonce_or_hash = false;

    for tok in list {
        let tl = tok.to_ascii_lowercase();
        if tl == "'none'" {
            return false;
        }
        if tl == "'unsafe-inline'" {
            has_unsafe_inline = true;
            continue;
        }
        if let Some(rest) = tok
            .strip_prefix("'nonce-")
            .and_then(|s| s.strip_suffix('\''))
        {
            has_nonce_or_hash = true;
            if nonce.is_some_and(|n| !n.is_empty() && n == rest) {
                matched_nonce_or_hash = true;
            }
            continue;
        }
        if (tl.starts_with("'sha256-") || tl.starts_with("'sha384-") || tl.starts_with("'sha512-"))
            && tok.ends_with('\'')
        {
            has_nonce_or_hash = true;
            let inner = &tok[1..tok.len() - 1];
            if verify_sri_integrity(inner, bytes) {
                matched_nonce_or_hash = true;
            }
        }
    }

    if matched_nonce_or_hash {
        return true;
    }
    // Per CSP Level 3 §6.6.1.2: `'unsafe-inline'` is IGNORED if any nonce or hash is present.
    has_unsafe_inline && !has_nonce_or_hash
}

fn source_list_allows_url(
    list: &[String],
    doc_url: &str,
    target_url: &str,
    nonce: Option<&str>,
) -> bool {
    let doc_parsed = ParsedUrl::parse_http(doc_url).ok();
    let target_parsed = ParsedUrl::parse_http(target_url).ok();
    let target_scheme = target_url
        .split_once(':')
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();

    for tok in list {
        let tl = tok.to_ascii_lowercase();
        if tl == "'none'" {
            return false;
        }
        if tl == "*" {
            if matches!(target_scheme.as_str(), "http" | "https" | "ws" | "wss") {
                return true;
            }
            continue;
        }
        if let Some(rest) = tok
            .strip_prefix("'nonce-")
            .and_then(|s| s.strip_suffix('\''))
        {
            if nonce.is_some_and(|n| !n.is_empty() && n == rest) {
                return true;
            }
            continue;
        }
        if tl == "'self'" {
            if let (Some(dp), Some(tp)) = (&doc_parsed, &target_parsed) {
                if dp.origin() == tp.origin() {
                    return true;
                }
            }
            continue;
        }
        // Scheme source (`https:`, `data:`, `blob:`)
        if tl.ends_with(':') && !tl.contains('/') {
            if format!("{target_scheme}:") == tl {
                return true;
            }
            continue;
        }
        // Host / URL prefix source (`https://cdn.example.com`, `*.example.com`, `cdn.example.com/js/`)
        if let Some(tp) = &target_parsed {
            if csp_host_source_matches(tok, doc_parsed.as_ref(), tp) {
                return true;
            }
        }
    }
    false
}

fn csp_host_source_matches(expr: &str, doc: Option<&ParsedUrl>, target: &ParsedUrl) -> bool {
    let (scheme_part, rest) = match expr.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, expr),
    };
    if let Some(ref sc) = scheme_part {
        if sc != &target.scheme && !(sc == "http" && target.scheme == "https") {
            return false;
        }
    } else if let Some(d) = doc {
        if d.scheme == "https" && target.scheme == "http" {
            return false;
        }
    }
    let (host_port, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };
    let (host_pat, port_pat) = match host_port.rsplit_once(':') {
        Some((h, p)) if p == "*" || p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (host_port, None),
    };
    let hp_lc = host_pat.to_ascii_lowercase();
    let host_ok = if let Some(suffix) = hp_lc.strip_prefix("*.") {
        target.host.ends_with(&format!(".{suffix}"))
    } else {
        target.host.eq_ignore_ascii_case(&hp_lc)
    };
    if !host_ok {
        return false;
    }
    if let Some(pp) = port_pat {
        if pp != "*" && pp.parse::<u16>().ok() != Some(target.port) {
            return false;
        }
    }
    if let Some(pp) = path_part {
        let req_path = target.path_and_query.split('?').next().unwrap_or("/");
        if pp.ends_with('/') {
            if !req_path.starts_with(pp) {
                return false;
            }
        } else if req_path != pp {
            return false;
        }
    }
    true
}

/// Verifies a W3C Subresource Integrity `integrity` attribute (space-separated `sha256-...`,
/// `sha384-...`, `sha512-...` tokens) against `payload` bytes. Returns `true` if the attribute
/// has no valid digest tokens (per W3C SRI §3.3.5) OR at least one strongest-priority digest matches.
#[must_use]
pub fn verify_sri_integrity(integrity_attr: &str, payload: &[u8]) -> bool {
    let mut parsed: Vec<(u8, &str)> = Vec::new();
    for tok in integrity_attr.split_whitespace() {
        let core = tok.split('?').next().unwrap_or(tok);
        if let Some(b64) = core.strip_prefix("sha256-") {
            parsed.push((1, b64));
        } else if let Some(b64) = core.strip_prefix("sha384-") {
            parsed.push((2, b64));
        } else if let Some(b64) = core.strip_prefix("sha512-") {
            parsed.push((3, b64));
        }
    }
    if parsed.is_empty() {
        return true;
    }
    let max_prio = parsed.iter().map(|(p, _)| *p).max().unwrap_or(0);
    let computed_b64 = match max_prio {
        1 => base64::engine::general_purpose::STANDARD.encode(sha256_bytes(payload)),
        2 => base64::engine::general_purpose::STANDARD.encode(sha384_bytes(payload)),
        3 => base64::engine::general_purpose::STANDARD.encode(sha512_bytes(payload)),
        _ => return true,
    };
    parsed
        .into_iter()
        .filter(|(p, _)| *p == max_prio)
        .any(|(_, expected)| papz_sec::ct_eq(expected.as_bytes(), computed_b64.as_bytes()))
}

// --- Zero-dep FIPS 180-4 SHA-256 / SHA-384 / SHA-512 (for SRI & CSP hashes) ---

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sqwsh::http::sha256_dict(data)
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512_core(mut state: [u64; 8], data: &[u8]) -> [u64; 8] {
    let bit_len = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity(((data.len() + 17).div_ceil(128)) * 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 128 != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<128>().0 {
        let mut w = [0u64; 80];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let o = i * 8;
            *slot = u64::from_be_bytes([
                block[o],
                block[o + 1],
                block[o + 2],
                block[o + 3],
                block[o + 4],
                block[o + 5],
                block[o + 6],
                block[o + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    state
}

fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let iv = [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4,
    ];
    let st = sha512_core(iv, data);
    let mut out = [0u8; 48];
    for i in 0..6 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&st[i].to_be_bytes());
    }
    out
}

fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let iv = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let st = sha512_core(iv, data);
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&st[i].to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_enforces_credentials_wildcard_and_preflight() {
        assert!(validate_cors_response(
            "https://app.example",
            false,
            &[("Access-Control-Allow-Origin".into(), "*".into())]
        )
        .is_ok());
        assert!(validate_cors_response(
            "https://app.example",
            true,
            &[
                ("Access-Control-Allow-Origin".into(), "*".into()),
                ("Access-Control-Allow-Credentials".into(), "true".into()),
            ]
        )
        .is_err());
        assert!(validate_cors_preflight(
            204,
            "https://app.example",
            false,
            "PUT",
            &["x-api-key".into()],
            &[
                (
                    "Access-Control-Allow-Origin".into(),
                    "https://app.example".into()
                ),
                ("Access-Control-Allow-Methods".into(), "GET, PUT".into()),
                ("Access-Control-Allow-Headers".into(), "X-Api-Key".into()),
            ]
        )
        .is_ok());
    }

    #[test]
    fn csp_level3_enforces_nonce_hash_and_blocks_unsafe_inline_when_nonce_present() {
        let code = "window.__ok = 1;";
        let sha = base64::engine::general_purpose::STANDARD.encode(sha256_bytes(code.as_bytes()));
        let policy = CspPolicySet::from_headers(&[(
            "Content-Security-Policy".into(),
            format!("default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline' 'sha256-{sha}' https://cdn.example.com"),
        )]);
        assert!(policy.allows_inline_script(Some("abc123"), "evil()"));
        assert!(policy.allows_inline_script(None, code));
        // `'unsafe-inline'` ignored because nonce/hash is present!
        assert!(!policy.allows_inline_script(None, "alert(1)"));
        assert!(policy.allows_url(
            "script-src",
            "https://app.example/",
            "https://cdn.example.com/a.js",
            None
        ));
        assert!(!policy.allows_url(
            "script-src",
            "https://app.example/",
            "https://evil.example/a.js",
            None
        ));
    }

    #[test]
    fn sri_verifies_nist_sha256_sha384_sha512() {
        let data = b"abc";
        let s256 = base64::engine::general_purpose::STANDARD.encode(sha256_bytes(data));
        let s384 = base64::engine::general_purpose::STANDARD.encode(sha384_bytes(data));
        let s512 = base64::engine::general_purpose::STANDARD.encode(sha512_bytes(data));
        assert_eq!(s256, "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
        assert_eq!(
            s384,
            "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn"
        );
        assert!(verify_sri_integrity(&format!("sha512-{s512}"), data));
        assert!(!verify_sri_integrity("sha512-AAAA", data));
        // Strongest algorithm (`sha512`) takes precedence over valid `sha256`.
        assert!(!verify_sri_integrity(
            &format!("sha256-{s256} sha512-AAAA"),
            data
        ));
    }

    #[test]
    fn referrer_policy_strips_on_https_to_http_downgrade() {
        let from = ParsedUrl::parse_http("https://app.example/secret?token=1").expect("from");
        let to_http = ParsedUrl::parse_http("http://other.example/page").expect("to");
        let to_https = ParsedUrl::parse_http("https://other.example/page").expect("to2");
        assert_eq!(
            ReferrerPolicy::StrictOriginWhenCrossOrigin.compute_referer(&from, &to_http),
            None
        );
        assert_eq!(
            ReferrerPolicy::StrictOriginWhenCrossOrigin.compute_referer(&from, &to_https),
            Some("https://app.example/".into())
        );
    }
}
