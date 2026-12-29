//! Zero-dependency `#![forbid(unsafe_code)]` Public Suffix List (PSL) matcher, eTLD+1
//! registrable-domain resolver, and schemeful same-site classifier for RFC 6265bis cookies
//! and W3C Fetch Metadata (`Sec-Fetch-Site`).
//!
//! Ships a compact built-in table of common multi-label public suffixes and private hosting
//! boundaries (`.github.io`, `.pages.dev`, `.vercel.app`, `.co.uk`, `.com.au`, etc.) plus
//! [`PublicSuffixMatcher::from_dat`] to load the full upstream `public_suffix_list.dat`
//! corpus in conformance suites without bloating release binaries.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::IpAddr;

/// Curated multi-label public suffixes & major shared-hosting boundaries (all lowercase ASCII).
/// Single-label domains (e.g. `com`, `org`, `uk`) are always treated as public suffixes by rule.
const BUILTIN_MULTI_LABEL_SUFFIXES: &[&str] = &[
    // Major ccTLD multi-label registries
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "mod.uk",
    "net.uk",
    "nhs.uk",
    "nic.uk",
    "org.uk",
    "plc.uk",
    "police.uk",
    "sch.uk",
    "asn.au",
    "com.au",
    "edu.au",
    "gov.au",
    "id.au",
    "net.au",
    "org.au",
    "ac.nz",
    "co.nz",
    "geek.nz",
    "gen.nz",
    "govt.nz",
    "iwi.nz",
    "kiwi.nz",
    "maori.nz",
    "mil.nz",
    "net.nz",
    "org.nz",
    "parliament.nz",
    "school.nz",
    "ac.jp",
    "ad.jp",
    "co.jp",
    "ed.jp",
    "go.jp",
    "gr.jp",
    "lg.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "edu.br",
    "gov.br",
    "net.br",
    "org.br",
    "ac.cn",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "net.cn",
    "org.cn",
    "com.hk",
    "edu.hk",
    "gov.hk",
    "idv.hk",
    "net.hk",
    "org.hk",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "idv.tw",
    "net.tw",
    "org.tw",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "net.sg",
    "org.sg",
    "per.sg",
    "ac.in",
    "co.in",
    "edu.in",
    "firm.in",
    "gen.in",
    "gov.in",
    "ind.in",
    "mil.in",
    "net.in",
    "nic.in",
    "org.in",
    "res.in",
    "ac.kr",
    "co.kr",
    "go.kr",
    "hs.kr",
    "kg.kr",
    "mil.kr",
    "ms.kr",
    "ne.kr",
    "or.kr",
    "pe.kr",
    "re.kr",
    "sc.kr",
    "ac.za",
    "co.za",
    "edu.za",
    "gov.za",
    "law.za",
    "mil.za",
    "net.za",
    "nom.za",
    "org.za",
    "web.za",
    "com.mx",
    "edu.mx",
    "gob.mx",
    "net.mx",
    "org.mx",
    "com.ar",
    "edu.ar",
    "gob.ar",
    "gov.ar",
    "int.ar",
    "mil.ar",
    "net.ar",
    "org.ar",
    "com.co",
    "edu.co",
    "gov.co",
    "mil.co",
    "net.co",
    "nom.co",
    "org.co",
    "com.es",
    "edu.es",
    "gob.es",
    "nom.es",
    "org.es",
    "com.fr",
    "asso.fr",
    "gouv.fr",
    "nom.fr",
    "prd.fr",
    "tm.fr",
    "com.de",
    "co.id",
    "or.id",
    "ac.id",
    "go.id",
    "web.id",
    "sch.id",
    "my.id",
    "com.my",
    "edu.my",
    "gov.my",
    "mil.my",
    "net.my",
    "org.my",
    "com.ph",
    "edu.ph",
    "gov.ph",
    "mil.ph",
    "net.ph",
    "org.ph",
    "com.pl",
    "net.pl",
    "org.pl",
    "edu.pl",
    "gov.pl",
    "info.pl",
    "com.ru",
    "net.ru",
    "org.ru",
    "pp.ru",
    "com.tr",
    "edu.tr",
    "gen.tr",
    "gov.tr",
    "k12.tr",
    "mil.tr",
    "net.tr",
    "org.tr",
    "com.ua",
    "edu.ua",
    "gov.ua",
    "in.ua",
    "kiev.ua",
    "net.ua",
    "org.ua",
    "com.vn",
    "edu.vn",
    "gov.vn",
    "int.vn",
    "net.vn",
    "org.vn",
    "co.il",
    "org.il",
    "net.il",
    "ac.il",
    "gov.il",
    "muni.il",
    "co.th",
    "in.th",
    "ac.th",
    "go.th",
    "or.th",
    "net.th",
    "com.ng",
    "edu.ng",
    "gov.ng",
    "net.ng",
    "org.ng",
    "co.ke",
    "or.ke",
    "ne.ke",
    "go.ke",
    "ac.ke",
    "com.eg",
    "edu.eg",
    "gov.eg",
    "net.eg",
    "org.eg",
    "com.sa",
    "edu.sa",
    "gov.sa",
    "med.sa",
    "net.sa",
    "org.sa",
    "pub.sa",
    "sch.sa",
    "co.ae",
    "net.ae",
    "org.ae",
    "sch.ae",
    "ac.ae",
    "gov.ae",
    "mil.ae",
    // Major multi-tenant / private public-suffix platforms (prevent cross-tenant cookie tossing)
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "vercel.app",
    "now.sh",
    "netlify.app",
    "netlify.com",
    "herokuapp.com",
    "herokudns.com",
    "fly.dev",
    "onrender.com",
    "railway.app",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "cloudfunctions.net",
    "run.app",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudapp.net",
    "blob.core.windows.net",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "s3-website-us-east-1.amazonaws.com",
    "execute-api.us-east-1.amazonaws.com",
    "amplifyapp.com",
    "fastly.net",
    "fastlylb.net",
    "edgekey.net",
    "akamaized.net",
    "blogspot.com",
    "wordpress.com",
    "tumblr.com",
    "squarespace.com",
    "wixsite.com",
    "glitch.me",
    "replit.app",
    "repl.co",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "eu.org",
    "us.org",
    "uk.com",
    "us.com",
    "eu.com",
    "de.com",
    "jpn.com",
    "dyndns.org",
    "duckdns.org",
    "no-ip.org",
    "hopto.org",
    "zapto.org",
];

/// Full-featured PSL rule engine capable of evaluating both built-in rules and an arbitrary
/// upstream `public_suffix_list.dat` file (supporting exact, `*.` wildcard, and `!` exception rules).
#[derive(Debug, Clone)]
pub struct PublicSuffixMatcher {
    exact: HashSet<String>,
    wildcards: HashSet<String>,
    exceptions: HashSet<String>,
}

impl Default for PublicSuffixMatcher {
    fn default() -> Self {
        let exact = BUILTIN_MULTI_LABEL_SUFFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        Self {
            exact,
            wildcards: HashSet::new(),
            exceptions: HashSet::new(),
        }
    }
}

impl PublicSuffixMatcher {
    /// Parses an upstream Mozilla `public_suffix_list.dat` document into exact, wildcard,
    /// and exception rule sets per <https://publicsuffix.org/list/>.
    #[must_use]
    pub fn from_dat(dat: &str) -> Self {
        let mut exact = HashSet::new();
        let mut wildcards = HashSet::new();
        let mut exceptions = HashSet::new();
        for raw_line in dat.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            let rule = line.split_whitespace().next().unwrap_or("");
            if rule.is_empty() {
                continue;
            }
            let lc = normalize_rule(rule);
            if let Some(exc) = lc.strip_prefix('!') {
                exceptions.insert(exc.to_string());
            } else if let Some(wc) = lc.strip_prefix("*.") {
                wildcards.insert(wc.to_string());
            } else {
                exact.insert(lc);
            }
        }
        Self {
            exact,
            wildcards,
            exceptions,
        }
    }

    /// Computes the registrable domain (eTLD+1) for `raw_host`, returning `None` for IP literals,
    /// invalid/empty hosts, leading-dot inputs, or hosts that are themselves a public suffix.
    #[must_use]
    pub fn registrable_domain(&self, raw_host: &str) -> Option<String> {
        let trimmed = raw_host.trim();
        if trimmed.is_empty() || trimmed.starts_with('.') {
            return None;
        }
        let no_brackets = trimmed.trim_start_matches('[').trim_end_matches(']');
        if no_brackets.parse::<IpAddr>().is_ok() {
            return None;
        }
        let host = no_brackets.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains("..") {
            return None;
        }
        let orig_labels: Vec<String> = host.split('.').map(ToString::to_string).collect();
        let ascii_host = crate::idna_to_ascii(&host).unwrap_or(host);
        let labels: Vec<&str> = ascii_host.split('.').collect();
        if labels.is_empty()
            || labels.len() != orig_labels.len()
            || labels.iter().any(|l| l.is_empty())
        {
            return None;
        }
        if labels.len() == 1 {
            // Single-label hosts (e.g. `com`, `localhost`) have no registrable eTLD+1.
            return None;
        }

        // PSL precedence: exception rules win over longest exact/wildcard match; default rule is `*`.
        let mut suffix_label_count = 1usize; // Implicit `*` rule
        for start in 0..labels.len() {
            let candidate = labels[start..].join(".");
            let cand_len = labels.len() - start;
            if self.exceptions.contains(&candidate) {
                // Exception `!foo.bar` makes `bar` (cand_len - 1) the public suffix.
                suffix_label_count = cand_len.saturating_sub(1);
                break;
            }
            if self.exact.contains(&candidate) && cand_len > suffix_label_count {
                suffix_label_count = cand_len;
            }
            if start > 0 && self.wildcards.contains(&candidate) {
                let wc_len = cand_len + 1;
                if wc_len > suffix_label_count {
                    suffix_label_count = wc_len;
                }
            }
        }

        if labels.len() <= suffix_label_count {
            return None;
        }
        let reg_start = labels.len() - (suffix_label_count + 1);
        Some(orig_labels[reg_start..].join("."))
    }

    /// Returns `true` when `host` is itself a public suffix (e.g., `com`, `co.uk`, `github.io`).
    #[must_use]
    pub fn is_public_suffix(&self, raw_host: &str) -> bool {
        let host = raw_host
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return false;
        }
        if !host.contains('.') {
            // `localhost` is handled as host-only; any bare TLD like `com` or `org` is a public suffix.
            return host != "localhost";
        }
        self.registrable_domain(&host).is_none()
    }
}

fn normalize_rule(rule: &str) -> String {
    let lc = rule.to_ascii_lowercase();
    if let Some(rest) = lc.strip_prefix('!') {
        format!(
            "!{}",
            crate::idna_to_ascii(rest).unwrap_or_else(|_| rest.to_string())
        )
    } else if let Some(rest) = lc.strip_prefix("*.") {
        format!(
            "*.{}",
            crate::idna_to_ascii(rest).unwrap_or_else(|_| rest.to_string())
        )
    } else {
        crate::idna_to_ascii(&lc).unwrap_or(lc)
    }
}

/// Fast global default PSL check (zero allocation on built-in table lookup).
#[must_use]
pub fn is_public_suffix(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h == "localhost" {
        return false;
    }
    let no_brackets = h.trim_start_matches('[').trim_end_matches(']');
    if no_brackets.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !h.contains('.') {
        return true;
    }
    BUILTIN_MULTI_LABEL_SUFFIXES.contains(&h.as_str())
}

/// Computes the registrable domain (eTLD+1) using the built-in suffix table.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    // Check 3-label and 2-label suffixes first.
    for suf_len in (2..=3).rev() {
        if labels.len() >= suf_len {
            let suffix = labels[labels.len() - suf_len..].join(".");
            if BUILTIN_MULTI_LABEL_SUFFIXES.contains(&suffix.as_str()) {
                if labels.len() == suf_len {
                    return None;
                }
                return Some(labels[labels.len() - suf_len - 1..].join("."));
            }
        }
    }
    Some(labels[labels.len() - 2..].join("."))
}

/// Schemeful same-site check per WHATWG HTML & RFC 6265bis §5.2:
/// two URLs are same-site iff their schemes match AND either their hosts are equal (for IP/localhost)
/// or their registrable domains (eTLD+1) are equal.
#[must_use]
pub fn is_schemeful_same_site(scheme_a: &str, host_a: &str, scheme_b: &str, host_b: &str) -> bool {
    if !scheme_a.eq_ignore_ascii_case(scheme_b) {
        return false;
    }
    let ha = host_a
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let hb = host_b
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if ha.is_empty() || hb.is_empty() {
        return false;
    }
    if ha == hb {
        return true;
    }
    if ha.parse::<IpAddr>().is_ok() || hb.parse::<IpAddr>().is_ok() {
        return false;
    }
    match (registrable_domain(&ha), registrable_domain(&hb)) {
        (Some(ra), Some(rb)) => ra == rb,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tlds_and_multi_label_public_suffixes() {
        assert!(is_public_suffix("com"));
        assert!(is_public_suffix("co.uk"));
        assert!(is_public_suffix("github.io"));
        assert!(is_public_suffix("com.au"));
        assert!(!is_public_suffix("example.com"));
        assert!(!is_public_suffix("app.github.io"));
        assert!(!is_public_suffix("localhost"));
        assert!(!is_public_suffix("127.0.0.1"));
    }

    #[test]
    fn computes_registrable_domain_and_schemeful_same_site() {
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(registrable_domain("co.uk"), None);
        assert!(is_schemeful_same_site(
            "https",
            "api.example.com",
            "https",
            "www.example.com"
        ));
        assert!(!is_schemeful_same_site(
            "http",
            "api.example.com",
            "https",
            "www.example.com"
        ));
        assert!(!is_schemeful_same_site(
            "https",
            "alice.github.io",
            "https",
            "bob.github.io"
        ));
    }

    #[test]
    fn parses_wildcard_and_exception_psl_dat_rules() {
        let dat = "// test\nck\n*.ck\n!www.ck\nco.uk\n";
        let m = PublicSuffixMatcher::from_dat(dat);
        assert_eq!(m.registrable_domain("www.ck").as_deref(), Some("www.ck"));
        assert_eq!(m.registrable_domain("b.ck"), None);
        assert_eq!(m.registrable_domain("a.b.ck").as_deref(), Some("a.b.ck"));
        assert_eq!(
            m.registrable_domain("sub.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
    }
}
