//! Zero-dependency math, hashing, Bloom filter, and domain-filter primitives for `papz`.
//! Enforces `#![forbid(unsafe_code)]` with SWAR 64-bit mixing on hot lookup paths.

#![forbid(unsafe_code)]

use std::collections::HashSet;

/// Fast deterministic 64-bit byte slice mixer (SplitMix64-finalized FNV/SWAR fold).
/// Used for non-cryptographic hash tables, CSS ancestor Bloom filters, and DNS cache sharding.
#[must_use]
pub fn fast_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 =
        0x9e37_79b9_7f4a_7c15 ^ (bytes.len() as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_le_bytes(chunk);
        h ^= word.wrapping_mul(0x94d0_49bb_1331_11eb);
        h = h.rotate_left(27).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h ^= u64::from_le_bytes(tail);
        h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    }
    splitmix64_mix(h)
}

/// Case-insensitive ASCII 64-bit hash without heap allocation.
#[must_use]
pub fn fast_hash_ascii_ci(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        let lower = b.to_ascii_lowercase();
        h ^= u64::from(lower);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    splitmix64_mix(h)
}

#[inline]
const fn splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Stack-allocated 128-bit two-probe ancestor Bloom filter (Stylo cascade pattern).
/// Rejects non-matching CSS descendant selectors (`div .foo span`) in 1 register compare
/// without walking parent DOM links. Zero false negatives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AncestorBloom {
    lo: u64,
    hi: u64,
}

impl AncestorBloom {
    #[must_use]
    pub const fn new() -> Self {
        Self { lo: 0, hi: 0 }
    }

    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let b0 = hash & 127;
        let b1 = (hash >> 16) & 127;
        self.set_bit(b0);
        self.set_bit(b1);
    }

    #[inline]
    #[must_use]
    pub const fn might_contain_hash(self, hash: u64) -> bool {
        let b0 = hash & 127;
        let b1 = (hash >> 16) & 127;
        self.test_bit(b0) && self.test_bit(b1)
    }

    #[inline]
    fn set_bit(&mut self, bit: u64) {
        if bit < 64 {
            self.lo |= 1u64 << bit;
        } else {
            self.hi |= 1u64 << (bit - 64);
        }
    }

    #[inline]
    const fn test_bit(self, bit: u64) -> bool {
        if bit < 64 {
            (self.lo & (1u64 << bit)) != 0
        } else {
            (self.hi & (1u64 << (bit - 64))) != 0
        }
    }
}

/// Fast suffix-aware domain filter for dropping known ad, telemetry, and cryptomining hosts
/// before DNS resolution when `[builtin] block_ads_and_trackers = true`.
#[derive(Debug, Clone)]
pub struct DomainBlockFilter {
    blocked_hashes: HashSet<u64>,
    exact_domains: HashSet<String>,
}

const DEFAULT_BLOCKED_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adnxs.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com",
    "hotjar.com",
    "coinhive.com",
];

impl Default for DomainBlockFilter {
    fn default() -> Self {
        Self::with_domains(DEFAULT_BLOCKED_DOMAINS.iter().copied())
    }
}

impl DomainBlockFilter {
    #[must_use]
    pub fn with_domains<'a>(domains: impl IntoIterator<Item = &'a str>) -> Self {
        let mut blocked_hashes = HashSet::new();
        let mut exact_domains = HashSet::new();
        for raw in domains {
            let norm = raw.trim().trim_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                blocked_hashes.insert(fast_hash_ascii_ci(norm.as_bytes()));
                exact_domains.insert(norm);
            }
        }
        Self {
            blocked_hashes,
            exact_domains,
        }
    }

    /// Returns true if `host` or any parent registrable suffix matches the blocklist.
    #[must_use]
    pub fn is_blocked(&self, host: &str) -> bool {
        let mut cursor = host.trim().trim_matches('.');
        while !cursor.is_empty() {
            let h = fast_hash_ascii_ci(cursor.as_bytes());
            if self.blocked_hashes.contains(&h)
                && self.exact_domains.contains(&cursor.to_ascii_lowercase())
            {
                return true;
            }
            match cursor.find('.') {
                Some(idx) => cursor = &cursor[idx + 1..],
                None => break,
            }
        }
        false
    }
}

/// Welford single-pass streaming mean/min/max accumulator (`O(1)` memory).
#[derive(Debug, Clone, Copy)]
pub struct OnlineStats {
    count: u64,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl Default for OnlineStats {
    fn default() -> Self {
        Self::new()
    }
}

impl OnlineStats {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    pub fn record(&mut self, x: f64) {
        if !x.is_finite() {
            return;
        }
        self.count += 1;
        if x < self.min {
            self.min = x;
        }
        if x > self.max {
            self.max = x;
        }
        let delta = x - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count
    }

    #[must_use]
    pub const fn mean(&self) -> f64 {
        self.mean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_bloom_has_zero_false_negatives() {
        let mut bloom = AncestorBloom::new();
        let h_main = fast_hash_ascii_ci(b"main");
        let h_card = fast_hash_ascii_ci(b"class:card");
        bloom.insert_hash(h_main);
        bloom.insert_hash(h_card);
        assert!(bloom.might_contain_hash(h_main));
        assert!(bloom.might_contain_hash(h_card));
    }

    #[test]
    fn domain_block_filter_matches_subdomains_only_on_label_boundaries() {
        let f = DomainBlockFilter::default();
        assert!(f.is_blocked("doubleclick.net"));
        assert!(f.is_blocked("stats.g.doubleclick.net"));
        assert!(!f.is_blocked("notdoubleclick.net"));
        assert!(!f.is_blocked("example.com"));
    }

    #[test]
    fn online_stats_tracks_mean() {
        let mut s = OnlineStats::new();
        s.record(10.0);
        s.record(20.0);
        s.record(30.0);
        assert_eq!(s.count(), 3);
        assert!((s.mean() - 20.0).abs() < 1e-9);
    }
}
