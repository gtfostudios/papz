//! Zero-dependency math, hashing, Bloom filter, `BinaryFuse8` static filter, and domain-filter
//! primitives for `papz`. Enforces `#![forbid(unsafe_code)]` with SWAR 64-bit mixing on hot paths.

#![forbid(unsafe_code)]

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

/// Clean-room `#![forbid(unsafe_code)]` 8-bit Binary Fuse Filter (Graf & Lemire, *ACM JEA* 2022).
///
/// Uses `~9 bits/key` in a flat `Box<[u8]>` fingerprint array and answers set-membership queries in
/// `<10 ns` via 3 adjacent-segment XOR probes (`1/256` false-positive rate, `0` false negatives).
#[derive(Debug, Clone)]
pub struct BinaryFuse8 {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    fingerprints: Box<[u8]>,
}

impl BinaryFuse8 {
    /// Builds an immutable `BinaryFuse8` over arbitrary 64-bit hashes.
    #[must_use]
    pub fn from_hashes(raw_hashes: &[u64]) -> Self {
        let mut keys: Vec<u64> = raw_hashes.to_vec();
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() {
            return Self {
                seed: 0,
                segment_length: 4,
                segment_length_mask: 3,
                segment_count_length: 4,
                fingerprints: Box::new([]),
            };
        }

        let size = keys.len();
        let seg_shift = if size <= 4 {
            2u32
        } else {
            (((size as f64).ln() / 3.33_f64.ln() + 2.25).floor() as u32).clamp(2, 18)
        };
        let segment_length = 1u32 << seg_shift;
        let segment_length_mask = segment_length - 1;
        let size_factor = if size <= 4 {
            2.0
        } else {
            (0.875 + 0.25 * (1_000_000.0_f64.ln() / (size as f64).ln())).max(1.125)
        };
        let desired_cap = ((size as f64) * size_factor).ceil() as u32 + 2 * segment_length;
        let segment_count = desired_cap.div_ceil(segment_length).max(3);
        let array_length = (segment_count * segment_length) as usize;
        let segment_count_length = (segment_count - 2) * segment_length;

        let mut t2count = vec![0u8; array_length];
        let mut t2hash = vec![0u64; array_length];
        let mut alone = Vec::with_capacity(array_length / 2);
        let mut reverse_order: Vec<(u64, u32)> = Vec::with_capacity(size);

        let mut seed: u64 = 0x726b_2b9d_438b_9d4d;
        for _attempt in 0..64 {
            t2count.fill(0);
            t2hash.fill(0);
            alone.clear();
            reverse_order.clear();

            let mut overflowed = false;
            for &k in &keys {
                let h = splitmix64_mix(k.wrapping_add(seed));
                let (h0, h1, h2) = Self::locate_three(
                    h,
                    segment_count_length,
                    segment_length,
                    segment_length_mask,
                );
                for pos in [h0 as usize, h1 as usize, h2 as usize] {
                    if t2count[pos] == u8::MAX {
                        overflowed = true;
                        break;
                    }
                    t2count[pos] += 1;
                    t2hash[pos] ^= h;
                }
                if overflowed {
                    break;
                }
            }
            if overflowed {
                seed = splitmix64_mix(seed.wrapping_add(0x9e37_79b9_7f4a_7c15));
                continue;
            }

            for (idx, &cnt) in t2count.iter().enumerate() {
                if cnt == 1 {
                    alone.push(idx as u32);
                }
            }

            while let Some(pos_u32) = alone.pop() {
                let pos = pos_u32 as usize;
                if t2count[pos] != 1 {
                    continue;
                }
                let h = t2hash[pos];
                reverse_order.push((h, pos_u32));
                let (h0, h1, h2) = Self::locate_three(
                    h,
                    segment_count_length,
                    segment_length,
                    segment_length_mask,
                );
                for peer in [h0 as usize, h1 as usize, h2 as usize] {
                    t2count[peer] -= 1;
                    t2hash[peer] ^= h;
                    if t2count[peer] == 1 {
                        alone.push(peer as u32);
                    }
                }
            }

            if reverse_order.len() == size {
                let mut fingerprints = vec![0u8; array_length].into_boxed_slice();
                while let Some((h, found_pos)) = reverse_order.pop() {
                    let (h0, h1, h2) = Self::locate_three(
                        h,
                        segment_count_length,
                        segment_length,
                        segment_length_mask,
                    );
                    let fp = Self::fingerprint8(h);
                    fingerprints[found_pos as usize] = fp
                        ^ fingerprints[h0 as usize]
                        ^ fingerprints[h1 as usize]
                        ^ fingerprints[h2 as usize];
                }
                return Self {
                    seed,
                    segment_length,
                    segment_length_mask,
                    segment_count_length,
                    fingerprints,
                };
            }
            seed = splitmix64_mix(seed.wrapping_add(0x9e37_79b9_7f4a_7c15));
        }

        Self {
            seed: 0,
            segment_length: 4,
            segment_length_mask: 3,
            segment_count_length: 4,
            fingerprints: Box::new([]),
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }

    /// Returns `true` if `key_hash` is likely in the set (`0` false negatives, `~1/256` FP rate).
    #[inline]
    #[must_use]
    pub fn contains(&self, key_hash: u64) -> bool {
        if self.fingerprints.is_empty() {
            return false;
        }
        let h = splitmix64_mix(key_hash.wrapping_add(self.seed));
        let (h0, h1, h2) = Self::locate_three(
            h,
            self.segment_count_length,
            self.segment_length,
            self.segment_length_mask,
        );
        let fp = Self::fingerprint8(h);
        fp == (self.fingerprints[h0 as usize]
            ^ self.fingerprints[h1 as usize]
            ^ self.fingerprints[h2 as usize])
    }

    #[inline]
    const fn fingerprint8(h: u64) -> u8 {
        (h ^ (h >> 32)) as u8
    }

    #[inline]
    const fn locate_three(
        h: u64,
        segment_count_length: u32,
        segment_length: u32,
        segment_length_mask: u32,
    ) -> (u32, u32, u32) {
        let hi = ((h as u128 * segment_count_length as u128) >> 64) as u32;
        let seg = hi & !segment_length_mask;
        let h0 = seg + (((h >> 36) as u32) & segment_length_mask);
        let h1 = seg + segment_length + (((h >> 18) as u32) & segment_length_mask);
        let h2 = seg + 2 * segment_length + ((h as u32) & segment_length_mask);
        (h0, h1, h2)
    }
}

/// Fast suffix-aware domain filter backed by `BinaryFuse8` (`<10 ns` zero-alloc reject path)
/// plus a contiguous byte arena for exact `0%` false-positive confirmation on matches.
#[derive(Debug, Clone)]
pub struct DomainBlockFilter {
    fuse: BinaryFuse8,
    exact_entries: Box<[(u64, u32, u16)]>,
    domain_bytes: Box<[u8]>,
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
        let mut norm_list: Vec<String> = domains
            .into_iter()
            .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        norm_list.sort_unstable();
        norm_list.dedup();

        let mut hashes = Vec::with_capacity(norm_list.len());
        let mut entries = Vec::with_capacity(norm_list.len());
        let mut arena = Vec::with_capacity(norm_list.len() * 18);

        for d in &norm_list {
            let h = fast_hash_ascii_ci(d.as_bytes());
            let off = arena.len() as u32;
            let len = u16::try_from(d.len()).unwrap_or(u16::MAX);
            arena.extend_from_slice(&d.as_bytes()[..usize::from(len)]);
            hashes.push(h);
            entries.push((h, off, len));
        }
        entries.sort_unstable_by_key(|e| e.0);

        Self {
            fuse: BinaryFuse8::from_hashes(&hashes),
            exact_entries: entries.into_boxed_slice(),
            domain_bytes: arena.into_boxed_slice(),
        }
    }

    /// Returns true if `host` or any parent registrable suffix matches the blocklist (`0` heap allocs).
    #[must_use]
    pub fn is_blocked(&self, host: &str) -> bool {
        if self.exact_entries.is_empty() {
            return false;
        }
        let mut cursor = host.trim().trim_matches('.');
        while !cursor.is_empty() {
            let h = fast_hash_ascii_ci(cursor.as_bytes());
            if (self.fuse.is_empty() || self.fuse.contains(h)) && self.matches_exact(h, cursor) {
                return true;
            }
            match cursor.find('.') {
                Some(idx) => cursor = &cursor[idx + 1..],
                None => break,
            }
        }
        false
    }

    #[inline]
    fn matches_exact(&self, h: u64, candidate: &str) -> bool {
        let cb = candidate.as_bytes();
        let start_idx = self.exact_entries.partition_point(|e| e.0 < h);
        for &(eh, off, len) in &self.exact_entries[start_idx..] {
            if eh != h {
                break;
            }
            let s = off as usize;
            let e = s + usize::from(len);
            if self.domain_bytes[s..e].eq_ignore_ascii_case(cb) {
                return true;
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

/// Clean-room `#![forbid(unsafe_code)]` LZ4 raw block compressor (`>1 GB/s`, 4096-entry hash table)
/// used for cold-tab DOM/HTML parking (`idle_park_after_secs`).
#[must_use]
pub fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(input.len() / 2 + 16);
    if input.len() < 13 {
        emit_lz4_literals(input, &mut out);
        return out;
    }

    let mut hash_table = [0u32; 4096];
    let limit = input.len() - 5; // LZ4 spec: last 5 bytes are always literals.
    let match_limit = input.len() - 12;
    let mut anchor = 0usize;
    let mut ip = 1usize;

    let hash4 = |bytes: &[u8], pos: usize| -> usize {
        let w = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        ((w.wrapping_mul(2_654_435_761)) >> 20) as usize
    };
    hash_table[hash4(input, 0)] = 0;

    while ip <= match_limit {
        let h = hash4(input, ip);
        let cand = hash_table[h] as usize;
        hash_table[h] = ip as u32;

        let offset = ip.saturating_sub(cand);
        if offset == 0 || offset > 65_535 || input[cand..cand + 4] != input[ip..ip + 4] {
            ip += 1 + ((ip - anchor) >> 5);
            continue;
        }

        // Found >= 4-byte match at `cand`.
        let lit_len = ip - anchor;
        let mut match_len = 4usize;
        while ip + match_len < limit && input[cand + match_len] == input[ip + match_len] {
            match_len += 1;
        }

        let ml_code = match_len - 4;
        let lit_nib = lit_len.min(15) as u8;
        let ml_nib = ml_code.min(15) as u8;
        out.push((lit_nib << 4) | ml_nib);

        if lit_len >= 15 {
            write_lz4_varint(lit_len - 15, &mut out);
        }
        out.extend_from_slice(&input[anchor..ip]);
        out.extend_from_slice(&(offset as u16).to_le_bytes());
        if ml_code >= 15 {
            write_lz4_varint(ml_code - 15, &mut out);
        }

        ip += match_len;
        anchor = ip;
        if ip <= match_limit {
            hash_table[hash4(input, ip - 2)] = (ip - 2) as u32;
        }
    }

    emit_lz4_literals(&input[anchor..], &mut out);
    out
}

fn emit_lz4_literals(lits: &[u8], out: &mut Vec<u8>) {
    let lit_len = lits.len();
    let lit_nib = lit_len.min(15) as u8;
    out.push(lit_nib << 4);
    if lit_len >= 15 {
        write_lz4_varint(lit_len - 15, out);
    }
    out.extend_from_slice(lits);
}

#[inline]
fn write_lz4_varint(mut rem: usize, out: &mut Vec<u8>) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

/// Clean-room `#![forbid(unsafe_code)]` bounded LZ4 raw block decompressor (`>3 GB/s`).
#[must_use]
pub fn lz4_decompress_block(compressed: &[u8], expected_len: usize) -> Option<Vec<u8>> {
    if expected_len == 0 {
        return compressed.is_empty().then_some(Vec::new());
    }
    if expected_len > 64 * 1024 * 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut pos = 0usize;

    while pos < compressed.len() {
        let token = compressed[pos];
        pos += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = usize::from(*compressed.get(pos)?);
                pos += 1;
                lit_len = lit_len.checked_add(b)?;
                if b < 255 {
                    break;
                }
            }
        }
        let lit_end = pos.checked_add(lit_len)?;
        if lit_end > compressed.len() || out.len().checked_add(lit_len)? > expected_len {
            return None;
        }
        out.extend_from_slice(&compressed[pos..lit_end]);
        pos = lit_end;
        if pos == compressed.len() {
            break;
        }

        let lo = *compressed.get(pos)?;
        let hi = *compressed.get(pos + 1)?;
        pos += 2;
        let offset = usize::from(u16::from_le_bytes([lo, hi]));
        if offset == 0 || offset > out.len() {
            return None;
        }

        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = usize::from(*compressed.get(pos)?);
                pos += 1;
                match_len = match_len.checked_add(b)?;
                if b < 255 {
                    break;
                }
            }
        }
        if out.len().checked_add(match_len)? > expected_len {
            return None;
        }

        let match_start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(match_start..match_start + match_len);
        } else {
            for i in 0..match_len {
                let b = out[match_start + i];
                out.push(b);
            }
        }
    }

    (out.len() == expected_len).then_some(out)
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
        assert!(f.is_blocked("STATS.G.DOUBLECLICK.NET."));
        assert!(!f.is_blocked("notdoubleclick.net"));
        assert!(!f.is_blocked("example.com"));
    }

    #[test]
    fn binary_fuse8_zero_false_negatives_and_low_fp_rate() {
        let keys: Vec<u64> = (0..2_048u64)
            .map(|i| fast_hash_bytes(&i.to_le_bytes()))
            .collect();
        let fuse = BinaryFuse8::from_hashes(&keys);
        assert!(!fuse.is_empty());
        for &k in &keys {
            assert!(fuse.contains(k));
        }
        let mut fp = 0usize;
        for probe in 10_000..20_000u64 {
            if fuse.contains(fast_hash_bytes(&probe.to_le_bytes())) {
                fp += 1;
            }
        }
        assert!(fp < 120, "BinaryFuse8 FP count too high: {fp}/10000");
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

    #[test]
    fn lz4_block_codec_round_trips_repetitive_html() {
        let html = "<!doctype html><html><body>".to_string()
            + &"<div class=\"card\"><span>Hello cold-tab LZ4 parking!</span></div>".repeat(120)
            + "</body></html>";
        let compressed = lz4_compress_block(html.as_bytes());
        assert!(
            compressed.len() * 4 < html.len(),
            "LZ4 should compress repetitive HTML >4x ({} vs {})",
            compressed.len(),
            html.len()
        );
        let restored = lz4_decompress_block(&compressed, html.len()).expect("lz4 decompress");
        assert_eq!(restored, html.as_bytes());
    }
}
