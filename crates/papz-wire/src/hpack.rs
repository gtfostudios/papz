//! Clean-room RFC 7541 HPACK encoder and decoder with canonical Huffman coding and dynamic table.
//! Never indexes `authorization` or `cookie` headers (`0x10` never-indexed literal representation).

use std::collections::VecDeque;
use std::sync::OnceLock;

use crate::WireError;

/// Decoded HPACK header name/value byte pairs.
pub type HeaderList = Vec<(Vec<u8>, Vec<u8>)>;

/// Default RFC 7541 §6.5.2 dynamic table size limit (4096 bytes).
pub const DEFAULT_TABLE_SIZE: usize = 4096;

/// Complete 61-entry RFC 7541 Appendix A static table (1-indexed: entry 1 is index 0).
const STATIC_TABLE: &[(&[u8], &[u8]); 61] = &[
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// RFC 7541 Appendix B canonical Huffman code bit lengths for symbols `0..=255` + EOS (`256`).
const HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

struct HuffNode {
    children: [u16; 2],
    sym: Option<u16>,
}

fn build_canonical_codes() -> [(u32, u8); 257] {
    let mut codes = [(0u32, 0u8); 257];
    let mut code = 0u32;
    for len in 1u8..=30u8 {
        for sym in 0..257 {
            if HUFFMAN_LENGTHS[sym] == len {
                codes[sym] = (code, len);
                code = code.wrapping_add(1);
            }
        }
        code <<= 1;
    }
    codes
}

fn build_huffman_trie() -> Vec<HuffNode> {
    let codes = build_canonical_codes();
    let mut nodes = vec![HuffNode {
        children: [0, 0],
        sym: None,
    }];
    for (sym, &(code, len)) in codes.iter().enumerate() {
        let mut cur = 0usize;
        for bit_idx in (0..len).rev() {
            let bit = ((code >> bit_idx) & 1) as usize;
            let next = nodes[cur].children[bit];
            if next == 0 {
                let id = u16::try_from(nodes.len()).unwrap_or(0);
                nodes.push(HuffNode {
                    children: [0, 0],
                    sym: None,
                });
                nodes[cur].children[bit] = id;
                cur = usize::from(id);
            } else {
                cur = usize::from(next);
            }
        }
        nodes[cur].sym = u16::try_from(sym).ok();
    }
    nodes
}

static HUFF_TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();

/// Encodes an integer with an `n`-bit prefix (`1..=8`) per RFC 7541 §5.1.
pub fn encode_int(out: &mut Vec<u8>, mut value: u64, prefix_bits: u8, prefix_mask: u8) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an integer with an `n`-bit prefix (`1..=8`) per RFC 7541 §5.1.
///
/// # Errors
/// Returns [`WireError::Protocol`] on truncated input or integer overflow.
pub fn decode_int(data: &[u8], prefix_bits: u8) -> Result<(u64, usize), WireError> {
    if data.is_empty() {
        return Err(WireError::Protocol("HPACK truncated integer".into()));
    }
    let max_prefix = (1u64 << prefix_bits) - 1;
    let mut val = u64::from(data[0]) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut m = 0u32;
    let mut pos = 1usize;
    loop {
        if pos >= data.len() {
            return Err(WireError::Protocol("HPACK truncated varint".into()));
        }
        let b = data[pos];
        pos += 1;
        if m >= 63 {
            return Err(WireError::Protocol("HPACK integer overflow".into()));
        }
        let shifted = u64::from(b & 0x7f)
            .checked_shl(m)
            .ok_or_else(|| WireError::Protocol("HPACK integer shift overflow".into()))?;
        val = val
            .checked_add(shifted)
            .ok_or_else(|| WireError::Protocol("HPACK integer add overflow".into()))?;
        m += 7;
        if b & 0x80 == 0 {
            return Ok((val, pos));
        }
    }
}

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte slice.
///
/// # Errors
/// Returns [`WireError::Protocol`] on EOS symbol inside data or invalid padding.
pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, WireError> {
    let trie = HUFF_TRIE.get_or_init(build_huffman_trie);
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut cur = 0usize;
    let mut bits_since_sym = 0usize;
    let mut all_ones = true;

    for &byte in data {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            if bit == 0 {
                all_ones = false;
            }
            bits_since_sym += 1;
            let next = trie[cur].children[usize::from(bit)];
            if next == 0 {
                return Err(WireError::Protocol("HPACK invalid Huffman sequence".into()));
            }
            cur = usize::from(next);
            if let Some(sym) = trie[cur].sym {
                if sym == 256 {
                    return Err(WireError::Protocol("HPACK EOS symbol in string".into()));
                }
                out.push(sym as u8);
                cur = 0;
                bits_since_sym = 0;
                all_ones = true;
            }
        }
    }

    if bits_since_sym > 7 || (bits_since_sym > 0 && !all_ones) {
        return Err(WireError::Protocol("HPACK invalid Huffman padding".into()));
    }
    Ok(out)
}

pub fn encode_string_raw(out: &mut Vec<u8>, s: &[u8]) {
    encode_int(out, s.len() as u64, 7, 0x00);
    out.extend_from_slice(s);
}

fn decode_string(data: &[u8]) -> Result<(Vec<u8>, usize), WireError> {
    if data.is_empty() {
        return Err(WireError::Protocol("HPACK truncated string".into()));
    }
    let huffman = (data[0] & 0x80) != 0;
    let (len, hdr_len) = decode_int(data, 7)?;
    let len_usize =
        usize::try_from(len).map_err(|_| WireError::Protocol("HPACK string too large".into()))?;
    let end = hdr_len
        .checked_add(len_usize)
        .ok_or_else(|| WireError::Protocol("HPACK string length overflow".into()))?;
    if end > data.len() {
        return Err(WireError::Protocol("HPACK string past buffer end".into()));
    }
    let slice = &data[hdr_len..end];
    let val = if huffman {
        huffman_decode(slice)?
    } else {
        slice.to_vec()
    };
    Ok((val, end))
}

/// Stateful RFC 7541 HPACK decoder maintaining the connection dynamic table.
#[derive(Debug, Clone)]
pub struct Decoder {
    dynamic: VecDeque<(Vec<u8>, Vec<u8>)>,
    dynamic_size: usize,
    max_size: usize,
    protocol_max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(DEFAULT_TABLE_SIZE)
    }
}

impl Decoder {
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_size,
            protocol_max_size: max_size,
        }
    }

    fn lookup(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), WireError> {
        if index == 0 {
            return Err(WireError::Protocol("HPACK index 0 is invalid".into()));
        }
        if index <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[index - 1];
            return Ok((k.to_vec(), v.to_vec()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .cloned()
            .ok_or_else(|| WireError::Protocol(format!("HPACK dynamic index {index} out of range")))
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_size {
            self.dynamic.clear();
            self.dynamic_size = 0;
            return;
        }
        self.dynamic.push_front((name, value));
        self.dynamic_size += entry_size;
        self.evict();
    }

    pub fn set_max_table_size(&mut self, max_size: usize) {
        self.protocol_max_size = max_size;
        self.max_size = self.max_size.min(max_size);
        self.evict();
    }

    fn evict(&mut self) {
        while self.dynamic_size > self.max_size {
            if let Some((n, v)) = self.dynamic.pop_back() {
                self.dynamic_size -= n.len() + v.len() + 32;
            } else {
                self.dynamic_size = 0;
                break;
            }
        }
    }

    /// Decodes a complete HPACK header block into `(name, value)` byte pairs.
    ///
    /// # Errors
    /// Returns [`WireError::Protocol`] on malformed representations or invalid table updates.
    pub fn decode_block(&mut self, block: &[u8]) -> Result<HeaderList, WireError> {
        const MAX_DECODED_HEADER_BYTES: usize = 64 * 1024;
        let mut pos = 0usize;
        let mut decoded_bytes = 0usize;
        let mut headers = Vec::new();
        let mut saw_non_size_update = false;

        while pos < block.len() {
            let b = block[pos];
            let pair = if b & 0x80 != 0 {
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 7)?;
                pos += n;
                let idx = usize::try_from(idx)
                    .map_err(|_| WireError::Protocol("HPACK index overflow".into()))?;
                Some(self.lookup(idx)?)
            } else if b & 0x40 != 0 {
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 6)?;
                pos += n;
                let name = if idx == 0 {
                    let (s, sn) = decode_string(&block[pos..])?;
                    pos += sn;
                    s
                } else {
                    let idx = usize::try_from(idx)
                        .map_err(|_| WireError::Protocol("HPACK index overflow".into()))?;
                    self.lookup(idx)?.0
                };
                let (val, vn) = decode_string(&block[pos..])?;
                pos += vn;
                self.insert(name.clone(), val.clone());
                Some((name, val))
            } else if b & 0x20 != 0 {
                if saw_non_size_update {
                    return Err(WireError::Protocol(
                        "HPACK dynamic table size update after header".into(),
                    ));
                }
                let (new_size, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                let sz = usize::try_from(new_size)
                    .map_err(|_| WireError::Protocol("HPACK table size overflow".into()))?;
                if sz > self.protocol_max_size {
                    return Err(WireError::Protocol(
                        "HPACK table size exceeds SETTINGS limit".into(),
                    ));
                }
                self.max_size = sz;
                self.evict();
                None
            } else {
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 4)?;
                pos += n;
                let name = if idx == 0 {
                    let (s, sn) = decode_string(&block[pos..])?;
                    pos += sn;
                    s
                } else {
                    let idx = usize::try_from(idx)
                        .map_err(|_| WireError::Protocol("HPACK index overflow".into()))?;
                    self.lookup(idx)?.0
                };
                let (val, vn) = decode_string(&block[pos..])?;
                pos += vn;
                Some((name, val))
            };
            if let Some((k, v)) = pair {
                decoded_bytes = decoded_bytes
                    .saturating_add(k.len())
                    .saturating_add(v.len())
                    .saturating_add(32);
                if decoded_bytes > MAX_DECODED_HEADER_BYTES {
                    return Err(WireError::Protocol(
                        "decoded HPACK header list exceeds 64 KiB cap".into(),
                    ));
                }
                headers.push((k, v));
            }
        }
        Ok(headers)
    }
}

/// Encodes request headers into an HPACK block using static table hits and
/// never-indexed (`0x10`) literals for `authorization` and `cookie`.
pub fn encode_request_headers(out: &mut Vec<u8>, headers: &[(&str, &str)]) {
    out.clear();
    for &(name, value) in headers {
        let low = name.to_ascii_lowercase();
        let nb = low.as_bytes();
        let vb = value.as_bytes();

        if matches!(
            low.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }

        let sensitive = matches!(low.as_str(), "authorization" | "cookie");
        if !sensitive {
            if let Some(pos) = STATIC_TABLE.iter().position(|&(k, v)| k == nb && v == vb) {
                encode_int(out, (pos + 1) as u64, 7, 0x80);
                continue;
            }
        }

        let prefix_mask = if sensitive { 0x10 } else { 0x00 };
        if let Some(pos) = STATIC_TABLE.iter().position(|&(k, _)| k == nb) {
            encode_int(out, (pos + 1) as u64, 4, prefix_mask);
        } else {
            out.push(prefix_mask);
            encode_string_raw(out, nb);
        }
        encode_string_raw(out, vb);
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_int, encode_int, encode_request_headers, Decoder, HUFFMAN_LENGTHS};

    fn from_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap_or(0))
            .collect()
    }

    #[test]
    fn huffman_lengths_satisfy_kraft_equality_and_rfc7541_vectors() {
        let sum: u64 = HUFFMAN_LENGTHS.iter().map(|&l| 1u64 << (30 - l)).sum();
        assert_eq!(sum, 1u64 << 30);

        let mut buf = Vec::new();
        encode_int(&mut buf, 1337, 5, 0);
        assert_eq!(buf, [0x1f, 0x9a, 0x0a]);
        assert_eq!(decode_int(&buf, 5).expect("int"), (1337, 3));

        let mut dec = Decoder::default();
        let h1 = dec
            .decode_block(&from_hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
            .expect("c4.1");
        assert_eq!(h1[3], (b":authority".to_vec(), b"www.example.com".to_vec()));

        let h2 = dec
            .decode_block(&from_hex("8286 84be 5886 a8eb 1064 9cbf"))
            .expect("c4.2");
        assert_eq!(h2[4], (b"cache-control".to_vec(), b"no-cache".to_vec()));

        let mut encoded = Vec::new();
        encode_request_headers(
            &mut encoded,
            &[
                (":method", "GET"),
                ("cookie", "sid=secret"),
                ("connection", "close"),
            ],
        );
        assert_eq!(encoded[0], 0x82);
        assert_eq!(encoded[1] & 0xf0, 0x10);
    }
}
