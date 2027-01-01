//! Clean-room `#![forbid(unsafe_code)]` WOFF 1.0 (`wOFF`, RFC 1950 zlib) and WOFF 2.0
//! (`wOF2`, RFC 7932 Brotli + transformed `glyf`/`loca`/`hmtx`) webfont unpacker.
//!
//! Reconstructs standard SFNT (`0x00010000` / `true` / `OTTO`) font bytes with strict
//! input-size, expansion-ratio, and decompressed-size ceilings against font bombs.

#![forbid(unsafe_code)]

use bytes::BytesMut;
use sqwsh::http::{HttpDecodeLimits, HttpDecoder, HttpEncoding};
use std::fmt;

const SFNT_TRUETYPE_1: u32 = 0x0001_0000;
const SFNT_TRUETYPE_MAC: u32 = 0x7472_7565; // `true`
const SFNT_OTTO: u32 = 0x4F54_544F; // `OTTO`
const WOFF1_SIGNATURE: u32 = 0x774F_4646; // `wOFF`
const WOFF2_SIGNATURE: u32 = 0x774F_4632; // `wOF2`

const MAX_RECONSTRUCTED_GLYPHS: usize = 65_535;
const MAX_GLYPH_CONTOURS: usize = 1024;
const MAX_GLYPH_POINTS: usize = 8_192;

// TrueType composite flags used to measure raw composite records in WOFF2 `compositeStream`.
const ARG_1_AND_2_ARE_WORDS: u16 = 0x0001;
const WE_HAVE_A_SCALE: u16 = 0x0008;
const MORE_COMPONENTS: u16 = 0x0020;
const WE_HAVE_AN_X_AND_Y_SCALE: u16 = 0x0040;
const WE_HAVE_A_TWO_BY_TWO: u16 = 0x0080;
const WE_HAVE_INSTRUCTIONS: u16 = 0x0100;

/// W3C WOFF 2.0 Section 5 Table of 63 Known Table Tags (`flags & 0x3F`).
const WOFF2_KNOWN_TAGS: [&[u8; 4]; 63] = [
    b"cmap", b"head", b"hhea", b"hmtx", b"maxp", b"name", b"OS/2", b"post", b"cvt ", b"fpgm",
    b"glyf", b"loca", b"prep", b"CFF ", b"VORG", b"EBDT", b"EBLC", b"gasp", b"hdmx", b"kern",
    b"LTSH", b"PCLT", b"VDMX", b"vhea", b"vmtx", b"BASE", b"GDEF", b"GPOS", b"GSUB", b"EBSC",
    b"JSTF", b"MATH", b"CBDT", b"CBLC", b"COLR", b"CPAL", b"SVG ", b"sbix", b"acnt", b"avar",
    b"bdat", b"bloc", b"bsln", b"cvar", b"fdsc", b"feat", b"fmtx", b"fvar", b"gvar", b"hsty",
    b"just", b"lcar", b"mort", b"morx", b"opbd", b"prop", b"trak", b"Zapf", b"Silf", b"Glat",
    b"Gloc", b"Feat", b"Sill",
];

/// Security ceilings enforced during WOFF1 / WOFF2 decompression and SFNT reconstruction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WoffLimits {
    /// Maximum compressed container input bytes (default: 16 MiB).
    pub max_input_bytes: usize,
    /// Maximum reconstructed SFNT and total decompressed bytes (default: 32 MiB).
    pub max_unpacked_bytes: usize,
    /// Maximum SFNT table count (default: 128).
    pub max_tables: u16,
    /// Maximum decompression expansion ratio enforced by `sqwsh` (default: 100.0).
    pub max_ratio: f64,
    /// Grace bytes before `max_ratio` activates on tiny tables (default: 64 KiB).
    pub ratio_grace_bytes: u64,
}

impl Default for WoffLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_unpacked_bytes: 32 * 1024 * 1024,
            max_tables: 128,
            max_ratio: 100.0,
            ratio_grace_bytes: 64 * 1024,
        }
    }
}

/// Errors produced when unpacking WOFF1 (`wOFF`) or WOFF2 (`wOF2`) webfont containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WoffError {
    EmptyInput,
    InputTooLarge { bytes: usize, max_bytes: usize },
    UnsupportedSignature,
    MalformedHeader(&'static str),
    MalformedDirectory(&'static str),
    SizeLimitExceeded { requested: usize, max_bytes: usize },
    DecompressFailed(String),
    TableSizeMismatch { expected: usize, actual: usize },
    UnsupportedTransform(&'static str),
    MalformedGlyfTransform(&'static str),
    MalformedHmtxTransform(&'static str),
}

impl fmt::Display for WoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "empty font container"),
            Self::InputTooLarge { bytes, max_bytes } => {
                write!(f, "font container ({bytes} bytes) exceeds cap ({max_bytes} bytes)")
            }
            Self::UnsupportedSignature => write!(f, "unsupported font container signature"),
            Self::MalformedHeader(msg) => write!(f, "malformed WOFF header: {msg}"),
            Self::MalformedDirectory(msg) => write!(f, "malformed WOFF table directory: {msg}"),
            Self::SizeLimitExceeded {
                requested,
                max_bytes,
            } => write!(
                f,
                "unpacked font size ({requested} bytes) exceeds safety cap ({max_bytes} bytes)"
            ),
            Self::DecompressFailed(msg) => write!(f, "WOFF stream decompression failed: {msg}"),
            Self::TableSizeMismatch { expected, actual } => {
                write!(f, "WOFF table decompressed size mismatch: expected {expected}, got {actual}")
            }
            Self::UnsupportedTransform(msg) => write!(f, "unsupported WOFF2 transform: {msg}"),
            Self::MalformedGlyfTransform(msg) => {
                write!(f, "malformed WOFF2 glyf/loca transform: {msg}")
            }
            Self::MalformedHmtxTransform(msg) => {
                write!(f, "malformed WOFF2 hmtx transform: {msg}")
            }
        }
    }
}

impl std::error::Error for WoffError {}

/// Returns `true` if `data` starts with the WOFF 1.0 `wOFF` magic signature.
#[must_use]
pub fn is_woff1(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == b"wOFF"
}

/// Returns `true` if `data` starts with the WOFF 2.0 `wOF2` magic signature.
#[must_use]
pub fn is_woff2(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == b"wOF2"
}

/// Returns `true` if `data` starts with a standard single-font SFNT signature
/// (`0x00010000`, `true`, or `OTTO`).
#[must_use]
pub fn is_sfnt(data: &[u8]) -> bool {
    read_u32_be(data, 0).is_some_and(is_supported_sfnt_flavor)
}

#[inline]
fn is_supported_sfnt_flavor(flavor: u32) -> bool {
    matches!(flavor, SFNT_TRUETYPE_1 | SFNT_TRUETYPE_MAC | SFNT_OTTO)
}

/// Unpacks a WOFF 1.0 (`wOFF`) or WOFF 2.0 (`wOF2`) webfont container into standard SFNT bytes.
///
/// # Errors
/// Returns [`WoffError`] on malformed headers/tables, decompression failure, or exceeded caps.
pub fn unpack_woff_to_sfnt(data: &[u8], limits: WoffLimits) -> Result<Vec<u8>, WoffError> {
    if data.is_empty() {
        return Err(WoffError::EmptyInput);
    }
    if data.len() > limits.max_input_bytes {
        return Err(WoffError::InputTooLarge {
            bytes: data.len(),
            max_bytes: limits.max_input_bytes,
        });
    }
    if is_woff1(data) {
        unpack_woff1(data, limits)
    } else if is_woff2(data) {
        unpack_woff2(data, limits)
    } else {
        Err(WoffError::UnsupportedSignature)
    }
}

/// Accepts raw SFNT (`.ttf` / `.otf`), WOFF 1.0 (`.woff`), or WOFF 2.0 (`.woff2`) bytes and
/// returns standard SFNT bytes ready for `TrueTypeFont` or `SfntFontMetrics`.
///
/// # Errors
/// Returns [`WoffError`] on unknown signatures, malformed WOFF containers, or bomb limit trips.
pub fn unpack_font_to_sfnt(data: &[u8], limits: WoffLimits) -> Result<Vec<u8>, WoffError> {
    if data.is_empty() {
        return Err(WoffError::EmptyInput);
    }
    if data.len() > limits.max_input_bytes {
        return Err(WoffError::InputTooLarge {
            bytes: data.len(),
            max_bytes: limits.max_input_bytes,
        });
    }
    if is_woff1(data) {
        unpack_woff1(data, limits)
    } else if is_woff2(data) {
        unpack_woff2(data, limits)
    } else if is_sfnt(data) {
        if data.len() > limits.max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: data.len(),
                max_bytes: limits.max_unpacked_bytes,
            });
        }
        Ok(data.to_vec())
    } else {
        Err(WoffError::UnsupportedSignature)
    }
}

/// Unpacks a WOFF 1.0 (`wOFF`) container into standard SFNT bytes.
///
/// # Errors
/// Returns [`WoffError`] if the header, directory, zlib streams, or unpacked sizes are invalid.
pub fn unpack_woff1(data: &[u8], limits: WoffLimits) -> Result<Vec<u8>, WoffError> {
    // 1. Validate 44-byte WOFF 1.0 header.
    if data.len() < 44 {
        return Err(WoffError::MalformedHeader("truncated WOFF1 header"));
    }
    if data.len() > limits.max_input_bytes {
        return Err(WoffError::InputTooLarge {
            bytes: data.len(),
            max_bytes: limits.max_input_bytes,
        });
    }
    let sig = read_u32_be(data, 0).ok_or(WoffError::MalformedHeader("missing signature"))?;
    if sig != WOFF1_SIGNATURE {
        return Err(WoffError::UnsupportedSignature);
    }
    let flavor = read_u32_be(data, 4).ok_or(WoffError::MalformedHeader("missing flavor"))?;
    if !is_supported_sfnt_flavor(flavor) {
        return Err(WoffError::MalformedHeader("unsupported SFNT flavor"));
    }
    let length = read_u32_be(data, 8).ok_or(WoffError::MalformedHeader("missing length"))? as usize;
    if length < 44 || length > data.len() {
        return Err(WoffError::MalformedHeader("invalid WOFF1 length"));
    }
    let num_tables = read_u16_be(data, 12).ok_or(WoffError::MalformedHeader("missing numTables"))?;
    if num_tables == 0 || num_tables > limits.max_tables.min(4095) {
        return Err(WoffError::MalformedHeader("invalid WOFF1 numTables"));
    }
    let reserved = read_u16_be(data, 14).ok_or(WoffError::MalformedHeader("missing reserved"))?;
    if reserved != 0 {
        return Err(WoffError::MalformedHeader("non-zero WOFF1 reserved field"));
    }
    let total_sfnt_size =
        read_u32_be(data, 16).ok_or(WoffError::MalformedHeader("missing totalSfntSize"))? as usize;
    if total_sfnt_size > limits.max_unpacked_bytes {
        return Err(WoffError::SizeLimitExceeded {
            requested: total_sfnt_size,
            max_bytes: limits.max_unpacked_bytes,
        });
    }

    // 2. Parse 20-byte table directory entries and verify cumulative decompressed size cap.
    let dir_end = 44usize
        .checked_add(usize::from(num_tables) * 20)
        .ok_or(WoffError::MalformedDirectory("directory size overflow"))?;
    if dir_end > length {
        return Err(WoffError::MalformedDirectory("truncated WOFF1 table directory"));
    }

    let mut running_sfnt = 12usize
        .checked_add(usize::from(num_tables) * 16)
        .ok_or(WoffError::MalformedDirectory("SFNT header overflow"))?;
    let mut tables: Vec<([u8; 4], Vec<u8>)> = Vec::with_capacity(usize::from(num_tables));

    for i in 0..usize::from(num_tables) {
        let rec = 44 + i * 20;
        let tag: [u8; 4] = data[rec..rec + 4]
            .try_into()
            .map_err(|_| WoffError::MalformedDirectory("invalid tag"))?;
        let offset = read_u32_be(data, rec + 4).unwrap_or(0) as usize;
        let comp_len = read_u32_be(data, rec + 8).unwrap_or(0) as usize;
        let orig_len = read_u32_be(data, rec + 12).unwrap_or(0) as usize;

        if comp_len > orig_len {
            return Err(WoffError::MalformedDirectory("compLength > origLength"));
        }
        let end = offset
            .checked_add(comp_len)
            .ok_or(WoffError::MalformedDirectory("table offset overflow"))?;
        if offset < dir_end || end > length {
            return Err(WoffError::MalformedDirectory("table slice out of bounds"));
        }

        let padded_orig = align4(orig_len).ok_or(WoffError::SizeLimitExceeded {
            requested: orig_len,
            max_bytes: limits.max_unpacked_bytes,
        })?;
        running_sfnt = running_sfnt
            .checked_add(padded_orig)
            .ok_or(WoffError::SizeLimitExceeded {
                requested: usize::MAX,
                max_bytes: limits.max_unpacked_bytes,
            })?;
        if running_sfnt > limits.max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: running_sfnt,
                max_bytes: limits.max_unpacked_bytes,
            });
        }

        // 3. Copy uncompressed table or inflate RFC 1950 zlib stream under exact output cap.
        let src = &data[offset..end];
        let table_bytes = if comp_len == orig_len {
            src.to_vec()
        } else {
            let decoded = decompress_bounded(src, HttpEncoding::Deflate, orig_len, limits)?;
            if decoded.len() != orig_len {
                return Err(WoffError::TableSizeMismatch {
                    expected: orig_len,
                    actual: decoded.len(),
                });
            }
            decoded
        };
        tables.push((tag, table_bytes));
    }

    assemble_sfnt(flavor, tables, limits.max_unpacked_bytes)
}

#[derive(Debug, Clone)]
struct Woff2TableEntry {
    tag: [u8; 4],
    transform_version: u8,
    is_transformed: bool,
    stream_length: usize,
}

struct ReconstructedGlyfLoca {
    glyf: Vec<u8>,
    loca: Vec<u8>,
    xmins: Vec<i16>,
    index_format: u16,
}

/// Unpacks a WOFF 2.0 (`wOF2`) container into standard SFNT bytes.
///
/// Supports both `OTTO` (`CFF `) and TrueType (`glyf`/`loca`, transformed or null-transformed,
/// plus optional transformed `hmtx`).
///
/// # Errors
/// Returns [`WoffError`] on malformed headers/directory, Brotli decode failures, invalid
/// transformed streams, or exceeded bomb safety caps.
pub fn unpack_woff2(data: &[u8], limits: WoffLimits) -> Result<Vec<u8>, WoffError> {
    // 1. Validate 48-byte WOFF 2.0 header.
    if data.len() < 48 {
        return Err(WoffError::MalformedHeader("truncated WOFF2 header"));
    }
    if data.len() > limits.max_input_bytes {
        return Err(WoffError::InputTooLarge {
            bytes: data.len(),
            max_bytes: limits.max_input_bytes,
        });
    }
    let sig = read_u32_be(data, 0).ok_or(WoffError::MalformedHeader("missing signature"))?;
    if sig != WOFF2_SIGNATURE {
        return Err(WoffError::UnsupportedSignature);
    }
    let flavor = read_u32_be(data, 4).ok_or(WoffError::MalformedHeader("missing flavor"))?;
    if !is_supported_sfnt_flavor(flavor) {
        return Err(WoffError::MalformedHeader("unsupported WOFF2 SFNT flavor"));
    }
    let length = read_u32_be(data, 8).ok_or(WoffError::MalformedHeader("missing length"))? as usize;
    if length < 48 || length > data.len() {
        return Err(WoffError::MalformedHeader("invalid WOFF2 length"));
    }
    let num_tables = read_u16_be(data, 12).ok_or(WoffError::MalformedHeader("missing numTables"))?;
    if num_tables == 0 || num_tables > limits.max_tables.min(4095) {
        return Err(WoffError::MalformedHeader("invalid WOFF2 numTables"));
    }
    let reserved = read_u16_be(data, 14).ok_or(WoffError::MalformedHeader("missing reserved"))?;
    if reserved != 0 {
        return Err(WoffError::MalformedHeader("non-zero WOFF2 reserved field"));
    }
    let total_sfnt_size =
        read_u32_be(data, 16).ok_or(WoffError::MalformedHeader("missing totalSfntSize"))? as usize;
    if total_sfnt_size > limits.max_unpacked_bytes {
        return Err(WoffError::SizeLimitExceeded {
            requested: total_sfnt_size,
            max_bytes: limits.max_unpacked_bytes,
        });
    }
    let total_compressed_size = read_u32_be(data, 20)
        .ok_or(WoffError::MalformedHeader("missing totalCompressedSize"))?
        as usize;

    // 2. Parse WOFF2 variable-length table directory starting at byte 48.
    let mut pos = 48usize;
    let mut entries = Vec::with_capacity(usize::from(num_tables));
    let mut expected_stream_bytes = 0usize;

    for _ in 0..usize::from(num_tables) {
        let flags = *data
            .get(pos)
            .ok_or(WoffError::MalformedDirectory("truncated WOFF2 entry flags"))?;
        pos += 1;

        let known_idx = usize::from(flags & 0x3F);
        let tag: [u8; 4] = if known_idx == 63 {
            let s = data
                .get(pos..pos + 4)
                .ok_or(WoffError::MalformedDirectory("truncated custom tag"))?;
            pos += 4;
            [s[0], s[1], s[2], s[3]]
        } else {
            *WOFF2_KNOWN_TAGS[known_idx]
        };

        let transform_version = (flags >> 6) & 0x03;
        let is_glyf_or_loca = &tag == b"glyf" || &tag == b"loca";
        // Per W3C WOFF2 §5: glyf/loca use transform_version 0 for transformed and 3 for null;
        // all other tables use 0 for null transform.
        let is_transformed = if is_glyf_or_loca {
            transform_version != 3
        } else {
            transform_version != 0
        };

        let orig_length = read_uint_base128(data, &mut pos)? as usize;
        if orig_length > limits.max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: orig_length,
                max_bytes: limits.max_unpacked_bytes,
            });
        }

        let stream_length = if is_transformed {
            let tlen = read_uint_base128(data, &mut pos)? as usize;
            if &tag == b"loca" && tlen != 0 {
                return Err(WoffError::MalformedDirectory(
                    "transformed WOFF2 loca must have transformLength == 0",
                ));
            }
            if tlen > limits.max_unpacked_bytes {
                return Err(WoffError::SizeLimitExceeded {
                    requested: tlen,
                    max_bytes: limits.max_unpacked_bytes,
                });
            }
            tlen
        } else {
            orig_length
        };

        expected_stream_bytes = expected_stream_bytes
            .checked_add(stream_length)
            .ok_or(WoffError::SizeLimitExceeded {
                requested: usize::MAX,
                max_bytes: limits.max_unpacked_bytes,
            })?;
        if expected_stream_bytes > limits.max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: expected_stream_bytes,
                max_bytes: limits.max_unpacked_bytes,
            });
        }

        entries.push(Woff2TableEntry {
            tag,
            transform_version,
            is_transformed,
            stream_length,
        });
    }

    // 3. Decompress the single Brotli data stream under strict unpacked-byte and ratio caps.
    let stream_end = pos
        .checked_add(total_compressed_size)
        .ok_or(WoffError::MalformedHeader("compressed stream offset overflow"))?;
    if stream_end > length {
        return Err(WoffError::MalformedHeader("truncated WOFF2 Brotli stream"));
    }
    let compressed = &data[pos..stream_end];
    let decompressed = decompress_bounded(
        compressed,
        HttpEncoding::Brotli,
        expected_stream_bytes,
        limits,
    )?;
    if decompressed.len() != expected_stream_bytes {
        return Err(WoffError::TableSizeMismatch {
            expected: expected_stream_bytes,
            actual: decompressed.len(),
        });
    }

    // 4. Slice each table from the decompressed stream in directory order.
    let mut cursor = 0usize;
    let mut raw_slices: Vec<(Woff2TableEntry, &[u8])> = Vec::with_capacity(entries.len());
    for entry in entries {
        let end = cursor
            .checked_add(entry.stream_length)
            .ok_or(WoffError::MalformedDirectory("stream slice overflow"))?;
        let slice = decompressed
            .get(cursor..end)
            .ok_or(WoffError::MalformedDirectory("decompressed stream underflow"))?;
        cursor = end;
        raw_slices.push((entry, slice));
    }

    // 5. Reconstruct transformed `glyf`/`loca` first (produces per-glyph xMin for transformed `hmtx`).
    let mut reconstructed_glyf: Option<Vec<u8>> = None;
    let mut reconstructed_loca: Option<Vec<u8>> = None;
    let mut reconstructed_xmins: Option<Vec<i16>> = None;
    let mut reconstructed_index_fmt: Option<u16> = None;

    let mut hhea_num_h_metrics: Option<u16> = None;
    let mut maxp_num_glyphs: Option<u16> = None;

    for (entry, slice) in &raw_slices {
        if &entry.tag == b"hhea" && !entry.is_transformed && slice.len() >= 36 {
            hhea_num_h_metrics = read_u16_be(slice, 34);
        } else if &entry.tag == b"maxp" && !entry.is_transformed && slice.len() >= 6 {
            maxp_num_glyphs = read_u16_be(slice, 4);
        }
    }

    for (entry, slice) in &raw_slices {
        if &entry.tag == b"glyf" && entry.is_transformed {
            if entry.transform_version != 0 {
                return Err(WoffError::UnsupportedTransform(
                    "unsupported glyf transform version",
                ));
            }
            let rec = reconstruct_woff2_glyf_loca(slice, limits.max_unpacked_bytes)?;
            reconstructed_glyf = Some(rec.glyf);
            reconstructed_loca = Some(rec.loca);
            reconstructed_xmins = Some(rec.xmins);
            reconstructed_index_fmt = Some(rec.index_format);
        }
    }

    // 6. Collect all final SFNT tables.
    let mut sfnt_tables: Vec<([u8; 4], Vec<u8>)> = Vec::with_capacity(raw_slices.len());
    let mut running_bytes = 12usize + raw_slices.len() * 16;

    for (entry, slice) in raw_slices {
        let mut bytes = if !entry.is_transformed {
            slice.to_vec()
        } else if &entry.tag == b"glyf" {
            reconstructed_glyf
                .take()
                .ok_or(WoffError::MalformedGlyfTransform("missing reconstructed glyf"))?
        } else if &entry.tag == b"loca" {
            reconstructed_loca
                .take()
                .ok_or(WoffError::MalformedGlyfTransform(
                    "transformed loca without transformed glyf",
                ))?
        } else if &entry.tag == b"hmtx" && entry.transform_version == 1 {
            let num_glyphs = maxp_num_glyphs
                .ok_or(WoffError::MalformedHmtxTransform("missing maxp for hmtx"))?;
            let num_h_metrics = hhea_num_h_metrics
                .ok_or(WoffError::MalformedHmtxTransform("missing hhea for hmtx"))?;
            let xmins = reconstructed_xmins.as_deref().ok_or(
                WoffError::MalformedHmtxTransform("transformed hmtx requires transformed glyf"),
            )?;
            reconstruct_woff2_hmtx(slice, num_glyphs, num_h_metrics, xmins)?
        } else {
            return Err(WoffError::UnsupportedTransform(
                "unsupported WOFF2 table transform",
            ));
        };

        // Ensure `head.indexToLocFormat` matches reconstructed `loca` format when `glyf` was transformed.
        if &entry.tag == b"head" {
            if let Some(idx_fmt) = reconstructed_index_fmt {
                if bytes.len() >= 54 {
                    bytes[50..52].copy_from_slice(&(idx_fmt as i16).to_be_bytes());
                }
            }
        }

        let padded = align4(bytes.len()).ok_or(WoffError::SizeLimitExceeded {
            requested: bytes.len(),
            max_bytes: limits.max_unpacked_bytes,
        })?;
        running_bytes = running_bytes
            .checked_add(padded)
            .ok_or(WoffError::SizeLimitExceeded {
                requested: usize::MAX,
                max_bytes: limits.max_unpacked_bytes,
            })?;
        if running_bytes > limits.max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: running_bytes,
                max_bytes: limits.max_unpacked_bytes,
            });
        }
        sfnt_tables.push((entry.tag, bytes));
    }

    assemble_sfnt(flavor, sfnt_tables, limits.max_unpacked_bytes)
}

/// Reconstructs standard SFNT `glyf` + `loca` tables from a WOFF 2.0 Section 5.1 transformed
/// `glyf` stream.
fn reconstruct_woff2_glyf_loca(
    src: &[u8],
    max_unpacked_bytes: usize,
) -> Result<ReconstructedGlyfLoca, WoffError> {
    // 1. Parse 36-byte transformed glyf header.
    if src.len() < 36 {
        return Err(WoffError::MalformedGlyfTransform(
            "truncated transformed glyf header",
        ));
    }
    let version = read_u16_be(src, 0).unwrap_or(0);
    if version != 0 {
        return Err(WoffError::MalformedGlyfTransform(
            "unsupported transformed glyf version",
        ));
    }
    let option_flags = read_u16_be(src, 2).unwrap_or(0);
    let num_glyphs = usize::from(read_u16_be(src, 4).unwrap_or(0));
    let index_format = read_u16_be(src, 6).unwrap_or(0);
    if num_glyphs == 0 || num_glyphs > MAX_RECONSTRUCTED_GLYPHS || index_format > 1 {
        return Err(WoffError::MalformedGlyfTransform(
            "invalid numGlyphs or indexFormat",
        ));
    }

    let n_contour_sz = read_u32_be(src, 8).unwrap_or(0) as usize;
    let n_points_sz = read_u32_be(src, 12).unwrap_or(0) as usize;
    let flag_sz = read_u32_be(src, 16).unwrap_or(0) as usize;
    let glyph_sz = read_u32_be(src, 20).unwrap_or(0) as usize;
    let composite_sz = read_u32_be(src, 24).unwrap_or(0) as usize;
    let bbox_sz = read_u32_be(src, 28).unwrap_or(0) as usize;
    let insn_sz = read_u32_be(src, 32).unwrap_or(0) as usize;

    let mut pos = 36usize;
    let n_contour_stream = take_substream(src, &mut pos, n_contour_sz)?;
    let n_points_stream = take_substream(src, &mut pos, n_points_sz)?;
    let flag_stream = take_substream(src, &mut pos, flag_sz)?;
    let glyph_stream = take_substream(src, &mut pos, glyph_sz)?;
    let composite_stream = take_substream(src, &mut pos, composite_sz)?;
    let bbox_stream = take_substream(src, &mut pos, bbox_sz)?;
    let insn_stream = take_substream(src, &mut pos, insn_sz)?;

    let overlap_bitmap = if (option_flags & 0x0001) != 0 {
        let len = num_glyphs.div_ceil(8);
        Some(take_substream(src, &mut pos, len)?)
    } else {
        None
    };

    if n_contour_stream.len() < num_glyphs * 2 {
        return Err(WoffError::MalformedGlyfTransform(
            "nContourStream shorter than numGlyphs",
        ));
    }
    let bbox_bitmap_len = num_glyphs.div_ceil(32) * 4;
    if bbox_stream.len() < bbox_bitmap_len {
        return Err(WoffError::MalformedGlyfTransform("truncated bboxBitmap"));
    }
    let bbox_bitmap = &bbox_stream[..bbox_bitmap_len];
    let mut bbox_pos = bbox_bitmap_len;

    let mut n_points_pos = 0usize;
    let mut flag_pos = 0usize;
    let mut glyph_pos = 0usize;
    let mut comp_pos = 0usize;
    let mut insn_pos = 0usize;

    let mut glyf_out = Vec::with_capacity(src.len().min(max_unpacked_bytes));
    let mut loca_offsets = Vec::with_capacity(num_glyphs + 1);
    let mut xmins = Vec::with_capacity(num_glyphs);

    // 2. Reconstruct each glyph sequentially into standard SFNT `glyf`.
    for gid in 0..num_glyphs {
        loca_offsets.push(glyf_out.len());
        let n_contours = read_i16_be(n_contour_stream, gid * 2)
            .ok_or(WoffError::MalformedGlyfTransform("nContour read failed"))?;
        let has_bbox = (bbox_bitmap[gid >> 3] & (0x80 >> (gid & 7))) != 0;

        if n_contours == 0 {
            if has_bbox {
                // Spec forbids explicit bbox on empty glyph, reject cleanly.
                return Err(WoffError::MalformedGlyfTransform(
                    "empty glyph has bbox bit set",
                ));
            }
            xmins.push(0);
            continue;
        }

        if n_contours > 0 {
            // Simple glyph.
            let nc = usize::try_from(n_contours)
                .map_err(|_| WoffError::MalformedGlyfTransform("invalid contour count"))?;
            if nc > MAX_GLYPH_CONTOURS {
                return Err(WoffError::MalformedGlyfTransform("contour count exceeds cap"));
            }

            let mut end_pts = Vec::with_capacity(nc);
            let mut total_pts = 0usize;
            for _ in 0..nc {
                let pts_in_contour = usize::from(read_255uint16(n_points_stream, &mut n_points_pos)?);
                if pts_in_contour == 0 {
                    return Err(WoffError::MalformedGlyfTransform("empty contour"));
                }
                total_pts = total_pts
                    .checked_add(pts_in_contour)
                    .ok_or(WoffError::MalformedGlyfTransform("point count overflow"))?;
                if total_pts > MAX_GLYPH_POINTS {
                    return Err(WoffError::MalformedGlyfTransform("point count exceeds cap"));
                }
                end_pts.push((total_pts - 1) as u16);
            }

            // Decode triplet coordinates into `(on_curve, dx, dy)` while tracking bbox.
            let mut on_curves = Vec::with_capacity(total_pts);
            let mut dxs = Vec::with_capacity(total_pts);
            let mut dys = Vec::with_capacity(total_pts);
            let mut cur_x: i32 = 0;
            let mut cur_y: i32 = 0;
            let mut min_x = i32::MAX;
            let mut min_y = i32::MAX;
            let mut max_x = i32::MIN;
            let mut max_y = i32::MIN;

            for _ in 0..total_pts {
                let flag = *flag_stream
                    .get(flag_pos)
                    .ok_or(WoffError::MalformedGlyfTransform("truncated flagStream"))?;
                flag_pos += 1;
                let (on_curve, dx, dy) = decode_woff2_triplet(flag, glyph_stream, &mut glyph_pos)?;
                cur_x = cur_x.saturating_add(dx);
                cur_y = cur_y.saturating_add(dy);
                min_x = min_x.min(cur_x);
                min_y = min_y.min(cur_y);
                max_x = max_x.max(cur_x);
                max_y = max_y.max(cur_y);
                on_curves.push(on_curve);
                dxs.push(dx);
                dys.push(dy);
            }

            let insn_len = usize::from(read_255uint16(glyph_stream, &mut glyph_pos)?);
            let insns = take_substream(insn_stream, &mut insn_pos, insn_len)?;

            let (x_min, y_min, x_max, y_max) = if has_bbox {
                read_bbox(bbox_stream, &mut bbox_pos)?
            } else {
                (
                    clamp_i16(min_x),
                    clamp_i16(min_y),
                    clamp_i16(max_x),
                    clamp_i16(max_y),
                )
            };
            xmins.push(x_min);

            let overlap = overlap_bitmap
                .is_some_and(|bm| (bm[gid >> 3] & (0x80 >> (gid & 7))) != 0);

            // Emit standard SFNT simple glyph record.
            glyf_out.extend_from_slice(&n_contours.to_be_bytes());
            glyf_out.extend_from_slice(&x_min.to_be_bytes());
            glyf_out.extend_from_slice(&y_min.to_be_bytes());
            glyf_out.extend_from_slice(&x_max.to_be_bytes());
            glyf_out.extend_from_slice(&y_max.to_be_bytes());
            for ep in end_pts {
                glyf_out.extend_from_slice(&ep.to_be_bytes());
            }
            glyf_out.extend_from_slice(&(insn_len as u16).to_be_bytes());
            glyf_out.extend_from_slice(insns);

            // Encode TrueType flags + X deltas + Y deltas cleanly.
            let mut tt_flags = Vec::with_capacity(total_pts);
            let mut tt_x = Vec::with_capacity(total_pts * 2);
            let mut tt_y = Vec::with_capacity(total_pts * 2);

            for i in 0..total_pts {
                let mut f = if on_curves[i] { 0x01u8 } else { 0x00u8 };
                if i == 0 && overlap {
                    f |= 0x40;
                }
                let dx = dxs[i];
                if dx == 0 {
                    f |= 0x10; // X_IS_SAME
                } else if (-255..=255).contains(&dx) {
                    f |= 0x02; // X_SHORT_VECTOR
                    if dx > 0 {
                        f |= 0x10;
                    }
                    tt_x.push(dx.unsigned_abs() as u8);
                } else {
                    tt_x.extend_from_slice(&clamp_i16(dx).to_be_bytes());
                }

                let dy = dys[i];
                if dy == 0 {
                    f |= 0x20; // Y_IS_SAME
                } else if (-255..=255).contains(&dy) {
                    f |= 0x04; // Y_SHORT_VECTOR
                    if dy > 0 {
                        f |= 0x20;
                    }
                    tt_y.push(dy.unsigned_abs() as u8);
                } else {
                    tt_y.extend_from_slice(&clamp_i16(dy).to_be_bytes());
                }
                tt_flags.push(f);
            }

            glyf_out.extend_from_slice(&tt_flags);
            glyf_out.extend_from_slice(&tt_x);
            glyf_out.extend_from_slice(&tt_y);
            pad4(&mut glyf_out);
        } else if n_contours == -1 {
            // Composite glyph: bbox bit MUST be set per WOFF2 §5.1.
            if !has_bbox {
                return Err(WoffError::MalformedGlyfTransform(
                    "composite glyph missing explicit bbox",
                ));
            }
            let (x_min, y_min, x_max, y_max) = read_bbox(bbox_stream, &mut bbox_pos)?;
            xmins.push(x_min);

            let comp_start = comp_pos;
            let mut has_instructions = false;
            let mut components = 0usize;
            loop {
                components += 1;
                if components > 256 {
                    return Err(WoffError::MalformedGlyfTransform(
                        "composite component count exceeds cap",
                    ));
                }
                let flags = read_u16_be(composite_stream, comp_pos)
                    .ok_or(WoffError::MalformedGlyfTransform("truncated composite flags"))?;
                let mut rec_len = 4usize; // flags + glyphIndex
                rec_len += if (flags & ARG_1_AND_2_ARE_WORDS) != 0 {
                    4
                } else {
                    2
                };
                if (flags & WE_HAVE_A_SCALE) != 0 {
                    rec_len += 2;
                } else if (flags & WE_HAVE_AN_X_AND_Y_SCALE) != 0 {
                    rec_len += 4;
                } else if (flags & WE_HAVE_A_TWO_BY_TWO) != 0 {
                    rec_len += 8;
                }
                comp_pos = comp_pos
                    .checked_add(rec_len)
                    .ok_or(WoffError::MalformedGlyfTransform("composite offset overflow"))?;
                if comp_pos > composite_stream.len() {
                    return Err(WoffError::MalformedGlyfTransform(
                        "truncated composite record",
                    ));
                }
                if (flags & WE_HAVE_INSTRUCTIONS) != 0 {
                    has_instructions = true;
                }
                if (flags & MORE_COMPONENTS) == 0 {
                    break;
                }
            }

            glyf_out.extend_from_slice(&(-1i16).to_be_bytes());
            glyf_out.extend_from_slice(&x_min.to_be_bytes());
            glyf_out.extend_from_slice(&y_min.to_be_bytes());
            glyf_out.extend_from_slice(&x_max.to_be_bytes());
            glyf_out.extend_from_slice(&y_max.to_be_bytes());
            glyf_out.extend_from_slice(&composite_stream[comp_start..comp_pos]);

            if has_instructions {
                // Per WOFF2 §5.1, composite instruction length lives in `glyphStream`.
                let insn_len = usize::from(read_255uint16(glyph_stream, &mut glyph_pos)?);
                let insns = take_substream(insn_stream, &mut insn_pos, insn_len)?;
                glyf_out.extend_from_slice(&(insn_len as u16).to_be_bytes());
                glyf_out.extend_from_slice(insns);
            }
            pad4(&mut glyf_out);
        } else {
            return Err(WoffError::MalformedGlyfTransform(
                "invalid negative nContours (expected -1)",
            ));
        }

        if glyf_out.len() > max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: glyf_out.len(),
                max_bytes: max_unpacked_bytes,
            });
        }
    }

    loca_offsets.push(glyf_out.len());

    // 3. Emit `loca` table matching `indexFormat` (upgrading to long format if short overflows).
    let final_index_fmt = if index_format == 0 && (glyf_out.len() / 2) <= usize::from(u16::MAX) {
        0u16
    } else {
        1u16
    };
    let mut loca_out = Vec::with_capacity(loca_offsets.len() * if final_index_fmt == 0 { 2 } else { 4 });
    if final_index_fmt == 0 {
        for off in loca_offsets {
            loca_out.extend_from_slice(&((off / 2) as u16).to_be_bytes());
        }
    } else {
        for off in loca_offsets {
            loca_out.extend_from_slice(&(off as u32).to_be_bytes());
        }
    }

    Ok(ReconstructedGlyfLoca {
        glyf: glyf_out,
        loca: loca_out,
        xmins,
        index_format: final_index_fmt,
    })
}

/// Reconstructs standard SFNT `hmtx` from a WOFF 2.0 Section 5.4 transformed `hmtx` stream.
fn reconstruct_woff2_hmtx(
    src: &[u8],
    num_glyphs: u16,
    num_h_metrics: u16,
    xmins: &[i16],
) -> Result<Vec<u8>, WoffError> {
    if src.is_empty() {
        return Err(WoffError::MalformedHmtxTransform("empty transformed hmtx"));
    }
    let flags = src[0];
    if (flags & !0x03) != 0 || (flags & 0x03) == 0 {
        return Err(WoffError::MalformedHmtxTransform("invalid hmtx flags"));
    }
    let prop_omitted = (flags & 0x01) != 0;
    let mono_omitted = (flags & 0x02) != 0;
    let ng = usize::from(num_glyphs);
    let nhm = usize::from(num_h_metrics);
    if nhm == 0 || nhm > ng || xmins.len() < ng {
        return Err(WoffError::MalformedHmtxTransform(
            "numOfLongHorMetrics out of range",
        ));
    }

    let mut pos = 1usize;
    let mut advances = Vec::with_capacity(nhm);
    for _ in 0..nhm {
        let adv = read_u16_be(src, pos)
            .ok_or(WoffError::MalformedHmtxTransform("truncated advanceWidth array"))?;
        pos += 2;
        advances.push(adv);
    }

    let mut out = Vec::with_capacity(nhm * 4 + (ng - nhm) * 2);
    for (g, &adv) in advances.iter().enumerate() {
        let lsb = if prop_omitted {
            xmins[g]
        } else {
            let v = read_i16_be(src, pos)
                .ok_or(WoffError::MalformedHmtxTransform("truncated proportional lsb"))?;
            pos += 2;
            v
        };
        out.extend_from_slice(&adv.to_be_bytes());
        out.extend_from_slice(&lsb.to_be_bytes());
    }
    for &xmin in &xmins[nhm..ng] {
        let lsb = if mono_omitted {
            xmin
        } else {
            let v = read_i16_be(src, pos)
                .ok_or(WoffError::MalformedHmtxTransform("truncated monospace lsb"))?;
            pos += 2;
            v
        };
        out.extend_from_slice(&lsb.to_be_bytes());
    }
    Ok(out)
}

/// Decodes one WOFF 2.0 Section 5.2 coordinate triplet (`(on_curve, dx, dy)`).
fn decode_woff2_triplet(
    flag: u8,
    glyph_stream: &[u8],
    pos: &mut usize,
) -> Result<(bool, i32, i32), WoffError> {
    let on_curve = (flag & 0x80) == 0;
    let code = flag & 0x7F;

    let (dx, dy) = match code {
        // 0..=9: dx = 0, 1 byte dy
        0..=9 => {
            let b0 = take_u8(glyph_stream, pos)?;
            let val = (i32::from(code >> 1) << 8) + i32::from(b0);
            (0, if (code & 1) == 0 { -val } else { val })
        }
        // 10..=19: 1 byte dx, dy = 0
        10..=19 => {
            let c = code - 10;
            let b0 = take_u8(glyph_stream, pos)?;
            let val = (i32::from(c >> 1) << 8) + i32::from(b0);
            (if (c & 1) == 0 { -val } else { val }, 0)
        }
        // 20..=83: 4-bit x + 4-bit y packed in 1 extra byte
        20..=83 => {
            let c = code - 20;
            let b0 = take_u8(glyph_stream, pos)?;
            let x_pos = (c & 1) != 0;
            let y_pos = (c & 2) != 0;
            let y_delta = 1 + i32::from((c >> 2) & 3) * 16;
            let x_delta = 1 + i32::from((c >> 4) & 3) * 16;
            let ax = x_delta + i32::from(b0 >> 4);
            let ay = y_delta + i32::from(b0 & 0x0F);
            (if x_pos { ax } else { -ax }, if y_pos { ay } else { -ay })
        }
        // 84..=119: 8-bit x + 8-bit y in 2 extra bytes
        84..=119 => {
            let c = code - 84;
            let b0 = take_u8(glyph_stream, pos)?;
            let b1 = take_u8(glyph_stream, pos)?;
            let x_pos = (c & 1) != 0;
            let y_pos = (c & 2) != 0;
            let grp = c >> 2;
            let x_delta = 1 + i32::from(grp / 3) * 256;
            let y_delta = 1 + i32::from(grp % 3) * 256;
            let ax = x_delta + i32::from(b0);
            let ay = y_delta + i32::from(b1);
            (if x_pos { ax } else { -ax }, if y_pos { ay } else { -ay })
        }
        // 120..=123: 12-bit x + 12-bit y in 3 extra bytes
        120..=123 => {
            let c = code - 120;
            let b0 = take_u8(glyph_stream, pos)?;
            let b1 = take_u8(glyph_stream, pos)?;
            let b2 = take_u8(glyph_stream, pos)?;
            let x_pos = (c & 1) != 0;
            let y_pos = (c & 2) != 0;
            let ax = (i32::from(b0) << 4) | i32::from(b1 >> 4);
            let ay = (i32::from(b1 & 0x0F) << 8) | i32::from(b2);
            (if x_pos { ax } else { -ax }, if y_pos { ay } else { -ay })
        }
        // 124..=127: 16-bit x + 16-bit y in 4 extra bytes
        _ => {
            let c = code - 124;
            let b0 = take_u8(glyph_stream, pos)?;
            let b1 = take_u8(glyph_stream, pos)?;
            let b2 = take_u8(glyph_stream, pos)?;
            let b3 = take_u8(glyph_stream, pos)?;
            let x_pos = (c & 1) != 0;
            let y_pos = (c & 2) != 0;
            let ax = (i32::from(b0) << 8) | i32::from(b1);
            let ay = (i32::from(b2) << 8) | i32::from(b3);
            (if x_pos { ax } else { -ax }, if y_pos { ay } else { -ay })
        }
    };

    Ok((on_curve, dx, dy))
}

fn decompress_bounded(
    compressed: &[u8],
    encoding: HttpEncoding,
    expected_bytes: usize,
    limits: WoffLimits,
) -> Result<Vec<u8>, WoffError> {
    let cap = expected_bytes.min(limits.max_unpacked_bytes);
    if expected_bytes > limits.max_unpacked_bytes {
        return Err(WoffError::SizeLimitExceeded {
            requested: expected_bytes,
            max_bytes: limits.max_unpacked_bytes,
        });
    }
    let decode_limits = HttpDecodeLimits {
        // Allow +1 byte above `cap` so an overlong stream trips our exact cap / mismatch error cleanly.
        max_output_bytes: (cap as u64).saturating_add(1),
        max_ratio: limits.max_ratio,
        ratio_grace_bytes: limits.ratio_grace_bytes,
    };
    let mut dec = HttpDecoder::new(encoding, decode_limits)
        .map_err(|e| WoffError::DecompressFailed(e.to_string()))?;
    let mut out = BytesMut::with_capacity(cap.min(256 * 1024));
    dec.push_chunk(compressed, &mut out)
        .map_err(|e| WoffError::DecompressFailed(e.to_string()))?;
    dec.finish(&mut out)
        .map_err(|e| WoffError::DecompressFailed(e.to_string()))?;
    if out.len() > limits.max_unpacked_bytes {
        return Err(WoffError::SizeLimitExceeded {
            requested: out.len(),
            max_bytes: limits.max_unpacked_bytes,
        });
    }
    Ok(out.to_vec())
}

/// Assembles sorted, 4-byte-padded SFNT tables with valid table checksums and `head.checkSumAdjustment`.
fn assemble_sfnt(
    flavor: u32,
    mut tables: Vec<([u8; 4], Vec<u8>)>,
    max_unpacked_bytes: usize,
) -> Result<Vec<u8>, WoffError> {
    tables.sort_by_key(|(tag, _)| *tag);
    if tables.is_empty() || tables.len() > 4095 {
        return Err(WoffError::MalformedDirectory("invalid table count"));
    }
    let num_tables = tables.len() as u16;

    let mut total_size = 12usize + tables.len() * 16;
    for (_, bytes) in &tables {
        let padded = align4(bytes.len()).ok_or(WoffError::SizeLimitExceeded {
            requested: bytes.len(),
            max_bytes: max_unpacked_bytes,
        })?;
        total_size = total_size
            .checked_add(padded)
            .ok_or(WoffError::SizeLimitExceeded {
                requested: usize::MAX,
                max_bytes: max_unpacked_bytes,
            })?;
        if total_size > max_unpacked_bytes {
            return Err(WoffError::SizeLimitExceeded {
                requested: total_size,
                max_bytes: max_unpacked_bytes,
            });
        }
    }

    // Zero `head.checkSumAdjustment` prior to checksum calculation per OpenType spec.
    for (tag, bytes) in &mut tables {
        if tag == b"head" && bytes.len() >= 12 {
            bytes[8..12].copy_from_slice(&0u32.to_be_bytes());
        }
    }

    let entry_selector = if num_tables == 0 {
        0u16
    } else {
        (u16::BITS - 1 - num_tables.leading_zeros()) as u16
    };
    let search_range = (1u16 << entry_selector) * 16;
    let range_shift = num_tables * 16 - search_range;

    let mut sfnt = Vec::with_capacity(total_size);
    sfnt.extend_from_slice(&flavor.to_be_bytes());
    sfnt.extend_from_slice(&num_tables.to_be_bytes());
    sfnt.extend_from_slice(&search_range.to_be_bytes());
    sfnt.extend_from_slice(&entry_selector.to_be_bytes());
    sfnt.extend_from_slice(&range_shift.to_be_bytes());

    let mut cursor = 12usize + tables.len() * 16;
    let mut head_offset = None;
    for (tag, bytes) in &tables {
        if tag == b"head" {
            head_offset = Some(cursor);
        }
        let csum = sfnt_table_checksum(bytes);
        sfnt.extend_from_slice(tag);
        sfnt.extend_from_slice(&csum.to_be_bytes());
        sfnt.extend_from_slice(&(cursor as u32).to_be_bytes());
        sfnt.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        cursor += align4(bytes.len()).unwrap_or(bytes.len());
    }

    for (_, bytes) in tables {
        sfnt.extend_from_slice(&bytes);
        pad4(&mut sfnt);
    }

    if let Some(hoff) = head_offset {
        if hoff + 12 <= sfnt.len() {
            let full_csum = sfnt_table_checksum(&sfnt);
            let adj = 0xB1B0_AFBAu32.wrapping_sub(full_csum);
            sfnt[hoff + 8..hoff + 12].copy_from_slice(&adj.to_be_bytes());
        }
    }

    Ok(sfnt)
}

fn sfnt_table_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<4>();
    for c in chunks {
        sum = sum.wrapping_add(u32::from_be_bytes(*c));
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 4];
        tail[..rem.len()].copy_from_slice(rem);
        sum = sum.wrapping_add(u32::from_be_bytes(tail));
    }
    sum
}

/// WOFF 2.0 `UIntBase128` decoder (rejects non-minimal leading `0x80`, >5 bytes, and overflow).
fn read_uint_base128(data: &[u8], pos: &mut usize) -> Result<u32, WoffError> {
    let mut accum = 0u32;
    for i in 0..5 {
        let b = *data
            .get(*pos)
            .ok_or(WoffError::MalformedDirectory("truncated UIntBase128"))?;
        *pos += 1;
        if i == 0 && b == 0x80 {
            return Err(WoffError::MalformedDirectory(
                "non-minimal UIntBase128 leading 0x80",
            ));
        }
        if (accum & 0xFE00_0000) != 0 {
            return Err(WoffError::MalformedDirectory("UIntBase128 overflow"));
        }
        accum = (accum << 7) | u32::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(accum);
        }
    }
    Err(WoffError::MalformedDirectory("UIntBase128 exceeds 5 bytes"))
}

/// WOFF 2.0 `255UInt16` decoder.
fn read_255uint16(data: &[u8], pos: &mut usize) -> Result<u16, WoffError> {
    let code = *data
        .get(*pos)
        .ok_or(WoffError::MalformedGlyfTransform("truncated 255UInt16"))?;
    *pos += 1;
    match code {
        253 => {
            let v = read_u16_be(data, *pos)
                .ok_or(WoffError::MalformedGlyfTransform("truncated 255UInt16 word"))?;
            *pos += 2;
            Ok(v)
        }
        254 => {
            let b = *data
                .get(*pos)
                .ok_or(WoffError::MalformedGlyfTransform("truncated 255UInt16 byte"))?;
            *pos += 1;
            Ok(506 + u16::from(b))
        }
        255 => {
            let b = *data
                .get(*pos)
                .ok_or(WoffError::MalformedGlyfTransform("truncated 255UInt16 byte"))?;
            *pos += 1;
            Ok(253 + u16::from(b))
        }
        _ => Ok(u16::from(code)),
    }
}

fn read_bbox(data: &[u8], pos: &mut usize) -> Result<(i16, i16, i16, i16), WoffError> {
    let p0 = *pos;
    let p2 = p0
        .checked_add(2)
        .ok_or(WoffError::MalformedGlyfTransform("bbox offset overflow"))?;
    let p4 = p0
        .checked_add(4)
        .ok_or(WoffError::MalformedGlyfTransform("bbox offset overflow"))?;
    let p6 = p0
        .checked_add(6)
        .ok_or(WoffError::MalformedGlyfTransform("bbox offset overflow"))?;
    let p8 = p0
        .checked_add(8)
        .ok_or(WoffError::MalformedGlyfTransform("bbox offset overflow"))?;
    let x_min = read_i16_be(data, p0)
        .ok_or(WoffError::MalformedGlyfTransform("truncated bbox xMin"))?;
    let y_min = read_i16_be(data, p2)
        .ok_or(WoffError::MalformedGlyfTransform("truncated bbox yMin"))?;
    let x_max = read_i16_be(data, p4)
        .ok_or(WoffError::MalformedGlyfTransform("truncated bbox xMax"))?;
    let y_max = read_i16_be(data, p6)
        .ok_or(WoffError::MalformedGlyfTransform("truncated bbox yMax"))?;
    *pos = p8;
    Ok((x_min, y_min, x_max, y_max))
}

#[inline]
fn take_substream<'a>(
    src: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], WoffError> {
    let end = pos
        .checked_add(len)
        .ok_or(WoffError::MalformedGlyfTransform("substream offset overflow"))?;
    let slice = src
        .get(*pos..end)
        .ok_or(WoffError::MalformedGlyfTransform("substream out of bounds"))?;
    *pos = end;
    Ok(slice)
}

#[inline]
fn take_u8(src: &[u8], pos: &mut usize) -> Result<u8, WoffError> {
    let b = *src
        .get(*pos)
        .ok_or(WoffError::MalformedGlyfTransform("truncated glyphStream"))?;
    *pos += 1;
    Ok(b)
}

#[inline]
fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

#[inline]
fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

#[inline]
fn clamp_i16(v: i32) -> i16 {
    v.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

#[inline]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = data.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TileFramebuffer, TrueTypeFont};
    use papz_layout::sfnt::SfntFontMetrics;
    use papz_style::RgbaColor;
    use sqwsh::http::{HttpCompressionPreset, HttpEncoder};

    fn compress_stream(data: &[u8], encoding: HttpEncoding) -> Vec<u8> {
        let mut enc = HttpEncoder::new(encoding, HttpCompressionPreset::WebDynamic).expect("enc");
        let mut out = BytesMut::new();
        enc.push_chunk(data, &mut out).expect("push");
        enc.finish(&mut out).expect("finish");
        out.to_vec()
    }

    fn encode_uint_base128(mut v: u32, out: &mut Vec<u8>) {
        let mut buf = [0u8; 5];
        let mut n = 0usize;
        loop {
            buf[n] = (v & 0x7F) as u8;
            v >>= 7;
            n += 1;
            if v == 0 {
                break;
            }
        }
        for i in (0..n).rev() {
            let mut b = buf[i];
            if i > 0 {
                b |= 0x80;
            }
            out.push(b);
        }
    }

    type SfntTableList = Vec<([u8; 4], Vec<u8>)>;

    fn parse_sfnt_tables(sfnt: &[u8]) -> (u32, SfntTableList) {
        let flavor = read_u32_be(sfnt, 0).expect("flavor");
        let num = usize::from(read_u16_be(sfnt, 4).expect("numTables"));
        let mut out = Vec::with_capacity(num);
        for i in 0..num {
            let rec = 12 + i * 16;
            let tag: [u8; 4] = sfnt[rec..rec + 4].try_into().expect("tag");
            let off = read_u32_be(sfnt, rec + 8).expect("off") as usize;
            let len = read_u32_be(sfnt, rec + 12).expect("len") as usize;
            out.push((tag, sfnt[off..off + len].to_vec()));
        }
        (flavor, out)
    }

    fn pack_sfnt_as_woff1(sfnt: &[u8]) -> Vec<u8> {
        let (flavor, tables) = parse_sfnt_tables(sfnt);
        let mut comp_tables: Vec<([u8; 4], Vec<u8>, usize, u32)> = Vec::new();
        for (tag, raw) in &tables {
            let csum = sfnt_table_checksum(raw);
            let z = compress_stream(raw, HttpEncoding::Deflate);
            let stored = if z.len() < raw.len() { z } else { raw.clone() };
            comp_tables.push((*tag, stored, raw.len(), csum));
        }

        let dir_end = 44 + comp_tables.len() * 20;
        let mut data_off = dir_end;
        let mut offsets = Vec::new();
        for (_, stored, _, _) in &comp_tables {
            offsets.push(data_off);
            data_off += align4(stored.len()).unwrap();
        }
        let total_len = data_off;

        let mut woff = Vec::with_capacity(total_len);
        woff.extend_from_slice(b"wOFF");
        woff.extend_from_slice(&flavor.to_be_bytes());
        woff.extend_from_slice(&(total_len as u32).to_be_bytes());
        woff.extend_from_slice(&(comp_tables.len() as u16).to_be_bytes());
        woff.extend_from_slice(&0u16.to_be_bytes()); // reserved
        woff.extend_from_slice(&(sfnt.len() as u32).to_be_bytes());
        woff.extend_from_slice(&1u16.to_be_bytes());
        woff.extend_from_slice(&0u16.to_be_bytes());
        woff.extend_from_slice(&[0u8; 20]); // meta/priv

        for ((tag, stored, orig_len, csum), off) in comp_tables.iter().zip(offsets.iter()) {
            woff.extend_from_slice(tag);
            woff.extend_from_slice(&(*off as u32).to_be_bytes());
            woff.extend_from_slice(&(stored.len() as u32).to_be_bytes());
            woff.extend_from_slice(&(*orig_len as u32).to_be_bytes());
            woff.extend_from_slice(&csum.to_be_bytes());
        }
        for (_, stored, _, _) in comp_tables {
            woff.extend_from_slice(&stored);
            pad4(&mut woff);
        }
        woff
    }

    fn known_tag_index(tag: &[u8; 4]) -> u8 {
        WOFF2_KNOWN_TAGS
            .iter()
            .position(|t| *t == tag)
            .map_or(63, |i| i as u8)
    }

    /// Packs an SFNT (e.g. `OTTO` or TrueType with null-transformed `glyf`/`loca`) into WOFF 2.0.
    fn pack_sfnt_as_woff2_untransformed(sfnt: &[u8]) -> Vec<u8> {
        let (flavor, tables) = parse_sfnt_tables(sfnt);
        let mut dir = Vec::new();
        let mut stream = Vec::new();
        for (tag, raw) in &tables {
            let idx = known_tag_index(tag);
            let tv: u8 = if tag == b"glyf" || tag == b"loca" {
                3 // null transform for glyf/loca
            } else {
                0
            };
            dir.push((tv << 6) | idx);
            if idx == 63 {
                dir.extend_from_slice(tag);
            }
            encode_uint_base128(raw.len() as u32, &mut dir);
            stream.extend_from_slice(raw);
        }
        let br = compress_stream(&stream, HttpEncoding::Brotli);
        let total_len = 48 + dir.len() + br.len();

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(b"wOF2");
        out.extend_from_slice(&flavor.to_be_bytes());
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
        out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // reserved
        out.extend_from_slice(&(sfnt.len() as u32).to_be_bytes());
        out.extend_from_slice(&(br.len() as u32).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&[0u8; 20]); // meta/priv
        out.extend_from_slice(&dir);
        out.extend_from_slice(&br);
        out
    }

    fn build_simple_otto_for_woff() -> Vec<u8> {
        // Simple solid square CFF glyph for 'A': (100,0) -> (500,0) -> (500,700) -> (100,700)
        // Encoded directly using CFF Type 2 ints: 100->239, 0->139, 400->(248, 36), 700->(249, 80)
        let cs_notdef = [14u8];
        let cs_a = [
            239u8, 139, 21, // rmoveto (100, 0)
            248, 36, // +400 H
            249, 80, // +700 V
            252, 36, // -400 H
            6,  // hlineto
            14, // endchar
        ];
        let cff = crate::cff::tests::build_synthetic_cff_table(&[&cs_notdef, &cs_a], &[], &[]);
        crate::cff::tests::build_synthetic_otto_sfnt(&cff, 2)
    }

    #[test]
    fn woff1_roundtrip_unpacks_and_rasterizes_otto_and_ttf() {
        let otto = build_simple_otto_for_woff();
        let woff1 = pack_sfnt_as_woff1(&otto);
        assert!(is_woff1(&woff1));

        let unpacked = unpack_woff1(&woff1, WoffLimits::default()).expect("unpack woff1");
        assert!(is_sfnt(&unpacked));
        let metrics = SfntFontMetrics::from_sfnt_bytes(&unpacked).expect("sfnt metrics");
        assert!(metrics.is_cff());
        assert_eq!(metrics.units_per_em, 1000);

        // Load directly from WOFF1 bytes via TrueTypeFont::from_bytes and compare pixels vs raw OTTO.
        let font_raw = TrueTypeFont::from_bytes(otto).expect("raw otto");
        let font_woff1 = TrueTypeFont::from_bytes(woff1).expect("woff1 otto");
        assert!(font_woff1.is_cff());

        let mut fb1 = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
        let mut fb2 = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
        fb1.draw_text_styled(8.0, 8.0, "A", RgbaColor::BLACK, 36.0, Some(&font_raw));
        fb2.draw_text_styled(8.0, 8.0, "A", RgbaColor::BLACK, 36.0, Some(&font_woff1));
        assert_eq!(fb1.pixels, fb2.pixels);
        assert!(fb2.pixels.as_chunks::<4>().0.iter().any(|p| p[0] < 64));
    }

    #[test]
    fn woff2_roundtrip_unpacks_and_rasterizes_otto_cff() {
        let otto = build_simple_otto_for_woff();
        let woff2 = pack_sfnt_as_woff2_untransformed(&otto);
        assert!(is_woff2(&woff2));

        let unpacked = unpack_woff2(&woff2, WoffLimits::default()).expect("unpack woff2 otto");
        let metrics = SfntFontMetrics::from_sfnt_bytes(&unpacked).expect("metrics");
        assert!(metrics.is_cff());

        let font_raw = TrueTypeFont::from_bytes(otto).expect("raw otto");
        let font_woff2 = TrueTypeFont::from_bytes(woff2).expect("woff2 otto");
        assert!(font_woff2.is_cff());

        let mut fb1 = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
        let mut fb2 = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
        fb1.draw_text_styled(8.0, 8.0, "A", RgbaColor::BLACK, 36.0, Some(&font_raw));
        fb2.draw_text_styled(8.0, 8.0, "A", RgbaColor::BLACK, 36.0, Some(&font_woff2));
        assert_eq!(fb1.pixels, fb2.pixels);
        assert!(fb2.pixels.as_chunks::<4>().0.iter().any(|p| p[0] < 64));
    }

    #[test]
    fn woff2_reconstructs_transformed_glyf_loca_and_hmtx_with_simple_and_composite_glyphs() {
        // Build a WOFF2 TrueType font with 3 glyphs:
        // GID 0: empty (.notdef)
        // GID 1 ('A'): simple rectangle (100,0)->(500,0)->(500,700)->(100,700) using WOFF2 triplets
        // GID 2 ('B'): composite referencing GID 1 shifted by (+50, +20)
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes());
        head[50..52].copy_from_slice(&0i16.to_be_bytes()); // short loca

        let mut maxp = vec![0u8; 6];
        maxp[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        maxp[4..6].copy_from_slice(&3u16.to_be_bytes()); // 3 glyphs

        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&3u16.to_be_bytes()); // numOfLongHorMetrics = 3

        // Format 4 cmap mapping 'A'(65)->1, 'B'(66)->2
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&3u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&12u32.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&32u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&66u16.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&65u16.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&(-64i16).to_be_bytes());
        cmap.extend_from_slice(&1i16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());

        // Transformed hmtx (transform_version = 1, flags = 0x01: proportional lsb omitted -> uses xMin)
        let mut t_hmtx = vec![0x01u8];
        t_hmtx.extend_from_slice(&500u16.to_be_bytes());
        t_hmtx.extend_from_slice(&650u16.to_be_bytes());
        t_hmtx.extend_from_slice(&700u16.to_be_bytes());

        // Transformed glyf substreams:
        let mut n_contour = Vec::new();
        n_contour.extend_from_slice(&0i16.to_be_bytes()); // gid 0: empty
        n_contour.extend_from_slice(&1i16.to_be_bytes()); // gid 1: 1 contour
        n_contour.extend_from_slice(&(-1i16).to_be_bytes()); // gid 2: composite

        let n_points = vec![4u8]; // gid 1 has 4 points in contour 0

        // Triplets for gid 1 (all on-curve -> bit 7 = 0):
        // pt 0: (+100, 0) -> code 11 (dx = +b0, dy = 0), b0 = 100
        // pt 1: (+400, 0) -> code 13 (dx = +(256 + b0), dy = 0), b0 = 144
        // pt 2: (0, +700) -> code 5  (dx = 0, dy = +(512 + b0)), b0 = 188
        // pt 3: (-400, 0) -> code 12 (dx = -(256 + b0), dy = 0), b0 = 144
        let flags_s = vec![11u8, 13, 5, 12];
        let glyph_s = vec![100u8, 144, 188, 144, 0]; // 4 triplet payload bytes + insn_len=0

        // Composite record for gid 2: flags = ARGS_ARE_XY_VALUES (0x0002), sub_gid = 1, dx = 50, dy = 20
        let mut comp_s = Vec::new();
        comp_s.extend_from_slice(&0x0002u16.to_be_bytes());
        comp_s.extend_from_slice(&1u16.to_be_bytes());
        comp_s.push(50u8);
        comp_s.push(20u8);

        // bboxStream: 4-byte bitmap with bit 2 set (0x20 = 0x80 >> 2) for composite gid 2 + explicit bbox
        let mut bbox_s = vec![0x20, 0x00, 0x00, 0x00];
        for v in [150i16, 20, 550, 720] {
            bbox_s.extend_from_slice(&v.to_be_bytes());
        }

        let mut t_glyf = Vec::new();
        t_glyf.extend_from_slice(&0u16.to_be_bytes()); // version
        t_glyf.extend_from_slice(&0u16.to_be_bytes()); // optionFlags
        t_glyf.extend_from_slice(&3u16.to_be_bytes()); // numGlyphs
        t_glyf.extend_from_slice(&0u16.to_be_bytes()); // indexFormat = 0 (short loca)
        t_glyf.extend_from_slice(&(n_contour.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&(n_points.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&(flags_s.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&(glyph_s.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&(comp_s.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&(bbox_s.len() as u32).to_be_bytes());
        t_glyf.extend_from_slice(&0u32.to_be_bytes()); // insn_sz = 0
        t_glyf.extend_from_slice(&n_contour);
        t_glyf.extend_from_slice(&n_points);
        t_glyf.extend_from_slice(&flags_s);
        t_glyf.extend_from_slice(&glyph_s);
        t_glyf.extend_from_slice(&comp_s);
        t_glyf.extend_from_slice(&bbox_s);

        // WOFF2 directory + Brotli stream
        let mut dir = Vec::new();
        let mut stream = Vec::new();
        let add_plain = |tag: &[u8; 4], bytes: &[u8], dir: &mut Vec<u8>, stream: &mut Vec<u8>| {
            dir.push(known_tag_index(tag)); // tv = 0
            encode_uint_base128(bytes.len() as u32, dir);
            stream.extend_from_slice(bytes);
        };
        add_plain(b"cmap", &cmap, &mut dir, &mut stream);
        add_plain(b"head", &head, &mut dir, &mut stream);
        add_plain(b"hhea", &hhea, &mut dir, &mut stream);
        add_plain(b"maxp", &maxp, &mut dir, &mut stream);

        // Transformed hmtx (tv = 1)
        dir.push((1u8 << 6) | known_tag_index(b"hmtx"));
        encode_uint_base128(12, &mut dir); // origLength
        encode_uint_base128(t_hmtx.len() as u32, &mut dir);
        stream.extend_from_slice(&t_hmtx);

        // Transformed glyf (tv = 0)
        dir.push(known_tag_index(b"glyf"));
        encode_uint_base128(256, &mut dir); // origLength hint
        encode_uint_base128(t_glyf.len() as u32, &mut dir);
        stream.extend_from_slice(&t_glyf);

        // Transformed loca (tv = 0, transformLength = 0)
        dir.push(known_tag_index(b"loca"));
        encode_uint_base128(8, &mut dir); // origLength
        encode_uint_base128(0, &mut dir); // transformLength = 0

        let br = compress_stream(&stream, HttpEncoding::Brotli);
        let total_len = 48 + dir.len() + br.len();
        let mut woff2 = Vec::with_capacity(total_len);
        woff2.extend_from_slice(b"wOF2");
        woff2.extend_from_slice(&SFNT_TRUETYPE_1.to_be_bytes());
        woff2.extend_from_slice(&(total_len as u32).to_be_bytes());
        woff2.extend_from_slice(&7u16.to_be_bytes());
        woff2.extend_from_slice(&0u16.to_be_bytes());
        woff2.extend_from_slice(&1024u32.to_be_bytes());
        woff2.extend_from_slice(&(br.len() as u32).to_be_bytes());
        woff2.extend_from_slice(&1u16.to_be_bytes());
        woff2.extend_from_slice(&0u16.to_be_bytes());
        woff2.extend_from_slice(&[0u8; 20]);
        woff2.extend_from_slice(&dir);
        woff2.extend_from_slice(&br);

        let unpacked = unpack_woff2(&woff2, WoffLimits::default()).expect("unpack transformed woff2");
        let metrics = SfntFontMetrics::from_sfnt_bytes(&unpacked).expect("sfnt metrics");
        assert!(!metrics.is_cff());
        assert!((metrics.char_advance_px('A', 20.0) - 13.0).abs() < 0.01);
        assert!((metrics.char_advance_px('B', 20.0) - 14.0).abs() < 0.01);

        let font = TrueTypeFont::from_bytes(woff2).expect("load transformed woff2 into TrueTypeFont");
        assert!(!font.is_cff());
        let mut fb = TileFramebuffer::new(128, 64, RgbaColor::WHITE);
        fb.draw_text_styled(8.0, 8.0, "AB", RgbaColor::BLACK, 36.0, Some(&font));
        let dark = fb
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[0] < 64)
            .count();
        assert!(dark >= 200, "expected >= 200 inked pixels for WOFF2 AB, got {dark}");
    }

    #[test]
    fn woff2_triplet_decoder_covers_all_code_ranges() {
        // Test representative entries from all 6 triplet families (0..9, 10..19, 20..83, 84..119, 120..123, 124..127).
        let mut p = 0;
        assert_eq!(decode_woff2_triplet(0x00, &[15], &mut p).unwrap(), (true, 0, -15));
        p = 0;
        assert_eq!(decode_woff2_triplet(0x80 | 11, &[42], &mut p).unwrap(), (false, 42, 0));
        p = 0;
        // code 23: c=3 (x+, y+, x_delta=1, y_delta=1), b0=0x23 -> dx=1+2=3, dy=1+3=4
        assert_eq!(decode_woff2_triplet(23, &[0x23], &mut p).unwrap(), (true, 3, 4));
        p = 0;
        // code 87: c=3 (x+, y+, grp=0 -> x_delta=1, y_delta=1), b0=9, b1=19 -> dx=10, dy=20
        assert_eq!(decode_woff2_triplet(87, &[9, 19], &mut p).unwrap(), (true, 10, 20));
        p = 0;
        // code 123: c=3 (x+, y+), 12-bit 0x123=291, 0x456=1110 -> bytes 0x12, 0x34, 0x56
        assert_eq!(decode_woff2_triplet(123, &[0x12, 0x34, 0x56], &mut p).unwrap(), (true, 0x123, 0x456));
        p = 0;
        // code 124: c=0 (x-, y-), 16-bit 0x0102=258, 0x0304=772
        assert_eq!(
            decode_woff2_triplet(124, &[0x01, 0x02, 0x03, 0x04], &mut p).unwrap(),
            (true, -258, -772)
        );
    }

    #[test]
    fn rejects_woff1_and_woff2_font_bombs_and_malformed_containers() {
        // 1. WOFF1 real zlib bomb: 512 KiB of zeros compressed to tiny zlib payload under 64 KiB cap.
        let bomb_raw = vec![0u8; 512 * 1024];
        let bomb_z = compress_stream(&bomb_raw, HttpEncoding::Deflate);
        assert!(bomb_z.len() < 4096);

        let mut w1_bomb = Vec::new();
        let total_len = 44 + 20 + align4(bomb_z.len()).unwrap();
        w1_bomb.extend_from_slice(b"wOFF");
        w1_bomb.extend_from_slice(&SFNT_OTTO.to_be_bytes());
        w1_bomb.extend_from_slice(&(total_len as u32).to_be_bytes());
        w1_bomb.extend_from_slice(&1u16.to_be_bytes());
        w1_bomb.extend_from_slice(&0u16.to_be_bytes());
        // Lie in header (claim 1024 totalSfntSize and 1024 origLength while zlib expands to 512 KiB).
        w1_bomb.extend_from_slice(&1024u32.to_be_bytes());
        w1_bomb.extend_from_slice(&1u16.to_be_bytes());
        w1_bomb.extend_from_slice(&0u16.to_be_bytes());
        w1_bomb.extend_from_slice(&[0u8; 20]);
        w1_bomb.extend_from_slice(b"CFF ");
        w1_bomb.extend_from_slice(&64u32.to_be_bytes());
        w1_bomb.extend_from_slice(&(bomb_z.len() as u32).to_be_bytes());
        w1_bomb.extend_from_slice(&(bomb_z.len().max(1024) as u32).to_be_bytes());
        w1_bomb.extend_from_slice(&0u32.to_be_bytes());
        w1_bomb.extend_from_slice(&bomb_z);
        pad4(&mut w1_bomb);
        let err = unpack_woff1(&w1_bomb, WoffLimits::default()).expect_err("reject zlib bomb");
        assert!(matches!(
            err,
            WoffError::DecompressFailed(_) | WoffError::TableSizeMismatch { .. } | WoffError::SizeLimitExceeded { .. }
        ));

        // 2. WOFF2 real Brotli bomb: 512 KiB zeros compressed to ~30 bytes under tight limit.
        let bomb_br = compress_stream(&bomb_raw, HttpEncoding::Brotli);
        assert!(bomb_br.len() < 1024);
        let mut dir = Vec::new();
        dir.push(known_tag_index(b"CFF "));
        encode_uint_base128(512 * 1024, &mut dir);
        let w2_len = 48 + dir.len() + bomb_br.len();
        let mut w2_bomb = Vec::new();
        w2_bomb.extend_from_slice(b"wOF2");
        w2_bomb.extend_from_slice(&SFNT_OTTO.to_be_bytes());
        w2_bomb.extend_from_slice(&(w2_len as u32).to_be_bytes());
        w2_bomb.extend_from_slice(&1u16.to_be_bytes());
        w2_bomb.extend_from_slice(&0u16.to_be_bytes());
        w2_bomb.extend_from_slice(&1024u32.to_be_bytes());
        w2_bomb.extend_from_slice(&(bomb_br.len() as u32).to_be_bytes());
        w2_bomb.extend_from_slice(&1u16.to_be_bytes());
        w2_bomb.extend_from_slice(&0u16.to_be_bytes());
        w2_bomb.extend_from_slice(&[0u8; 20]);
        w2_bomb.extend_from_slice(&dir);
        w2_bomb.extend_from_slice(&bomb_br);

        let tight = WoffLimits {
            max_unpacked_bytes: 64 * 1024,
            ..WoffLimits::default()
        };
        assert!(matches!(
            unpack_woff2(&w2_bomb, tight),
            Err(WoffError::SizeLimitExceeded { .. })
        ));
        // Even under default 32 MiB cap, 512 KiB from ~30 bytes exceeds 100x ratio cap!
        assert!(matches!(
            unpack_woff2(&w2_bomb, WoffLimits::default()),
            Err(WoffError::DecompressFailed(_))
        ));

        // 3. Malformed inputs: empty, unknown magic, non-minimal UIntBase128, truncated headers.
        assert_eq!(
            unpack_woff_to_sfnt(&[], WoffLimits::default()),
            Err(WoffError::EmptyInput)
        );
        assert_eq!(
            unpack_woff_to_sfnt(b"NOPE1234", WoffLimits::default()),
            Err(WoffError::UnsupportedSignature)
        );
        assert_eq!(
            unpack_font_to_sfnt(b"NOPE1234", WoffLimits::default()),
            Err(WoffError::UnsupportedSignature)
        );
        let mut pos = 0;
        assert!(read_uint_base128(&[0x80, 0x01], &mut pos).is_err());
        pos = 0;
        assert!(read_uint_base128(&[0x81, 0x80, 0x80, 0x80, 0x80, 0x01], &mut pos).is_err());

        // 4. Regression: >4095 tables rejected cleanly even if caller sets max_tables = u16::MAX.
        let huge_tables = (0..4096u32)
            .map(|i| (i.to_be_bytes(), Vec::new()))
            .collect();
        assert!(matches!(
            assemble_sfnt(SFNT_OTTO, huge_tables, 1024 * 1024),
            Err(WoffError::MalformedDirectory(_))
        ));
    }

    #[test]
    fn real_system_otf_roundtrips_through_woff1_and_woff2_pixel_identically() {
        let path = std::path::Path::new("/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf");
        if !path.is_file() {
            return;
        }
        let raw_otf = std::fs::read(path).expect("read system otf");
        let woff1 = pack_sfnt_as_woff1(&raw_otf);
        let woff2 = pack_sfnt_as_woff2_untransformed(&raw_otf);

        let f_raw = TrueTypeFont::from_bytes(raw_otf).expect("parse raw otf");
        let f_w1 = TrueTypeFont::from_bytes(woff1).expect("parse woff1 otf");
        let f_w2 = TrueTypeFont::from_bytes(woff2).expect("parse woff2 otf");

        let mut fb_raw = TileFramebuffer::new(240, 48, RgbaColor::WHITE);
        let mut fb_w1 = TileFramebuffer::new(240, 48, RgbaColor::WHITE);
        let mut fb_w2 = TileFramebuffer::new(240, 48, RgbaColor::WHITE);
        fb_raw.draw_text_styled(8.0, 8.0, "WOFF1+WOFF2", RgbaColor::BLACK, 24.0, Some(&f_raw));
        fb_w1.draw_text_styled(8.0, 8.0, "WOFF1+WOFF2", RgbaColor::BLACK, 24.0, Some(&f_w1));
        fb_w2.draw_text_styled(8.0, 8.0, "WOFF1+WOFF2", RgbaColor::BLACK, 24.0, Some(&f_w2));

        assert_eq!(fb_raw.pixels, fb_w1.pixels);
        assert_eq!(fb_raw.pixels, fb_w2.pixels);
        assert!(fb_w2.pixels.as_chunks::<4>().0.iter().any(|p| p[0] < 128));
    }
}
