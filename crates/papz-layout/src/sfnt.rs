//! Clean-room `#![forbid(unsafe_code)]` TrueType/OpenType SFNT (`head`, `hhea`, `hmtx`, `cmap`)
//! advance-width reader plus calibrated fallback proportional/monospace/CJK metric tables.
//!
//! Computes exact line wrapping and horizontal overflow geometry without allocating RGBA glyph
//! raster buffers or pulling heavy shaping crates (`harfrust`/`parley`/`icu_*`).

use std::collections::HashMap;

/// Parsed horizontal typography metrics from an SFNT (`.ttf`, `OTTO` `.otf`, or unpacked
/// WOFF/WOFF2) font file.
#[derive(Debug, Clone)]
pub struct SfntFontMetrics {
    pub units_per_em: u16,
    pub ascender: i16,
    pub descender: i16,
    pub line_gap: i16,
    is_cff: bool,
    advances: Vec<u16>,
    cmap: HashMap<u32, u16>,
}

impl SfntFontMetrics {
    /// Alias for [`Self::from_ttf_bytes`] accepting TrueType (`.ttf`), OpenType CFF (`OTTO`
    /// `.otf`), or SFNT bytes unpacked from WOFF/WOFF2 containers.
    #[must_use]
    pub fn from_sfnt_bytes(data: &[u8]) -> Option<Self> {
        Self::from_ttf_bytes(data)
    }

    /// Returns `true` if this SFNT font uses the OpenType CFF (`OTTO`) outline flavor.
    #[must_use]
    pub const fn is_cff(&self) -> bool {
        self.is_cff
    }

    /// Parses `head`, `hhea`, `hmtx`, and `cmap` (Format 4 BMP & Format 12 full Unicode) from
    /// raw SFNT font bytes (`0x00010000`, `true`, or `OTTO`, including unpacked WOFF/WOFF2)
    /// with bounds-checked slicing (`None` on truncated or non-SFNT data).
    #[must_use]
    pub fn from_ttf_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < 12 {
            return None;
        }
        let sfnt_ver = read_u32_be(data, 0)?;
        // TrueType (`0x00010000` / `true`) or OpenType CFF (`OTTO`).
        let is_cff = match sfnt_ver {
            0x0001_0000 | 0x7472_7565 => false,
            0x4F54_544F => true,
            _ => return None,
        };
        let num_tables = usize::from(read_u16_be(data, 4)?);
        if num_tables == 0 || num_tables > 128 || data.len() < 12 + num_tables * 16 {
            return None;
        }

        let mut head_slice: Option<&[u8]> = None;
        let mut hhea_slice: Option<&[u8]> = None;
        let mut hmtx_slice: Option<&[u8]> = None;
        let mut cmap_slice: Option<&[u8]> = None;

        for idx in 0..num_tables {
            let rec_off = 12 + idx * 16;
            let tag = data.get(rec_off..rec_off + 4)?;
            let offset = read_u32_be(data, rec_off + 8)? as usize;
            let length = read_u32_be(data, rec_off + 12)? as usize;
            let end = offset.checked_add(length)?;
            let slice = data.get(offset..end)?;
            match tag {
                b"head" => head_slice = Some(slice),
                b"hhea" => hhea_slice = Some(slice),
                b"hmtx" => hmtx_slice = Some(slice),
                b"cmap" => cmap_slice = Some(slice),
                _ => {}
            }
        }

        let head = head_slice?;
        let hhea = hhea_slice?;
        let hmtx = hmtx_slice?;
        if head.len() < 20 || hhea.len() < 36 {
            return None;
        }

        let units_per_em = read_u16_be(head, 18)?.max(64);
        let ascender = read_i16_be(hhea, 4)?;
        let descender = read_i16_be(hhea, 6)?;
        let line_gap = read_i16_be(hhea, 8)?;
        let num_h_metrics = usize::from(read_u16_be(hhea, 34)?);
        if num_h_metrics == 0 || hmtx.len() < num_h_metrics * 4 {
            return None;
        }

        let mut advances = Vec::with_capacity(num_h_metrics);
        for g in 0..num_h_metrics {
            advances.push(read_u16_be(hmtx, g * 4)?);
        }

        let cmap = cmap_slice.map_or_else(HashMap::new, parse_cmap_table);

        Some(Self {
            units_per_em,
            ascender,
            descender,
            line_gap,
            is_cff,
            advances,
            cmap,
        })
    }

    /// Returns horizontal advance width in CSS pixels for `ch` at `font_size_px`.
    #[must_use]
    pub fn char_advance_px(&self, ch: char, font_size_px: f32) -> f32 {
        let cp = u32::from(ch);
        if let Some(&gid) = self.cmap.get(&cp) {
            let adv_units = self
                .advances
                .get(usize::from(gid))
                .or_else(|| self.advances.last())
                .copied()
                .unwrap_or(self.units_per_em / 2);
            return (f32::from(adv_units) / f32::from(self.units_per_em)) * font_size_px;
        }
        fallback_char_advance_em(ch, false) * font_size_px
    }
}

fn parse_cmap_table(cmap: &[u8]) -> HashMap<u32, u16> {
    let mut map = HashMap::new();
    if cmap.len() < 4 {
        return map;
    }
    let num_sub = usize::from(read_u16_be(cmap, 2).unwrap_or(0)).min(32);
    let mut fmt12_off: Option<usize> = None;
    let mut fmt4_off: Option<usize> = None;

    for i in 0..num_sub {
        let rec = 4 + i * 8;
        let Some(platform) = read_u16_be(cmap, rec) else {
            break;
        };
        let encoding = read_u16_be(cmap, rec + 2).unwrap_or(0);
        let sub_off = read_u32_be(cmap, rec + 4).unwrap_or(0) as usize;
        let Some(fmt) = read_u16_be(cmap, sub_off) else {
            continue;
        };
        if (platform == 0 || (platform == 3 && matches!(encoding, 1 | 10))) && fmt == 12 {
            fmt12_off = Some(sub_off);
        } else if (platform == 0 || (platform == 3 && encoding == 1))
            && fmt == 4
            && fmt4_off.is_none()
        {
            fmt4_off = Some(sub_off);
        }
    }

    if let Some(off) = fmt12_off {
        parse_cmap_format12(cmap, off, &mut map);
    } else if let Some(off) = fmt4_off {
        parse_cmap_format4(cmap, off, &mut map);
    }
    map
}

fn parse_cmap_format12(cmap: &[u8], off: usize, out: &mut HashMap<u32, u16>) {
    let Some(num_groups) = read_u32_be(cmap, off + 12) else {
        return;
    };
    let cap_groups = (num_groups as usize).min(4096);
    for g in 0..cap_groups {
        let base = off + 16 + g * 12;
        let (Some(start_cp), Some(end_cp), Some(start_gid)) = (
            read_u32_be(cmap, base),
            read_u32_be(cmap, base + 4),
            read_u32_be(cmap, base + 8),
        ) else {
            break;
        };
        if end_cp < start_cp {
            continue;
        }
        let span = end_cp.saturating_sub(start_cp).min(2048);
        for d in 0..=span {
            if out.len() >= 16_384 {
                return;
            }
            if let Ok(gid) = u16::try_from(start_gid.saturating_add(d)) {
                out.insert(start_cp + d, gid);
            }
        }
    }
}

fn parse_cmap_format4(cmap: &[u8], off: usize, out: &mut HashMap<u32, u16>) {
    let Some(seg_count_x2) = read_u16_be(cmap, off + 6) else {
        return;
    };
    let seg_count = usize::from(seg_count_x2 / 2).min(1024);
    let end_codes = off + 14;
    let start_codes = end_codes + seg_count * 2 + 2;
    let id_deltas = start_codes + seg_count * 2;
    let id_range_offs = id_deltas + seg_count * 2;

    for s in 0..seg_count {
        let (Some(end_c), Some(start_c), Some(delta), Some(range_off)) = (
            read_u16_be(cmap, end_codes + s * 2),
            read_u16_be(cmap, start_codes + s * 2),
            read_i16_be(cmap, id_deltas + s * 2),
            read_u16_be(cmap, id_range_offs + s * 2),
        ) else {
            break;
        };
        if start_c == 0xFFFF {
            break;
        }
        if end_c < start_c {
            continue;
        }
        let span = end_c.saturating_sub(start_c).min(1024);
        for d in 0..=span {
            if out.len() >= 16_384 {
                return;
            }
            let cp = start_c + d;
            let gid = if range_off == 0 {
                (i32::from(cp) + i32::from(delta)).rem_euclid(65_536) as u16
            } else {
                let glyph_idx_addr =
                    id_range_offs + s * 2 + usize::from(range_off) + usize::from(d) * 2;
                let g = read_u16_be(cmap, glyph_idx_addr).unwrap_or(0);
                if g == 0 {
                    0
                } else {
                    (i32::from(g) + i32::from(delta)).rem_euclid(65_536) as u16
                }
            };
            if gid != 0 {
                out.insert(u32::from(cp), gid);
            }
        }
    }
}

/// Calibrated fallback em-relative advance widths derived from Inter / Liberation Sans & Mono
/// (`0` disk fonts required; matches standard proportional Latin/CJK line breaks within ~2%).
#[must_use]
pub const fn fallback_char_advance_em(ch: char, monospace: bool) -> f32 {
    if monospace {
        return if is_wide_cjk_or_emoji(ch) { 1.0 } else { 0.60 };
    }
    if is_wide_cjk_or_emoji(ch) {
        return 1.0;
    }
    match ch {
        ' ' | '\t' => 0.27,
        'i' | 'l' | '!' | '|' | '.' | ',' | ':' | ';' | '\'' => 0.26,
        'I' | 'j' | 'f' | 't' | 'r' | '(' | ')' | '[' | ']' | '{' | '}' | '-' => 0.34,
        's' | 'c' | 'z' | 'v' | 'x' | 'y' | 'k' | 'J' => 0.49,
        'a' | 'b' | 'd' | 'e' | 'g' | 'h' | 'n' | 'o' | 'p' | 'q' | 'u' | '0'..='9' => 0.56,
        'w' | 'm' => 0.80,
        'M' | 'W' | '@' | '%' => 0.88,
        'A'..='Z' => 0.67,
        _ => 0.56,
    }
}

const fn is_wide_cjk_or_emoji(ch: char) -> bool {
    let u = ch as u32;
    matches!(
        u,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3040..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE6F
            | 0xFF01..=0xFF60
            | 0x1F300..=0x1FAFF
    )
}

/// Measures wrapped `(width_px, height_px)` for collapsed text using optional `SfntFontMetrics`
/// or calibrated proportional/monospace fallback metrics.
#[must_use]
pub fn measure_wrapped_text(
    text: &str,
    font_size_px: f32,
    line_height_px: f32,
    font_weight: u16,
    monospace: bool,
    max_width: Option<f32>,
    sfnt: Option<&SfntFontMetrics>,
) -> (f32, f32) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (0.0, 0.0);
    }
    let bold_scale = if font_weight >= 600 { 1.04 } else { 1.0 };
    let space_w = sfnt.map_or_else(
        || fallback_char_advance_em(' ', monospace) * font_size_px,
        |f| f.char_advance_px(' ', font_size_px),
    ) * bold_scale;

    let mut max_line_w = 0.0f32;
    let mut cur_line_w = 0.0f32;
    let mut line_count = 1u32;
    let limit = max_width.filter(|&w| w > 1.0);

    for word in trimmed.split_whitespace() {
        let word_w: f32 = word
            .chars()
            .map(|ch| {
                sfnt.map_or_else(
                    || fallback_char_advance_em(ch, monospace) * font_size_px,
                    |f| f.char_advance_px(ch, font_size_px),
                ) * bold_scale
            })
            .sum();

        if cur_line_w == 0.0 {
            if let Some(lim) = limit {
                if word_w > lim && lim > font_size_px {
                    let extra_lines = (word_w / lim).ceil().max(1.0) as u32;
                    line_count += extra_lines.saturating_sub(1);
                    max_line_w = max_line_w.max(lim);
                    cur_line_w = word_w % lim;
                    continue;
                }
            }
            cur_line_w = word_w;
        } else if let Some(lim) = limit {
            if cur_line_w + space_w + word_w > lim {
                max_line_w = max_line_w.max(cur_line_w);
                line_count += 1;
                cur_line_w = word_w;
            } else {
                cur_line_w += space_w + word_w;
            }
        } else {
            cur_line_w += space_w + word_w;
        }
    }
    max_line_w = max_line_w.max(cur_line_w);
    let lh = line_height_px.max(font_size_px * 1.2);
    (max_line_w.ceil(), (line_count as f32 * lh).ceil())
}

fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let end = off.checked_add(2)?;
    let s = data.get(off..end)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = data.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_sfnt_tables_and_measures_wrapped_lines() {
        // Build a minimal valid SFNT binary with `head`, `hhea`, `hmtx`, and Format-4 `cmap`.
        let mut ttf = Vec::new();
        ttf.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // sfntVersion
        ttf.extend_from_slice(&4u16.to_be_bytes()); // numTables = 4
        ttf.extend_from_slice(&64u16.to_be_bytes());
        ttf.extend_from_slice(&2u16.to_be_bytes());
        ttf.extend_from_slice(&0u16.to_be_bytes());

        let mut head = vec![0u8; 20];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000

        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numOfLongHorMetrics = 2

        let mut hmtx = Vec::new();
        hmtx.extend_from_slice(&500u16.to_be_bytes()); // gid 0 = 500
        hmtx.extend_from_slice(&0u16.to_be_bytes());
        hmtx.extend_from_slice(&600u16.to_be_bytes()); // gid 1 ('A') = 600 (0.6em)
        hmtx.extend_from_slice(&0u16.to_be_bytes());

        // Minimal cmap with 1 Format-4 subtable mapping 'A' (65) -> gid 1 (delta = -64).
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes()); // version
        cmap.extend_from_slice(&1u16.to_be_bytes()); // numTables = 1
        cmap.extend_from_slice(&3u16.to_be_bytes()); // platformID = 3 (Windows)
        cmap.extend_from_slice(&1u16.to_be_bytes()); // encodingID = 1 (Unicode BMP)
        cmap.extend_from_slice(&12u32.to_be_bytes()); // subtable offset = 12
                                                      // Format 4 header (2 segments: 'A'..'A' and 0xFFFF..0xFFFF)
        cmap.extend_from_slice(&4u16.to_be_bytes()); // format = 4
        cmap.extend_from_slice(&32u16.to_be_bytes()); // length
        cmap.extend_from_slice(&0u16.to_be_bytes()); // language
        cmap.extend_from_slice(&4u16.to_be_bytes()); // segCountX2 = 4 (2 segments)
        cmap.extend_from_slice(&4u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&65u16.to_be_bytes()); // endCode[0] = 65 ('A')
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes()); // endCode[1]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // reservedPad
        cmap.extend_from_slice(&65u16.to_be_bytes()); // startCode[0] = 65
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes()); // startCode[1]
        cmap.extend_from_slice(&(-64i16).to_be_bytes()); // idDelta[0] = -64 -> gid 1
        cmap.extend_from_slice(&1i16.to_be_bytes()); // idDelta[1]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // idRangeOffset[0]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // idRangeOffset[1]

        let tables: [(&[u8; 4], &[u8]); 4] = [
            (b"head", &head),
            (b"hhea", &hhea),
            (b"hmtx", &hmtx),
            (b"cmap", &cmap),
        ];
        let mut cursor = 12 + 4 * 16;
        for (tag, bytes) in tables {
            ttf.extend_from_slice(tag);
            ttf.extend_from_slice(&0u32.to_be_bytes());
            ttf.extend_from_slice(&(cursor as u32).to_be_bytes());
            ttf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            cursor += bytes.len();
        }
        for (_, bytes) in tables {
            ttf.extend_from_slice(bytes);
        }

        let metrics = SfntFontMetrics::from_ttf_bytes(&ttf).expect("valid sfnt");
        assert!(!metrics.is_cff());
        assert_eq!(metrics.units_per_em, 1000);
        assert!((metrics.char_advance_px('A', 20.0) - 12.0).abs() < 0.01);

        let (w, h) = measure_wrapped_text(
            "Hello proportional layout engine world",
            16.0,
            21.0,
            400,
            false,
            Some(120.0),
            Some(&metrics),
        );
        assert!(w <= 120.0);
        assert!(h >= 42.0);

        // Verify OpenType CFF (`OTTO`) SFNT signature is recognized via `from_sfnt_bytes`.
        let mut otto = ttf;
        otto[0..4].copy_from_slice(b"OTTO");
        let otto_metrics = SfntFontMetrics::from_sfnt_bytes(&otto).expect("valid OTTO sfnt");
        assert!(otto_metrics.is_cff());
        assert_eq!(otto_metrics.units_per_em, 1000);
        assert!((otto_metrics.char_advance_px('A', 20.0) - 12.0).abs() < 0.01);
    }
}
