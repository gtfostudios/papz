//! Clean-room `#![forbid(unsafe_code)]` TrueType (`glyf`/`loca`) and OpenType CFF (`OTTO` /
//! `CFF `) outline parser (with automatic WOFF 1.0 / WOFF 2.0 container unpacking), exact
//! signed-area analytic scanline coverage rasterizer, and `128 KiB` subpixel glyph alpha-mask
//! atlas cache.
//!
//! Zero external font/shaping crates: renders crisp anti-aliased outlines whenever a host `.ttf`
//! or `.otf` font is discovered (or provided via `PAPZ_FONT_PATH`), while preserving `papz-paint`'s
//! zero-font 5x7 bitmap glyph fallback on minimal container images.

use crate::cff::CffTable;
use crate::woff::{is_woff1, is_woff2, unpack_woff_to_sfnt, WoffLimits};
use papz_style::RgbaColor;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

static NEXT_FONT_ID: AtomicU32 = AtomicU32::new(1);
const MAX_ATLAS_BYTES: usize = 128 * 1024;

const ON_CURVE_POINT: u8 = 0x01;
const X_SHORT_VECTOR: u8 = 0x02;
const Y_SHORT_VECTOR: u8 = 0x04;
const REPEAT_FLAG: u8 = 0x08;
const X_IS_SAME_OR_POSITIVE_X_SHORT: u8 = 0x10;
const Y_IS_SAME_OR_POSITIVE_Y_SHORT: u8 = 0x20;

const ARG_1_AND_2_ARE_WORDS: u16 = 0x0001;
const ARGS_ARE_XY_VALUES: u16 = 0x0002;
const WE_HAVE_A_SCALE: u16 = 0x0008;
const MORE_COMPONENTS: u16 = 0x0020;
const WE_HAVE_AN_X_AND_Y_SCALE: u16 = 0x0040;
const WE_HAVE_A_TWO_BY_TWO: u16 = 0x0080;

const MAX_GLYPH_POINTS: usize = 2048;
const MAX_COMPOSITE_DEPTH: u8 = 4;
const MAX_TOTAL_COMPOSITE_COMPONENTS: usize = 64;
pub(crate) const MAX_TOTAL_GLYPH_EDGES: usize = 8_192;

const SYSTEM_TTF_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf",
    "/usr/share/fonts/opentype/noto/NotoSans-Regular.otf",
    "/usr/share/fonts/OTF/DejaVuSans.otf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "C:\\Windows\\Fonts\\arial.ttf",
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct OutlineEdge {
    pub(crate) x0: f32,
    pub(crate) y0: f32,
    pub(crate) x1: f32,
    pub(crate) y1: f32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Affine2d {
    pub(crate) a: f32,
    pub(crate) b: f32,
    pub(crate) c: f32,
    pub(crate) d: f32,
    pub(crate) dx: f32,
    pub(crate) dy: f32,
}

impl Affine2d {
    pub(crate) const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        dx: 0.0,
        dy: 0.0,
    };

    #[inline]
    pub(crate) fn apply(self, x: f32, y: f32) -> (f32, f32) {
        (
            self.a * x + self.c * y + self.dx,
            self.b * x + self.d * y + self.dy,
        )
    }

    #[inline]
    pub(crate) fn compose(self, child: Self) -> Self {
        let (dx, dy) = self.apply(child.dx, child.dy);
        Self {
            a: self.a * child.a + self.c * child.b,
            b: self.b * child.a + self.d * child.b,
            c: self.a * child.c + self.c * child.d,
            d: self.b * child.c + self.d * child.d,
            dx,
            dy,
        }
    }
}

#[derive(Debug, Clone)]
enum FontOutlines {
    TrueType {
        long_loca: bool,
        loca_range: (usize, usize),
        glyf_range: (usize, usize),
    },
    Cff {
        cff_range: (usize, usize),
        cff: CffTable,
    },
}

/// Parsed TrueType (`.ttf`), OpenType CFF (`OTTO` / `.otf`), or unpacked WOFF/WOFF2 font holding
/// `cmap`, `hmtx`, and either `loca`/`glyf` or `CFF ` outline tables.
#[derive(Debug, Clone)]
pub struct TrueTypeFont {
    pub(crate) font_id: u32,
    data: Vec<u8>,
    pub units_per_em: u16,
    pub ascender: i16,
    pub descender: i16,
    num_glyphs: u16,
    outlines: FontOutlines,
    advances: Vec<u16>,
    cmap: HashMap<u32, u16>,
}

/// Lazily loads and caches a host TrueType `.ttf` font (`PAPZ_FONT_PATH` or standard OS font paths).
#[must_use]
pub fn system_default_truetype_font() -> Option<&'static TrueTypeFont> {
    static FONT_CACHE: OnceLock<Option<TrueTypeFont>> = OnceLock::new();
    FONT_CACHE
        .get_or_init(|| {
            if let Ok(custom) = std::env::var("PAPZ_FONT_PATH") {
                if !custom.trim().is_empty() {
                    if let Some(f) = TrueTypeFont::from_file(Path::new(custom.trim())) {
                        return Some(f);
                    }
                }
            }
            for candidate in SYSTEM_TTF_CANDIDATES {
                if let Some(f) = TrueTypeFont::from_file(Path::new(candidate)) {
                    return Some(f);
                }
            }
            None
        })
        .as_ref()
}

impl TrueTypeFont {
    /// Loads and validates a `.ttf`, `.otf` (`OTTO`), `.woff`, or `.woff2` file from disk
    /// (capped at 16 MiB).
    #[must_use]
    pub fn from_file(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        Self::from_bytes(bytes)
    }

    /// Parses SFNT (`.ttf` / `OTTO` `.otf`), WOFF 1.0 (`wOFF`), or WOFF 2.0 (`wOF2`) font bytes.
    #[must_use]
    pub fn from_bytes(raw: Vec<u8>) -> Option<Self> {
        // 1. Unpack WOFF1/WOFF2 container bytes into standard SFNT when applicable.
        let data = if is_woff1(&raw) || is_woff2(&raw) {
            unpack_woff_to_sfnt(&raw, WoffLimits::default()).ok()?
        } else {
            raw
        };

        if data.len() < 12 {
            return None;
        }
        let sfnt_ver = read_u32_be(&data, 0)?;
        // TrueType (`0x00010000` / `true`) or OpenType CFF (`OTTO`).
        let is_otto = match sfnt_ver {
            0x0001_0000 | 0x7472_7565 => false,
            0x4F54_544F => true,
            _ => return None,
        };
        let num_tables = usize::from(read_u16_be(&data, 4)?);
        if num_tables == 0 || num_tables > 128 || data.len() < 12 + num_tables * 16 {
            return None;
        }

        let mut head_r = None;
        let mut maxp_r = None;
        let mut hhea_r = None;
        let mut hmtx_r = None;
        let mut cmap_r = None;
        let mut loca_r = None;
        let mut glyf_r = None;
        let mut cff_r = None;

        for idx in 0..num_tables {
            let rec_off = 12 + idx * 16;
            let tag = data.get(rec_off..rec_off + 4)?;
            let offset = read_u32_be(&data, rec_off + 8)? as usize;
            let length = read_u32_be(&data, rec_off + 12)? as usize;
            let end = offset.checked_add(length)?;
            if end > data.len() {
                return None;
            }
            match tag {
                b"head" => head_r = Some((offset, end)),
                b"maxp" => maxp_r = Some((offset, end)),
                b"hhea" => hhea_r = Some((offset, end)),
                b"hmtx" => hmtx_r = Some((offset, end)),
                b"cmap" => cmap_r = Some((offset, end)),
                b"loca" => loca_r = Some((offset, end)),
                b"glyf" => glyf_r = Some((offset, end)),
                b"CFF " => cff_r = Some((offset, end)),
                _ => {}
            }
        }

        let head = &data[head_r?.0..head_r?.1];
        let maxp = &data[maxp_r?.0..maxp_r?.1];
        let hhea = &data[hhea_r?.0..hhea_r?.1];
        let hmtx = &data[hmtx_r?.0..hmtx_r?.1];

        if head.len() < 54 || maxp.len() < 6 || hhea.len() < 36 {
            return None;
        }
        let units_per_em = read_u16_be(head, 18)?.max(64);
        let maxp_glyphs = read_u16_be(maxp, 4)?;
        if maxp_glyphs == 0 {
            return None;
        }

        // 2. Validate outline tables for TrueType (`loca`+`glyf`) or OpenType CFF (`CFF `).
        let (outlines, num_glyphs) = if is_otto {
            let cff_range = cff_r?;
            let cff = CffTable::parse(&data[cff_range.0..cff_range.1], units_per_em)?;
            let ng = maxp_glyphs.min(cff.num_glyphs);
            if ng == 0 {
                return None;
            }
            (FontOutlines::Cff { cff_range, cff }, ng)
        } else {
            let loca_range = loca_r?;
            let glyf_range = glyf_r?;
            let loc_fmt = read_i16_be(head, 50)?;
            if !matches!(loc_fmt, 0 | 1) {
                return None;
            }
            let long_loca = loc_fmt == 1;
            let needed_loca = (usize::from(maxp_glyphs) + 1) * if long_loca { 4 } else { 2 };
            if loca_range.1 - loca_range.0 < needed_loca {
                return None;
            }
            (
                FontOutlines::TrueType {
                    long_loca,
                    loca_range,
                    glyf_range,
                },
                maxp_glyphs,
            )
        };

        let ascender = read_i16_be(hhea, 4)?;
        let descender = read_i16_be(hhea, 6)?;
        let num_h_metrics = usize::from(read_u16_be(hhea, 34)?);
        if num_h_metrics == 0 || hmtx.len() < num_h_metrics * 4 {
            return None;
        }
        let mut advances = Vec::with_capacity(num_h_metrics);
        for g in 0..num_h_metrics {
            advances.push(read_u16_be(hmtx, g * 4)?);
        }

        let cmap = cmap_r
            .map(|(s, e)| parse_cmap_table(&data[s..e]))
            .unwrap_or_default();

        Some(Self {
            font_id: NEXT_FONT_ID.fetch_add(1, Ordering::Relaxed),
            data,
            units_per_em,
            ascender,
            descender,
            num_glyphs,
            outlines,
            advances,
            cmap,
        })
    }

    /// Returns `true` when this font uses OpenType CFF (`OTTO` / `CFF `) cubic outlines.
    #[must_use]
    pub fn is_cff(&self) -> bool {
        matches!(self.outlines, FontOutlines::Cff { .. })
    }

    /// Returns the underlying standard SFNT bytes (already unpacked if loaded from WOFF/WOFF2).
    #[must_use]
    pub fn sfnt_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Maps a Unicode scalar value to a TrueType glyph index (`0` if unmapped).
    #[must_use]
    pub fn glyph_id(&self, ch: char) -> u16 {
        self.cmap.get(&u32::from(ch)).copied().unwrap_or(0)
    }

    /// Horizontal advance width in CSS pixels for `ch` at `font_size_px`.
    #[must_use]
    pub fn char_advance_px(&self, ch: char, font_size_px: f32) -> f32 {
        let gid = self.glyph_id(ch);
        self.glyph_advance_px(gid, font_size_px)
    }

    #[must_use]
    pub fn glyph_advance_px(&self, gid: u16, font_size_px: f32) -> f32 {
        let units = self
            .advances
            .get(usize::from(gid))
            .or_else(|| self.advances.last())
            .copied()
            .unwrap_or(self.units_per_em / 2);
        (f32::from(units) / f32::from(self.units_per_em)) * font_size_px
    }

    fn glyph_slice(
        &self,
        gid: u16,
        long_loca: bool,
        loca_range: (usize, usize),
        glyf_range: (usize, usize),
    ) -> Option<&[u8]> {
        if gid >= self.num_glyphs {
            return None;
        }
        let loca = &self.data[loca_range.0..loca_range.1];
        let idx = usize::from(gid);
        let (start, end) = if long_loca {
            (
                read_u32_be(loca, idx * 4)? as usize,
                read_u32_be(loca, (idx + 1) * 4)? as usize,
            )
        } else {
            (
                usize::from(read_u16_be(loca, idx * 2)?) * 2,
                usize::from(read_u16_be(loca, (idx + 1) * 2)?) * 2,
            )
        };
        if start >= end {
            return Some(&[]);
        }
        let glyf = &self.data[glyf_range.0..glyf_range.1];
        glyf.get(start..end)
    }

    fn collect_glyph_edges(
        &self,
        gid: u16,
        xf: Affine2d,
        depth: u8,
        comp_budget: &mut usize,
        edges: &mut Vec<OutlineEdge>,
    ) -> bool {
        if gid >= self.num_glyphs || depth > MAX_COMPOSITE_DEPTH || edges.len() >= MAX_TOTAL_GLYPH_EDGES {
            return false;
        }
        match &self.outlines {
            FontOutlines::Cff { cff_range, cff } => {
                cff.collect_glyph_edges(&self.data[cff_range.0..cff_range.1], gid, xf, edges)
            }
            FontOutlines::TrueType {
                long_loca,
                loca_range,
                glyf_range,
            } => {
                let Some(slice) = self.glyph_slice(gid, *long_loca, *loca_range, *glyf_range) else {
                    return false;
                };
                if slice.is_empty() {
                    return true;
                }
                if slice.len() < 10 {
                    return false;
                }
                let Some(num_contours) = read_i16_be(slice, 0) else {
                    return false;
                };
                if num_contours >= 0 {
                    self.decode_simple_glyph(slice, num_contours as usize, xf, edges)
                } else {
                    self.decode_composite_glyph(slice, xf, depth, comp_budget, edges)
                }
            }
        }
    }

    fn decode_simple_glyph(
        &self,
        slice: &[u8],
        num_contours: usize,
        xf: Affine2d,
        edges: &mut Vec<OutlineEdge>,
    ) -> bool {
        if num_contours == 0 {
            return true;
        }
        if num_contours > 256 || slice.len() < 10 + num_contours * 2 + 2 {
            return false;
        }
        let mut end_pts = Vec::with_capacity(num_contours);
        for c in 0..num_contours {
            let Some(ep) = read_u16_be(slice, 10 + c * 2) else {
                return false;
            };
            end_pts.push(usize::from(ep));
        }
        for w in end_pts.windows(2) {
            if w[1] < w[0] {
                return false;
            }
        }
        let num_points = end_pts[num_contours - 1] + 1;
        if num_points > MAX_GLYPH_POINTS {
            return false;
        }

        let insn_off = 10 + num_contours * 2;
        let Some(insn_len) = read_u16_be(slice, insn_off).map(usize::from) else {
            return false;
        };
        let mut pos = insn_off + 2 + insn_len;
        if pos > slice.len() {
            return false;
        }

        // 1. Unpack run-length encoded point flags.
        let mut flags = Vec::with_capacity(num_points);
        while flags.len() < num_points {
            let Some(&fl) = slice.get(pos) else {
                return false;
            };
            pos += 1;
            flags.push(fl);
            if (fl & REPEAT_FLAG) != 0 {
                let Some(&rep) = slice.get(pos) else {
                    return false;
                };
                pos += 1;
                let extra = usize::from(rep).min(num_points - flags.len());
                for _ in 0..extra {
                    flags.push(fl);
                }
            }
        }

        // 2. Decode delta-encoded X coordinates.
        let mut xs = Vec::with_capacity(num_points);
        let mut cur_x: i32 = 0;
        for &fl in &flags {
            if (fl & X_SHORT_VECTOR) != 0 {
                let Some(&dx) = slice.get(pos) else {
                    return false;
                };
                pos += 1;
                if (fl & X_IS_SAME_OR_POSITIVE_X_SHORT) != 0 {
                    cur_x += i32::from(dx);
                } else {
                    cur_x -= i32::from(dx);
                }
            } else if (fl & X_IS_SAME_OR_POSITIVE_X_SHORT) == 0 {
                let Some(dx) = read_i16_be(slice, pos) else {
                    return false;
                };
                pos += 2;
                cur_x += i32::from(dx);
            }
            xs.push(cur_x as f32);
        }

        // 3. Decode delta-encoded Y coordinates.
        let mut ys = Vec::with_capacity(num_points);
        let mut cur_y: i32 = 0;
        for &fl in &flags {
            if (fl & Y_SHORT_VECTOR) != 0 {
                let Some(&dy) = slice.get(pos) else {
                    return false;
                };
                pos += 1;
                if (fl & Y_IS_SAME_OR_POSITIVE_Y_SHORT) != 0 {
                    cur_y += i32::from(dy);
                } else {
                    cur_y -= i32::from(dy);
                }
            } else if (fl & Y_IS_SAME_OR_POSITIVE_Y_SHORT) == 0 {
                let Some(dy) = read_i16_be(slice, pos) else {
                    return false;
                };
                pos += 2;
                cur_y += i32::from(dy);
            }
            ys.push(cur_y as f32);
        }

        // 4. Flatten closed contours (with TrueType implicit midpoints) into directed line edges.
        let mut contour_start = 0usize;
        for &contour_end in &end_pts {
            if contour_end >= num_points || contour_end < contour_start {
                return false;
            }
            if edges.len() >= MAX_TOTAL_GLYPH_EDGES {
                return false;
            }
            flatten_contour(
                &xs[contour_start..=contour_end],
                &ys[contour_start..=contour_end],
                &flags[contour_start..=contour_end],
                xf,
                edges,
            );
            contour_start = contour_end + 1;
        }
        edges.len() <= MAX_TOTAL_GLYPH_EDGES
    }

    fn decode_composite_glyph(
        &self,
        slice: &[u8],
        parent_xf: Affine2d,
        depth: u8,
        comp_budget: &mut usize,
        edges: &mut Vec<OutlineEdge>,
    ) -> bool {
        let mut pos = 10usize;
        loop {
            if *comp_budget == 0 {
                return false;
            }
            *comp_budget -= 1;
            let (Some(flags), Some(sub_gid)) =
                (read_u16_be(slice, pos), read_u16_be(slice, pos + 2))
            else {
                return false;
            };
            pos += 4;

            let (dx, dy) = if (flags & ARG_1_AND_2_ARE_WORDS) != 0 {
                let (Some(a1), Some(a2)) = (read_i16_be(slice, pos), read_i16_be(slice, pos + 2))
                else {
                    return false;
                };
                pos += 4;
                if (flags & ARGS_ARE_XY_VALUES) != 0 {
                    (f32::from(a1), f32::from(a2))
                } else {
                    (0.0, 0.0)
                }
            } else {
                let (Some(&b1), Some(&b2)) = (slice.get(pos), slice.get(pos + 1)) else {
                    return false;
                };
                pos += 2;
                if (flags & ARGS_ARE_XY_VALUES) != 0 {
                    (f32::from(b1 as i8), f32::from(b2 as i8))
                } else {
                    (0.0, 0.0)
                }
            };

            let mut local = Affine2d {
                dx,
                dy,
                ..Affine2d::IDENTITY
            };
            if (flags & WE_HAVE_A_SCALE) != 0 {
                let Some(s) = read_f2dot14(slice, pos) else {
                    return false;
                };
                pos += 2;
                local.a = s;
                local.d = s;
            } else if (flags & WE_HAVE_AN_X_AND_Y_SCALE) != 0 {
                let (Some(sx), Some(sy)) = (read_f2dot14(slice, pos), read_f2dot14(slice, pos + 2))
                else {
                    return false;
                };
                pos += 4;
                local.a = sx;
                local.d = sy;
            } else if (flags & WE_HAVE_A_TWO_BY_TWO) != 0 {
                let (Some(a), Some(b), Some(c), Some(d)) = (
                    read_f2dot14(slice, pos),
                    read_f2dot14(slice, pos + 2),
                    read_f2dot14(slice, pos + 4),
                    read_f2dot14(slice, pos + 6),
                ) else {
                    return false;
                };
                pos += 8;
                local.a = a;
                local.b = b;
                local.c = c;
                local.d = d;
            }

            if !self.collect_glyph_edges(
                sub_gid,
                parent_xf.compose(local),
                depth + 1,
                comp_budget,
                edges,
            ) {
                return false;
            }
            if (flags & MORE_COMPONENTS) == 0 {
                break;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GlyphCacheKey {
    font_id: u32,
    glyph_id: u16,
    size_q4: u16,
    subpx_x_q2: u8,
}

#[derive(Debug, Clone, Copy)]
struct CachedGlyphMask {
    dx: i16,
    dy: i16,
    width: u16,
    height: u16,
    atlas_offset: u32,
}

#[derive(Default)]
struct GlyphMaskAtlas {
    entries: HashMap<GlyphCacheKey, CachedGlyphMask>,
    bytes: Vec<u8>,
    edges_scratch: Vec<OutlineEdge>,
    area_scratch: Vec<f32>,
    delta_scratch: Vec<f32>,
}

/// Pre-positioned glyph mask ready for lock-free multi-threaded band blitting.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PositionedGlyph {
    pub x0: i32,
    pub y0: i32,
    pub width: u16,
    pub height: u16,
    pub atlas_offset: u32,
    pub color: [u8; 4],
}

fn global_glyph_atlas() -> &'static Mutex<GlyphMaskAtlas> {
    static ATLAS: OnceLock<Mutex<GlyphMaskAtlas>> = OnceLock::new();
    ATLAS.get_or_init(|| {
        Mutex::new(GlyphMaskAtlas {
            entries: HashMap::with_capacity(512),
            bytes: Vec::with_capacity(MAX_ATLAS_BYTES),
            edges_scratch: Vec::with_capacity(96),
            area_scratch: Vec::with_capacity(128),
            delta_scratch: Vec::with_capacity(129),
        })
    })
}

impl GlyphMaskAtlas {
    fn get_or_rasterize(
        &mut self,
        font: &TrueTypeFont,
        gid: u16,
        px_size: f32,
        subpx_x_q2: u8,
    ) -> CachedGlyphMask {
        let size_q4 = (px_size * 16.0).round().clamp(128.0, 3072.0) as u16;
        let key = GlyphCacheKey {
            font_id: font.font_id,
            glyph_id: gid,
            size_q4,
            subpx_x_q2,
        };
        if let Some(&hit) = self.entries.get(&key) {
            return hit;
        }

        let quantized_px = f32::from(size_q4) / 16.0;
        let scale = quantized_px / f32::from(font.units_per_em);
        let sub_dx = f32::from(subpx_x_q2) * 0.25;

        self.edges_scratch.clear();
        let xf = Affine2d {
            a: scale,
            b: 0.0,
            c: 0.0,
            d: -scale,
            dx: sub_dx,
            dy: 0.0,
        };
        let mut comp_budget = MAX_TOTAL_COMPOSITE_COMPONENTS;
        if gid == 0
            || !font.collect_glyph_edges(gid, xf, 0, &mut comp_budget, &mut self.edges_scratch)
            || self.edges_scratch.is_empty()
        {
            let empty = CachedGlyphMask {
                dx: 0,
                dy: 0,
                width: 0,
                height: 0,
                atlas_offset: 0,
            };
            self.entries.insert(key, empty);
            return empty;
        }

        let mut min_fx = f32::INFINITY;
        let mut min_fy = f32::INFINITY;
        let mut max_fx = f32::NEG_INFINITY;
        let mut max_fy = f32::NEG_INFINITY;
        for e in &self.edges_scratch {
            min_fx = min_fx.min(e.x0).min(e.x1);
            min_fy = min_fy.min(e.y0).min(e.y1);
            max_fx = max_fx.max(e.x0).max(e.x1);
            max_fy = max_fy.max(e.y0).max(e.y1);
        }
        if !(min_fx.is_finite()
            && min_fy.is_finite()
            && max_fx.is_finite()
            && max_fy.is_finite())
            || min_fx < -1_000_000.0
            || max_fx > 1_000_000.0
            || min_fy < -1_000_000.0
            || max_fy > 1_000_000.0
        {
            let empty = CachedGlyphMask {
                dx: 0,
                dy: 0,
                width: 0,
                height: 0,
                atlas_offset: 0,
            };
            self.entries.insert(key, empty);
            return empty;
        }

        let gx0 = min_fx.floor() as i32;
        let gy0 = min_fy.floor() as i32;
        let gx1 = max_fx.ceil() as i32;
        let gy1 = max_fy.ceil() as i32;
        let gw = gx1.saturating_sub(gx0).clamp(0, 256) as usize;
        let gh = gy1.saturating_sub(gy0).clamp(0, 256) as usize;
        let mask_bytes = gw * gh;

        if mask_bytes == 0 || mask_bytes > MAX_ATLAS_BYTES {
            let empty = CachedGlyphMask {
                dx: 0,
                dy: 0,
                width: 0,
                height: 0,
                atlas_offset: 0,
            };
            self.entries.insert(key, empty);
            return empty;
        }

        if self.bytes.len() + mask_bytes > MAX_ATLAS_BYTES {
            self.entries.clear();
            self.bytes.clear();
        }

        let atlas_offset = self.bytes.len() as u32;
        self.bytes.resize(self.bytes.len() + mask_bytes, 0);
        if self.area_scratch.len() < gw + 1 {
            self.area_scratch.resize(gw + 1, 0.0);
            self.delta_scratch.resize(gw + 2, 0.0);
        }

        // Exact single-pass signed-area trapezoidal scanline coverage (`O(edges + gw)`, 0 sorts).
        for row in 0..gh {
            let py0 = (gy0 + row as i32) as f32;
            let py1 = py0 + 1.0;
            self.area_scratch[..gw].fill(0.0);
            self.delta_scratch[..=gw].fill(0.0);

            for e in &self.edges_scratch {
                let (ey_min, ey_max, sign) = if e.y0 < e.y1 {
                    (e.y0, e.y1, 1.0f32)
                } else {
                    (e.y1, e.y0, -1.0f32)
                };
                if ey_max <= py0 || ey_min >= py1 {
                    continue;
                }
                let y_top = ey_min.max(py0);
                let y_bot = ey_max.min(py1);
                let dy = y_bot - y_top;
                if dy <= 1e-6 {
                    continue;
                }
                let inv_edy = 1.0 / (e.y1 - e.y0);
                let x_top = e.x0
                    + ((if sign > 0.0 { y_top } else { y_bot }) - e.y0) * (e.x1 - e.x0) * inv_edy;
                let x_bot = e.x0
                    + ((if sign > 0.0 { y_bot } else { y_top }) - e.y0) * (e.x1 - e.x0) * inv_edy;

                let xl = (x_top.min(x_bot) - gx0 as f32).clamp(0.0, gw as f32);
                let xr = (x_top.max(x_bot) - gx0 as f32).clamp(0.0, gw as f32);
                let signed_dy = dy * sign;

                let col0 = (xl.floor() as usize).min(gw.saturating_sub(1));
                let col1 = ((xr.ceil() as usize).saturating_sub(1)).min(gw.saturating_sub(1));

                if col0 == col1 || (xr - xl) <= 1e-5 {
                    let xm = 0.5 * (xl + xr);
                    self.area_scratch[col0] +=
                        signed_dy * (((col0 + 1) as f32 - xm).clamp(0.0, 1.0));
                    self.delta_scratch[col0 + 1] += signed_dy;
                } else {
                    let inv_dx = 1.0 / (xr - xl);
                    for col in col0..=col1 {
                        let seg_l = xl.max(col as f32);
                        let seg_r = xr.min((col + 1) as f32);
                        if seg_r > seg_l {
                            let frac = (seg_r - seg_l) * inv_dx;
                            let sub_dy = signed_dy * frac;
                            let xm = 0.5 * (seg_l + seg_r);
                            self.area_scratch[col] += sub_dy * ((col + 1) as f32 - xm);
                            self.delta_scratch[col + 1] += sub_dy;
                        }
                    }
                }
            }

            let row_dst_start = (atlas_offset as usize) + row * gw;
            let mut winding = 0.0f32;
            for col in 0..gw {
                winding += self.delta_scratch[col];
                let cov = (winding + self.area_scratch[col]).abs().min(1.0);
                self.bytes[row_dst_start + col] = (cov * 255.0 + 0.5) as u8;
            }
        }

        let entry = CachedGlyphMask {
            dx: gx0.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16,
            dy: gy0.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16,
            width: gw as u16,
            height: gh as u16,
            atlas_offset,
        };
        self.entries.insert(key, entry);
        entry
    }
}

/// Resolves and caches all glyph masks for `lines` in a single lock pass, returning positioned
/// glyph blits + a cloned snapshot of the active `<= 128 KiB` atlas buffer for lock-free
/// parallel band rasterization.
pub(crate) fn prepare_glyph_batch(
    lines: &[(f32, f32, &str, RgbaColor, f32)],
    fb_width: u32,
    fb_height: u32,
    font: &TrueTypeFont,
) -> (Vec<PositionedGlyph>, Vec<u8>) {
    let Ok(mut atlas) = global_glyph_atlas().lock() else {
        return (Vec::new(), Vec::new());
    };
    let mut blits = Vec::with_capacity(lines.len() * 16);
    let mut total_chars = 0usize;
    for &(_, _, txt, _, _) in lines {
        total_chars += txt.len();
    }
    // If a gigantic document overflows 128 KiB mid-frame, ensure all offsets in `blits` stay coherent.
    if total_chars > 2048 && atlas.bytes.len() > MAX_ATLAS_BYTES / 2 {
        atlas.entries.clear();
        atlas.bytes.clear();
    }

    let fbw = fb_width as i32;
    let fbh = fb_height as i32;
    for &(x, y, text, color, font_size_px) in lines {
        if color.a == 0 || text.is_empty() {
            continue;
        }
        let px_size = font_size_px.clamp(8.0, 192.0);
        let scale = px_size / f32::from(font.units_per_em);
        let base_y = (y
            + (f32::from(font.ascender).max(f32::from(font.units_per_em) * 0.78)) * scale)
            .round() as i32;
        let mut pen_x = x.max(0.0);
        let rgba = [color.r, color.g, color.b, color.a];

        for ch in text.chars() {
            if pen_x >= fb_width as f32 {
                break;
            }
            if ch.is_control() {
                continue;
            }
            let gid = font.glyph_id(ch);
            let adv = font.glyph_advance_px(gid, px_size);
            if ch.is_whitespace() || gid == 0 {
                pen_x += adv;
                continue;
            }
            let pen_xi = pen_x.floor() as i32;
            let subpx_q2 = ((pen_x - pen_x.floor()) * 4.0).floor().clamp(0.0, 3.0) as u8;
            let before_len = atlas.bytes.len();
            let mask = atlas.get_or_rasterize(font, gid, px_size, subpx_q2);
            if atlas.bytes.len() < before_len {
                // Atlas wrapped mid-batch: restart cleanly once so earlier offsets remain valid.
                blits.clear();
                return prepare_glyph_batch_fresh(&mut atlas, lines, fb_width, fb_height, font);
            }
            if mask.width > 0 && mask.height > 0 {
                let x0 = pen_xi + i32::from(mask.dx);
                let y0 = base_y + i32::from(mask.dy);
                if x0 < fbw
                    && y0 < fbh
                    && x0 + i32::from(mask.width) > 0
                    && y0 + i32::from(mask.height) > 0
                {
                    blits.push(PositionedGlyph {
                        x0,
                        y0,
                        width: mask.width,
                        height: mask.height,
                        atlas_offset: mask.atlas_offset,
                        color: rgba,
                    });
                }
            }
            pen_x += adv;
        }
    }

    (blits, atlas.bytes.clone())
}

fn prepare_glyph_batch_fresh(
    atlas: &mut GlyphMaskAtlas,
    lines: &[(f32, f32, &str, RgbaColor, f32)],
    fb_width: u32,
    fb_height: u32,
    font: &TrueTypeFont,
) -> (Vec<PositionedGlyph>, Vec<u8>) {
    atlas.entries.clear();
    atlas.bytes.clear();
    let mut blits = Vec::with_capacity(lines.len() * 16);
    let fbw = fb_width as i32;
    let fbh = fb_height as i32;
    for &(x, y, text, color, font_size_px) in lines {
        if color.a == 0 || text.is_empty() {
            continue;
        }
        let px_size = font_size_px.clamp(8.0, 192.0);
        let scale = px_size / f32::from(font.units_per_em);
        let base_y = (y
            + (f32::from(font.ascender).max(f32::from(font.units_per_em) * 0.78)) * scale)
            .round() as i32;
        let mut pen_x = x.max(0.0);
        let rgba = [color.r, color.g, color.b, color.a];
        for ch in text.chars() {
            if pen_x >= fb_width as f32 {
                break;
            }
            if ch.is_control() {
                continue;
            }
            let gid = font.glyph_id(ch);
            let adv = font.glyph_advance_px(gid, px_size);
            if ch.is_whitespace() || gid == 0 {
                pen_x += adv;
                continue;
            }
            let pen_xi = pen_x.floor() as i32;
            let subpx_q2 = ((pen_x - pen_x.floor()) * 4.0).floor().clamp(0.0, 3.0) as u8;
            let mask = atlas.get_or_rasterize(font, gid, px_size, subpx_q2);
            if mask.width > 0 && mask.height > 0 {
                let x0 = pen_xi + i32::from(mask.dx);
                let y0 = base_y + i32::from(mask.dy);
                if x0 < fbw
                    && y0 < fbh
                    && x0 + i32::from(mask.width) > 0
                    && y0 + i32::from(mask.height) > 0
                {
                    blits.push(PositionedGlyph {
                        x0,
                        y0,
                        width: mask.width,
                        height: mask.height,
                        atlas_offset: mask.atlas_offset,
                        color: rgba,
                    });
                }
            }
            pen_x += adv;
        }
    }
    (blits, atlas.bytes.clone())
}

/// Convenience adapter taking raw `[u8; 4]` RGBA so shared modules (such as `sheet.rs`)
/// call the exact same signature as `piccy::font::draw_truetype_text`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_truetype_text(
    pixels: &mut [u8],
    fb_width: u32,
    fb_height: u32,
    x: f32,
    y: f32,
    font_size_px: f32,
    text: &str,
    rgba: [u8; 4],
    font: &TrueTypeFont,
) -> Option<(u32, u32, u32, u32)> {
    rasterize_truetype_line(
        pixels,
        fb_width,
        fb_height,
        x,
        y,
        text,
        RgbaColor {
            r: rgba[0],
            g: rgba[1],
            b: rgba[2],
            a: rgba[3],
        },
        font_size_px,
        font,
    )
}

/// Rasterizes `text` using `font`'s cached TrueType `glyf` alpha masks onto `(fb_width, fb_height)`
/// RGBA8 `pixels` (`#![forbid(unsafe_code)]`).
///
/// Returns `(min_x, min_y, max_x, max_y)` of dirtied pixels if any pixels were drawn.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rasterize_truetype_line(
    pixels: &mut [u8],
    fb_width: u32,
    fb_height: u32,
    x: f32,
    y: f32,
    text: &str,
    color: RgbaColor,
    font_size_px: f32,
    font: &TrueTypeFont,
) -> Option<(u32, u32, u32, u32)> {
    if color.a == 0 || text.is_empty() || fb_width == 0 || fb_height == 0 {
        return None;
    }
    let Ok(mut atlas) = global_glyph_atlas().lock() else {
        return None;
    };
    let px_size = font_size_px.clamp(8.0, 192.0);
    let scale = px_size / f32::from(font.units_per_em);
    let base_y = (y + (f32::from(font.ascender).max(f32::from(font.units_per_em) * 0.78)) * scale)
        .round() as i32;

    let mut pen_x = x.max(0.0);
    let mut dirty_bounds: Option<(u32, u32, u32, u32)> = None;
    let rgba = [color.r, color.g, color.b, color.a];
    let fbw = fb_width as i32;
    let fbh = fb_height as i32;

    for ch in text.chars() {
        if pen_x >= fb_width as f32 {
            break;
        }
        if ch.is_control() {
            continue;
        }
        let gid = font.glyph_id(ch);
        let adv = font.glyph_advance_px(gid, px_size);
        if ch.is_whitespace() || gid == 0 {
            pen_x += adv;
            continue;
        }

        let pen_xi = pen_x.floor() as i32;
        let subpx_q2 = ((pen_x - pen_x.floor()) * 4.0).floor().clamp(0.0, 3.0) as u8;
        let mask = atlas.get_or_rasterize(font, gid, px_size, subpx_q2);
        if mask.width == 0 || mask.height == 0 {
            pen_x += adv;
            continue;
        }

        let gx0 = pen_xi + i32::from(mask.dx);
        let gy0 = base_y + i32::from(mask.dy);
        let gx1 = gx0 + i32::from(mask.width);
        let gy1 = gy0 + i32::from(mask.height);

        let cx0 = gx0.max(0);
        let cy0 = gy0.max(0);
        let cx1 = gx1.min(fbw);
        let cy1 = gy1.min(fbh);
        if cx0 < cx1 && cy0 < cy1 {
            let gw = usize::from(mask.width);
            let span = (cx1 - cx0) as usize;
            let src_dx = (cx0 - gx0) as usize;
            for py in cy0..cy1 {
                let m_row = (mask.atlas_offset as usize) + ((py - gy0) as usize) * gw + src_dx;
                let dst_off = (((py as u32) * fb_width + (cx0 as u32)) as usize) * 4;
                papz_simd::blend_alpha_mask_rgba(
                    &mut pixels[dst_off..dst_off + span * 4],
                    &atlas.bytes[m_row..m_row + span],
                    rgba,
                );
            }
            let ux0 = cx0 as u32;
            let uy0 = cy0 as u32;
            let ux1 = cx1 as u32;
            let uy1 = cy1 as u32;
            dirty_bounds = Some(match dirty_bounds {
                Some((bx0, by0, bx1, by1)) => {
                    (bx0.min(ux0), by0.min(uy0), bx1.max(ux1), by1.max(uy1))
                }
                None => (ux0, uy0, ux1, uy1),
            });
        }
        pen_x += adv;
    }

    dirty_bounds
}

fn flatten_contour(
    xs: &[f32],
    ys: &[f32],
    flags: &[u8],
    xf: Affine2d,
    edges: &mut Vec<OutlineEdge>,
) {
    let n = xs.len();
    if n < 2 {
        return;
    }
    let pt = |i: usize| -> (f32, f32, bool) {
        let (tx, ty) = xf.apply(xs[i], ys[i]);
        (tx, ty, (flags[i] & ON_CURVE_POINT) != 0)
    };

    let (x0, y0, on0) = pt(0);
    let (xn, yn, on_last) = pt(n - 1);
    let (start_pt, first_idx) = if on0 {
        ((x0, y0), 1usize)
    } else if on_last {
        ((xn, yn), 0usize)
    } else {
        (((x0 + xn) * 0.5, (y0 + yn) * 0.5), 0usize)
    };

    let mut cur = start_pt;
    let mut i = first_idx;
    while i < n {
        let (px, py, is_on) = pt(i);
        if is_on {
            push_edge(edges, cur, (px, py));
            cur = (px, py);
            i += 1;
        } else {
            let next_i = (i + 1) % n;
            let (nx, ny, next_on) = pt(next_i);
            if i + 1 < n && next_on {
                flatten_quad_bezier(edges, cur, (px, py), (nx, ny));
                cur = (nx, ny);
                i += 2;
            } else if i + 1 < n {
                let mid = ((px + nx) * 0.5, (py + ny) * 0.5);
                flatten_quad_bezier(edges, cur, (px, py), mid);
                cur = mid;
                i += 1;
            } else {
                flatten_quad_bezier(edges, cur, (px, py), start_pt);
                cur = start_pt;
                i += 1;
            }
        }
    }
    if (cur.0 - start_pt.0).abs() > 0.001 || (cur.1 - start_pt.1).abs() > 0.001 {
        push_edge(edges, cur, start_pt);
    }
}

fn flatten_quad_bezier(
    edges: &mut Vec<OutlineEdge>,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
) {
    let mut prev = p0;
    for step in 1..=4u8 {
        let t = f32::from(step) * 0.25;
        let mt = 1.0 - t;
        let nx = mt * mt * p0.0 + 2.0 * mt * t * p1.0 + t * t * p2.0;
        let ny = mt * mt * p0.1 + 2.0 * mt * t * p1.1 + t * t * p2.1;
        push_edge(edges, prev, (nx, ny));
        prev = (nx, ny);
    }
}

#[inline]
pub(crate) fn push_edge(edges: &mut Vec<OutlineEdge>, a: (f32, f32), b: (f32, f32)) {
    if !(a.0.is_finite() && a.1.is_finite() && b.0.is_finite() && b.1.is_finite()) {
        return;
    }
    if (a.1 - b.1).abs() > 1e-4 {
        edges.push(OutlineEdge {
            x0: a.0,
            y0: a.1,
            x1: b.0,
            y1: b.1,
        });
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
        if let Some(num_groups) = read_u32_be(cmap, off + 12) {
            for g in 0..(num_groups as usize).min(4096) {
                let base = off + 16 + g * 12;
                let (Some(s_cp), Some(e_cp), Some(s_gid)) = (
                    read_u32_be(cmap, base),
                    read_u32_be(cmap, base + 4),
                    read_u32_be(cmap, base + 8),
                ) else {
                    break;
                };
                for d in 0..=e_cp.saturating_sub(s_cp).min(2048) {
                    if map.len() >= 16_384 {
                        return map;
                    }
                    if let Ok(gid) = u16::try_from(s_gid.saturating_add(d)) {
                        if gid != 0 {
                            map.insert(s_cp + d, gid);
                        }
                    }
                }
            }
        }
    } else if let Some(off) = fmt4_off {
        if let Some(seg_x2) = read_u16_be(cmap, off + 6) {
            let seg_count = usize::from(seg_x2 / 2).min(1024);
            let end_codes = off + 14;
            let start_codes = end_codes + seg_count * 2 + 2;
            let id_deltas = start_codes + seg_count * 2;
            let id_ranges = id_deltas + seg_count * 2;
            for s in 0..seg_count {
                let (Some(end_c), Some(start_c), Some(delta), Some(range_off)) = (
                    read_u16_be(cmap, end_codes + s * 2),
                    read_u16_be(cmap, start_codes + s * 2),
                    read_i16_be(cmap, id_deltas + s * 2),
                    read_u16_be(cmap, id_ranges + s * 2),
                ) else {
                    break;
                };
                if start_c == 0xFFFF {
                    break;
                }
                for d in 0..=end_c.saturating_sub(start_c).min(1024) {
                    if map.len() >= 16_384 {
                        return map;
                    }
                    let cp = start_c + d;
                    let gid = if range_off == 0 {
                        (i32::from(cp) + i32::from(delta)).rem_euclid(65_536) as u16
                    } else {
                        let addr = id_ranges + s * 2 + usize::from(range_off) + usize::from(d) * 2;
                        let g = read_u16_be(cmap, addr).unwrap_or(0);
                        if g == 0 {
                            0
                        } else {
                            (i32::from(g) + i32::from(delta)).rem_euclid(65_536) as u16
                        }
                    };
                    if gid != 0 {
                        map.insert(u32::from(cp), gid);
                    }
                }
            }
        }
    }
    map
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

#[inline]
fn read_f2dot14(data: &[u8], off: usize) -> Option<f32> {
    Some(f32::from(read_i16_be(data, off)?) / 16_384.0)
}
