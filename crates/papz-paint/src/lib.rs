//! Demand-driven Stage-3 CPU 2D painter, lossless PNG encoder, WCAG 2.1 contrast math,
//! and selectable vector PDF 1.7 writer for `papz-builtin`.
//!
//! Allocated strictly when `papz` requests a screenshot, Set-of-Mark annotation, or PDF.

#![forbid(unsafe_code)]

pub mod cff;
pub mod image;
pub mod sheet;
pub mod svg;
pub mod ttf_glyf;
pub mod vision;
pub mod woff;

pub use image::{
    blit_image_into_band, decode_image_rgba, decode_png_rgba_with_limits, DecodedImage,
    ImageDecodeError, ImageDecodeLimits, ImageFit, ImageScaling, PaintImage,
};
pub use sheet::{
    compose_rgba_sheet, parse_hex_color, SheetCaptionPos, SheetError, SheetFit, SheetImage,
    SheetOptions, SheetTile,
};
pub use svg::{blit_svg_into_band, parse_svg_points, PaintSvg, SvgShape};
pub use ttf_glyf::{system_default_truetype_font, TrueTypeFont};
pub use woff::{
    is_sfnt, is_woff1, is_woff2, unpack_font_to_sfnt, unpack_woff1, unpack_woff2,
    unpack_woff_to_sfnt, WoffError, WoffLimits,
};

use papz_layout::LayoutRect;
use papz_math::fast_hash_bytes;
use papz_style::{RgbaColor, Sides};

pub const TILE_SIZE: u32 = 64;

#[derive(Debug, Clone)]
pub struct PaintCommand {
    pub rect: LayoutRect,
    pub fill: Option<RgbaColor>,
    pub border: Option<(f32, RgbaColor)>,
    pub border_sides: Option<(Sides, RgbaColor)>,
    pub text: Option<(String, RgbaColor, f32)>,
    pub image: Option<PaintImage>,
    pub svg: Option<PaintSvg>,
}

/// `64x64`-tiled RGBA8 framebuffer tracking dirty tiles and row hashes (`SimdRowHasher`)
/// for incremental headless repaints.
pub struct TileFramebuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
    tiles_x: u32,
    dirty_tiles: Vec<bool>,
    row_hashes: Vec<u64>,
}

impl TileFramebuffer {
    #[must_use]
    pub fn new(width: u32, height: u32, clear: RgbaColor) -> Self {
        let w = width.clamp(1, 8_192);
        let h = height.clamp(1, 8_192);
        let total = (w as usize) * (h as usize) * 4;
        let mut pixels = vec![0u8; total];
        papz_simd::fill_rgba_slice(&mut pixels, [clear.r, clear.g, clear.b, clear.a]);
        let tiles_x = w.div_ceil(TILE_SIZE);
        let tiles_y = h.div_ceil(TILE_SIZE);
        let row_bytes = (w as usize) * 4;
        let initial_row_hash = fast_hash_bytes(&pixels[..row_bytes]);
        Self {
            width: w,
            height: h,
            pixels,
            tiles_x,
            dirty_tiles: vec![true; (tiles_x * tiles_y) as usize],
            row_hashes: vec![initial_row_hash; h as usize],
        }
    }

    /// Updates per-row SWAR hashes and returns indices of scanlines that changed since last sync.
    pub fn refresh_dirty_rows(&mut self) -> Vec<u32> {
        let row_bytes = (self.width as usize) * 4;
        let mut changed = Vec::new();
        for y in 0..(self.height as usize) {
            let start = y * row_bytes;
            let h = fast_hash_bytes(&self.pixels[start..start + row_bytes]);
            if self.row_hashes[y] != h {
                self.row_hashes[y] = h;
                changed.push(y as u32);
            }
        }
        changed
    }

    pub fn fill_rect(&mut self, rect: LayoutRect, color: RgbaColor) {
        if color.a == 0 {
            return;
        }
        let x0 = (rect.x.max(0.0) as u32).min(self.width);
        let y0 = (rect.y.max(0.0) as u32).min(self.height);
        let x1 = ((rect.x + rect.width).max(0.0) as u32).min(self.width);
        let y1 = ((rect.y + rect.height).max(0.0) as u32).min(self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let rgba = [color.r, color.g, color.b, color.a];
        for y in y0..y1 {
            let row_start = ((y * self.width + x0) as usize) * 4;
            let row_end = ((y * self.width + x1) as usize) * 4;
            blend_or_fill_rgba_span(&mut self.pixels[row_start..row_end], rgba);
        }
        self.mark_rect_dirty(x0, y0, x1, y1);
    }

    pub fn stroke_sides(&mut self, rect: LayoutRect, sides: Sides, color: RgbaColor) {
        if color.a == 0 {
            return;
        }
        if sides.top > 0.0 {
            let t = sides.top.clamp(1.0, 16.0);
            self.fill_rect(
                LayoutRect {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: t,
                },
                color,
            );
        }
        if sides.bottom > 0.0 {
            let t = sides.bottom.clamp(1.0, 16.0);
            self.fill_rect(
                LayoutRect {
                    x: rect.x,
                    y: (rect.y + rect.height - t).max(rect.y),
                    width: rect.width,
                    height: t,
                },
                color,
            );
        }
        if sides.left > 0.0 {
            let t = sides.left.clamp(1.0, 16.0);
            self.fill_rect(
                LayoutRect {
                    x: rect.x,
                    y: rect.y,
                    width: t,
                    height: rect.height,
                },
                color,
            );
        }
        if sides.right > 0.0 {
            let t = sides.right.clamp(1.0, 16.0);
            self.fill_rect(
                LayoutRect {
                    x: (rect.x + rect.width - t).max(rect.x),
                    y: rect.y,
                    width: t,
                    height: rect.height,
                },
                color,
            );
        }
    }

    pub fn stroke_rect(&mut self, rect: LayoutRect, thickness: f32, color: RgbaColor) {
        let t = thickness.clamp(1.0, 16.0);
        self.fill_rect(
            LayoutRect {
                x: rect.x,
                y: rect.y,
                width: rect.width,
                height: t,
            },
            color,
        );
        self.fill_rect(
            LayoutRect {
                x: rect.x,
                y: (rect.y + rect.height - t).max(rect.y),
                width: rect.width,
                height: t,
            },
            color,
        );
        self.fill_rect(
            LayoutRect {
                x: rect.x,
                y: rect.y,
                width: t,
                height: rect.height,
            },
            color,
        );
        self.fill_rect(
            LayoutRect {
                x: (rect.x + rect.width - t).max(rect.x),
                y: rect.y,
                width: t,
                height: rect.height,
            },
            color,
        );
    }

    /// Renders compact legibility-first bitmap glyphs so zero-font headless servers still produce
    /// readable screenshots and Set-of-Mark `[1]..[N]` badges without external font dependencies.
    pub fn draw_text_line(&mut self, x: f32, y: f32, text: &str, color: RgbaColor, scale: u32) {
        let sc = scale.clamp(1, 4);
        let mut pen_x = x.max(0.0) as u32;
        let pen_y = y.max(0.0) as u32;
        for ch in text.chars() {
            if pen_x + 6 * sc >= self.width {
                break;
            }
            let glyph = glyph_5x7(ch);
            for (row_idx, &bits) in glyph.iter().enumerate() {
                for col_idx in 0..5u32 {
                    if (bits & (1 << (4 - col_idx))) != 0 {
                        self.fill_rect(
                            LayoutRect {
                                x: (pen_x + col_idx * sc) as f32,
                                y: (pen_y + (row_idx as u32) * sc) as f32,
                                width: sc as f32,
                                height: sc as f32,
                            },
                            color,
                        );
                    }
                }
            }
            pen_x += 6 * sc;
        }
    }

    /// Renders `text` using a TrueType `glyf` outline font (`font` or auto-discovered host `.ttf`),
    /// seamlessly falling back to the zero-font 5x7 bitmap renderer when no `.ttf` is installed
    /// or when none of the characters map to TrueType outlines.
    pub fn draw_text_styled(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        color: RgbaColor,
        font_size_px: f32,
        font: Option<&TrueTypeFont>,
    ) {
        let resolved_font: Option<&TrueTypeFont> = match font {
            Some(f) => Some(f),
            None => system_default_truetype_font(),
        };
        if let Some(ttf) = resolved_font {
            if let Some((x0, y0, x1, y1)) = ttf_glyf::rasterize_truetype_line(
                &mut self.pixels,
                self.width,
                self.height,
                x,
                y,
                text,
                color,
                font_size_px,
                ttf,
            ) {
                self.mark_rect_dirty(x0, y0, x1, y1);
                return;
            }
        }
        let fallback_scale = ((font_size_px / 12.0).round() as u32).clamp(1, 3);
        self.draw_text_line(x, y + 2.0, text, color, fallback_scale);
    }

    pub fn draw_image(&mut self, rect: LayoutRect, img: &PaintImage) {
        if let Some((x0, y0, x1, y1)) =
            blit_image_into_band(&mut self.pixels, self.width, 0, self.height, rect, img)
        {
            self.mark_rect_dirty(x0, y0, x1, y1);
        }
    }

    pub fn draw_svg(&mut self, rect: LayoutRect, svg: &PaintSvg) {
        if let Some((x0, y0, x1, y1)) =
            blit_svg_into_band(&mut self.pixels, self.width, 0, self.height, rect, svg)
        {
            self.mark_rect_dirty(x0, y0, x1, y1);
        }
    }

    #[must_use]
    pub fn content_hash(&self) -> u64 {
        fast_hash_bytes(&self.pixels)
    }

    fn mark_rect_dirty(&mut self, x0: u32, y0: u32, x1: u32, y1: u32) {
        let tx0 = x0 / TILE_SIZE;
        let ty0 = y0 / TILE_SIZE;
        let tx1 = (x1.saturating_sub(1)) / TILE_SIZE;
        let ty1 = (y1.saturating_sub(1)) / TILE_SIZE;
        for ty in ty0..=ty1 {
            for tx in tx0..=tx1 {
                let idx = (ty * self.tiles_x + tx) as usize;
                if let Some(slot) = self.dirty_tiles.get_mut(idx) {
                    *slot = true;
                }
            }
        }
    }

    /// Encodes the RGBA8 framebuffer into a valid lossless RFC 1950/1951 PNG image using
    /// `O(1)` identical-row `Up` skipping, SIMD `Sub` filtering, single-block Fixed-Huffman RLE,
    /// and hardware `PCLMULQDQ` / ARMv8 `CRC32` (`#![forbid(unsafe_code)]`, `0` 3.7 MiB copy buffer).
    #[must_use]
    pub fn encode_png(&self) -> Vec<u8> {
        encode_rgba_png_fast(&self.pixels, self.width, self.height)
    }
}

/// Multi-core `64`-row band painter + fast single-pass PNG encoder for `BuiltinBrowser::capture_png`.
/// Pre-resolves all TrueType glyph alpha masks in one lock pass, paints horizontal bands in parallel
/// across scoped threads (`0` pixel locks), and streams directly into lossless PNG.
#[must_use]
pub fn render_commands_to_png(
    commands: &[PaintCommand],
    width: u32,
    height: u32,
    clear: RgbaColor,
) -> Vec<u8> {
    let w = width.clamp(1, 8_192);
    let h = height.clamp(1, 8_192);
    let sys_font = system_default_truetype_font();

    if sys_font.is_none() || (w as usize) * (h as usize) < 320 * 240 {
        let mut fb = TileFramebuffer::new(w, h, clear);
        for cmd in commands {
            if let Some(fill) = cmd.fill {
                fb.fill_rect(cmd.rect, fill);
            }
            if let Some(ref img) = cmd.image {
                fb.draw_image(cmd.rect, img);
            }
            if let Some(ref svg) = cmd.svg {
                fb.draw_svg(cmd.rect, svg);
            }
            if let Some((sides, bc)) = cmd.border_sides {
                fb.stroke_sides(cmd.rect, sides, bc);
            } else if let Some((bw, bc)) = cmd.border {
                fb.stroke_rect(cmd.rect, bw, bc);
            }
            if let Some((ref txt, tc, size)) = cmd.text {
                fb.draw_text_styled(cmd.rect.x + 3.0, cmd.rect.y + 3.0, txt, tc, size, sys_font);
            }
        }
        return fb.encode_png();
    }

    let font = sys_font.unwrap_or_else(|| unreachable!());
    let mut ops: Vec<BandOp<'_>> = Vec::with_capacity(commands.len() * 2);
    let mut text_lines: Vec<(f32, f32, &str, RgbaColor, f32)> = Vec::with_capacity(commands.len());

    let push_clipped = |ops: &mut Vec<BandOp<'_>>, r: LayoutRect, c: RgbaColor| {
        if c.a == 0 {
            return;
        }
        let x0 = (r.x.max(0.0) as u32).min(w);
        let y0 = (r.y.max(0.0) as u32).min(h);
        let x1 = ((r.x + r.width).max(0.0) as u32).min(w);
        let y1 = ((r.y + r.height).max(0.0) as u32).min(h);
        if x0 < x1 && y0 < y1 {
            ops.push(BandOp::FillRect(x0, y0, x1, y1, [c.r, c.g, c.b, c.a]));
        }
    };

    for cmd in commands {
        if let Some(fill) = cmd.fill {
            push_clipped(&mut ops, cmd.rect, fill);
        }
        if let Some(ref img) = cmd.image {
            if cmd.rect.width > 0.0 && cmd.rect.height > 0.0 {
                ops.push(BandOp::BlitImage(cmd.rect, img));
            }
        }
        if let Some(ref svg) = cmd.svg {
            if cmd.rect.width > 0.0 && cmd.rect.height > 0.0 {
                ops.push(BandOp::BlitSvg(cmd.rect, svg));
            }
        }
        if let Some((sides, bc)) = cmd.border_sides {
            let r = cmd.rect;
            if sides.top > 0.0 {
                let t = sides.top.clamp(1.0, 16.0);
                push_clipped(
                    &mut ops,
                    LayoutRect {
                        x: r.x,
                        y: r.y,
                        width: r.width,
                        height: t,
                    },
                    bc,
                );
            }
            if sides.bottom > 0.0 {
                let t = sides.bottom.clamp(1.0, 16.0);
                push_clipped(
                    &mut ops,
                    LayoutRect {
                        x: r.x,
                        y: (r.y + r.height - t).max(r.y),
                        width: r.width,
                        height: t,
                    },
                    bc,
                );
            }
            if sides.left > 0.0 {
                let t = sides.left.clamp(1.0, 16.0);
                push_clipped(
                    &mut ops,
                    LayoutRect {
                        x: r.x,
                        y: r.y,
                        width: t,
                        height: r.height,
                    },
                    bc,
                );
            }
            if sides.right > 0.0 {
                let t = sides.right.clamp(1.0, 16.0);
                push_clipped(
                    &mut ops,
                    LayoutRect {
                        x: (r.x + r.width - t).max(r.x),
                        y: r.y,
                        width: t,
                        height: r.height,
                    },
                    bc,
                );
            }
        } else if let Some((bw, bc)) = cmd.border {
            let t = bw.clamp(1.0, 16.0);
            let r = cmd.rect;
            push_clipped(
                &mut ops,
                LayoutRect {
                    x: r.x,
                    y: r.y,
                    width: r.width,
                    height: t,
                },
                bc,
            );
            push_clipped(
                &mut ops,
                LayoutRect {
                    x: r.x,
                    y: (r.y + r.height - t).max(r.y),
                    width: r.width,
                    height: t,
                },
                bc,
            );
            push_clipped(
                &mut ops,
                LayoutRect {
                    x: r.x,
                    y: r.y,
                    width: t,
                    height: r.height,
                },
                bc,
            );
            push_clipped(
                &mut ops,
                LayoutRect {
                    x: (r.x + r.width - t).max(r.x),
                    y: r.y,
                    width: t,
                    height: r.height,
                },
                bc,
            );
        }
        if let Some((ref txt, tc, size)) = cmd.text {
            text_lines.push((cmd.rect.x + 3.0, cmd.rect.y + 3.0, txt.as_str(), tc, size));
        }
    }

    let (glyph_blits, atlas_bytes) = ttf_glyf::prepare_glyph_batch(&text_lines, w, h, font);
    let stride = (w as usize) * 4;
    let mut pixels = vec![0u8; stride * (h as usize)];
    let clear_rgba = [clear.r, clear.g, clear.b, clear.a];

    let hw_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, 8);
    let band_rows = (h as usize).div_ceil(hw_threads).max(64);

    if hw_threads <= 1 || (h as usize) <= band_rows {
        paint_band(
            &mut pixels,
            w,
            0,
            h,
            clear_rgba,
            &ops,
            &glyph_blits,
            &atlas_bytes,
        );
    } else {
        let ops_ref = &ops;
        let blits_ref = &glyph_blits;
        let atlas_ref = &atlas_bytes;
        std::thread::scope(|s| {
            let mut y_cur = 0u32;
            for band_slice in pixels.chunks_mut(band_rows * stride) {
                let rows_here = (band_slice.len() / stride) as u32;
                let y0 = y_cur;
                let y1 = y0 + rows_here;
                y_cur = y1;
                s.spawn(move || {
                    paint_band(
                        band_slice, w, y0, y1, clear_rgba, ops_ref, blits_ref, atlas_ref,
                    );
                });
            }
        });
    }

    encode_rgba_png_fast(&pixels, w, h)
}

enum BandOp<'a> {
    FillRect(u32, u32, u32, u32, [u8; 4]),
    BlitImage(LayoutRect, &'a PaintImage),
    BlitSvg(LayoutRect, &'a PaintSvg),
}

/// Fills opaque spans via SIMD and alpha-composites translucent CSS colors (`rgba(...)`)
/// with Porter-Duff `source-over` so translucent washes layer cleanly over dark backgrounds.
#[inline]
fn blend_or_fill_rgba_span(dst: &mut [u8], rgba: [u8; 4]) {
    let a = u32::from(rgba[3]);
    if a == 0 {
        return;
    }
    if a == 255 {
        papz_simd::fill_rgba_slice(dst, rgba);
        return;
    }
    let inv = 255 - a;
    let sr = u32::from(rgba[0]) * a;
    let sg = u32::from(rgba[1]) * a;
    let sb = u32::from(rgba[2]) * a;
    for px in dst.as_chunks_mut::<4>().0 {
        px[0] = ((sr + u32::from(px[0]) * inv + 127) / 255) as u8;
        px[1] = ((sg + u32::from(px[1]) * inv + 127) / 255) as u8;
        px[2] = ((sb + u32::from(px[2]) * inv + 127) / 255) as u8;
        px[3] = (a + (u32::from(px[3]) * inv + 127) / 255).min(255) as u8;
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_band(
    band_pixels: &mut [u8],
    width: u32,
    band_y0: u32,
    band_y1: u32,
    clear_rgba: [u8; 4],
    ops: &[BandOp<'_>],
    blits: &[ttf_glyf::PositionedGlyph],
    atlas_bytes: &[u8],
) {
    papz_simd::fill_rgba_slice(band_pixels, clear_rgba);
    let stride = (width as usize) * 4;

    for op in ops {
        match *op {
            BandOp::FillRect(rx0, ry0, rx1, ry1, rgba) => {
                if ry1 <= band_y0 || ry0 >= band_y1 {
                    continue;
                }
                let cy0 = ry0.max(band_y0);
                let cy1 = ry1.min(band_y1);
                let x_off = (rx0 as usize) * 4;
                let x_end = (rx1 as usize) * 4;
                for py in cy0..cy1 {
                    let row_base = ((py - band_y0) as usize) * stride;
                    blend_or_fill_rgba_span(
                        &mut band_pixels[row_base + x_off..row_base + x_end],
                        rgba,
                    );
                }
            }
            BandOp::BlitImage(rect, img) => {
                let _ = blit_image_into_band(band_pixels, width, band_y0, band_y1, rect, img);
            }
            BandOp::BlitSvg(rect, svg) => {
                let _ = blit_svg_into_band(band_pixels, width, band_y0, band_y1, rect, svg);
            }
        }
    }

    let by0_i = band_y0 as i32;
    let by1_i = band_y1 as i32;
    let fbw_i = width as i32;
    for g in blits {
        let gy1 = g.y0 + i32::from(g.height);
        if gy1 <= by0_i || g.y0 >= by1_i {
            continue;
        }
        let cx0 = g.x0.max(0);
        let cx1 = (g.x0 + i32::from(g.width)).min(fbw_i);
        let cy0 = g.y0.max(by0_i);
        let cy1 = gy1.min(by1_i);
        if cx0 >= cx1 || cy0 >= cy1 {
            continue;
        }
        let gw = usize::from(g.width);
        let span = (cx1 - cx0) as usize;
        let src_dx = (cx0 - g.x0) as usize;
        for py in cy0..cy1 {
            let m_row = (g.atlas_offset as usize) + ((py - g.y0) as usize) * gw + src_dx;
            let dst_off = ((py - by0_i) as usize) * stride + (cx0 as usize) * 4;
            papz_simd::blend_alpha_mask_rgba(
                &mut band_pixels[dst_off..dst_off + span * 4],
                &atlas_bytes[m_row..m_row + span],
                g.color,
            );
        }
    }
}

const fn rev_bits16(mut val: u16, bits: u8) -> u16 {
    let mut out = 0u16;
    let mut i = 0u8;
    while i < bits {
        out = (out << 1) | (val & 1);
        val >>= 1;
        i += 1;
    }
    out
}

/// Compile-time RFC 1951 §3.2.6 Fixed-Huffman literal LUT (`0..=255`) -> `(lsb_code, bit_len)`.
const FIXED_LIT_LUT: [(u16, u8); 256] = {
    let mut lut = [(0u16, 0u8); 256];
    let mut sym = 0usize;
    while sym <= 143 {
        lut[sym] = (rev_bits16(0x30 + sym as u16, 8), 8);
        sym += 1;
    }
    while sym <= 255 {
        lut[sym] = (rev_bits16(0x190 + (sym - 144) as u16, 9), 9);
        sym += 1;
    }
    lut
};

/// Compile-time RFC 1951 §3.2.5 Fixed-Huffman length LUT (`3..=258`) -> `(lsb_code_with_extra, total_bits)`.
const FIXED_LEN_LUT: [(u16, u8); 259] = {
    const BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    let mut lut = [(0u16, 0u8); 259];
    let mut idx = 0usize;
    while idx < 29 {
        let sym = 257 + idx;
        let (h_code, h_bits) = if sym <= 279 {
            (rev_bits16((1 + idx) as u16, 7), 7u8)
        } else {
            (rev_bits16((0xC0 + (sym - 280)) as u16, 8), 8u8)
        };
        let eb = EXTRA[idx];
        let span = 1u16 << eb;
        let mut d = 0u16;
        while d < span {
            let l = (BASE[idx] + d) as usize;
            if l <= 258 && (idx < 28 || l == 258) {
                lut[l] = (h_code | (d << h_bits), h_bits + eb);
            }
            d += 1;
        }
        idx += 1;
    }
    lut
};

struct FastBitWriter {
    buf: Vec<u8>,
    bits: u64,
    cnt: u32,
}

impl FastBitWriter {
    #[inline]
    fn with_capacity(cap: usize) -> Self {
        let mut buf = Vec::with_capacity(cap);
        buf.push(0x78);
        buf.push(0x01);
        Self {
            buf,
            bits: 0b011,
            cnt: 3,
        }
    }

    #[inline]
    fn put(&mut self, word: u32, nbits: u8) {
        self.bits |= u64::from(word) << self.cnt;
        self.cnt += u32::from(nbits);
        if self.cnt >= 32 {
            self.buf
                .extend_from_slice(&(self.bits as u32).to_le_bytes());
            self.bits >>= 32;
            self.cnt -= 32;
        }
    }

    #[inline]
    fn put_lit(&mut self, b: u8) {
        let (code, nb) = FIXED_LIT_LUT[b as usize];
        self.put(u32::from(code), nb);
    }

    #[inline]
    fn put_match_dist1(&mut self, mut rem: usize) {
        let (c258, b258) = FIXED_LEN_LUT[258];
        let tok258 = u32::from(c258);
        let len258_bits = b258 + 5;
        while rem >= 258 {
            self.put(tok258, len258_bits);
            rem -= 258;
        }
        if rem >= 3 {
            let (cl, bl) = FIXED_LEN_LUT[rem];
            self.put(u32::from(cl), bl + 5);
        } else {
            for _ in 0..rem {
                self.put_lit(0);
            }
        }
    }

    #[inline]
    fn put_match(&mut self, mut rem: usize, dist: usize) {
        let (d_bits, d_nb) = encode_fixed_dist(dist);
        while rem > 0 {
            let chunk = if rem > 258 {
                if rem - 258 < 3 {
                    255
                } else {
                    258
                }
            } else {
                rem
            };
            let (cl, bl) = FIXED_LEN_LUT[chunk];
            self.put(u32::from(cl), bl);
            self.put(d_bits, d_nb);
            rem -= chunk;
        }
    }

    #[inline]
    fn finish_zlib(mut self, adler32: u32) -> Vec<u8> {
        self.put(0, 7);
        while self.cnt >= 8 {
            self.buf.push(self.bits as u8);
            self.bits >>= 8;
            self.cnt -= 8;
        }
        if self.cnt > 0 {
            self.buf.push(self.bits as u8);
        }
        self.buf.extend_from_slice(&adler32.to_be_bytes());
        self.buf
    }
}

/// Closed-form `O(1)` RFC 1951 §3.2.5 Fixed-Huffman distance encoder (`1..=32768`).
#[inline]
const fn encode_fixed_dist(dist: usize) -> (u32, u8) {
    if dist <= 4 {
        let dcode = (dist - 1) as u16;
        return (rev_bits16(dcode, 5) as u32, 5);
    }
    let d = (dist - 1) as u32;
    let ms_bit = 31 - d.leading_zeros();
    let eb = (ms_bit - 1) as u8;
    let dcode = (ms_bit * 2 + ((d >> eb) & 1)) as u16;
    let extra_val = d & ((1u32 << eb) - 1);
    let huff = rev_bits16(dcode, 5) as u32;
    (huff | (extra_val << 5), 5 + eb)
}

fn encode_rgba_png_fast(pixels: &[u8], width: u32, height: u32) -> Vec<u8> {
    let row_bytes = (width as usize) * 4;
    let h = height as usize;
    let mut bw = FastBitWriter::with_capacity((row_bytes * h) / 24 + 128);
    let mut row_buf = vec![0u8; 1 + row_bytes];
    // Contiguous window over consecutive non-identical (`Sub`) scanlines (`<= 64 KiB` L2-resident)
    // with 1-cycle epoch invalidation across `O(1)` `Up`-skipped identical rows.
    let mut recent = Vec::with_capacity((65_536usize).max(2 * (1 + row_bytes)));
    let mut hash_tab = [(0u16, 0u32); 4096];
    let mut epoch: u16 = 1;

    let mut s1: u32 = 1;
    let mut s2: u32 = 0;

    let hash4 = |b: &[u8], p: usize| -> usize {
        let w = u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]]);
        ((w.wrapping_mul(0x1E35_A7BD)) >> 20) as usize
    };

    for y in 0..h {
        let row_start = y * row_bytes;
        let cur_row = &pixels[row_start..row_start + row_bytes];

        if y > 0 && cur_row == &pixels[row_start - row_bytes..row_start] {
            s1 = (s1 + 2) % 65_521;
            s2 = (s2 + s1) % 65_521;
            s2 = ((u64::from(s2) + (row_bytes as u64) * u64::from(s1)) % 65_521) as u32;

            bw.put_lit(2);
            if row_bytes > 0 {
                bw.put_lit(0);
                bw.put_match_dist1(row_bytes - 1);
            }
            recent.clear();
            epoch = epoch.wrapping_add(1);
            if epoch == 0 {
                hash_tab.fill((0, 0));
                epoch = 1;
            }
            continue;
        }

        row_buf[0] = 1;
        papz_simd::png_filter_sub_rgba(cur_row, &mut row_buf[1..]);

        for chunk in row_buf.chunks(5_552) {
            for &b in chunk {
                s1 += u32::from(b);
                s2 += s1;
            }
            s1 %= 65_521;
            s2 %= 65_521;
        }

        if recent.len() + row_buf.len() > 65_536 && !recent.is_empty() {
            recent.clear();
            epoch = epoch.wrapping_add(1);
            if epoch == 0 {
                hash_tab.fill((0, 0));
                epoch = 1;
            }
        }
        let base = recent.len();
        recent.extend_from_slice(&row_buf);
        let end = recent.len();

        bw.put_lit(1);
        let mut pos = base + 1;
        while pos < end {
            // 1. Fast zero-run RLE (`dist = 1`) over solid color spans turned into `0`s by `Sub`.
            if pos + 4 <= end && recent[pos..pos + 4] == [0, 0, 0, 0] {
                let mut z_end = pos + 4;
                while z_end + 8 <= end && recent[z_end..z_end + 8] == [0u8; 8] {
                    z_end += 8;
                }
                while z_end < end && recent[z_end] == 0 {
                    z_end += 1;
                }
                let run = z_end - pos;
                if recent[pos - 1] == 0 {
                    bw.put_match_dist1(run);
                } else {
                    bw.put_lit(0);
                    bw.put_match_dist1(run - 1);
                }
                if z_end >= 4 && z_end < end {
                    hash_tab[hash4(&recent, z_end - 4)] = (epoch, (z_end - 4) as u32);
                }
                pos = z_end;
                continue;
            }

            // 2. 12-bit 4-byte sliding-window LZ77 match (`dist <= 32768`, repeats across grid cards & glyph rows).
            if pos + 4 <= end {
                let h_idx = hash4(&recent, pos);
                let (prev_ep, prev_pos_u32) = hash_tab[h_idx];
                hash_tab[h_idx] = (epoch, pos as u32);
                if prev_ep == epoch {
                    let cand = prev_pos_u32 as usize;
                    let dist = pos - cand;
                    if (1..=32_768).contains(&dist)
                        && recent[cand..cand + 4] == recent[pos..pos + 4]
                    {
                        let max_m = (end - pos).min(2_048);
                        let mut mlen = 4usize;
                        while mlen + 8 <= max_m
                            && recent[cand + mlen..cand + mlen + 8]
                                == recent[pos + mlen..pos + mlen + 8]
                        {
                            mlen += 8;
                        }
                        while mlen < max_m && recent[cand + mlen] == recent[pos + mlen] {
                            mlen += 1;
                        }
                        bw.put_match(mlen, dist);
                        if pos + mlen >= 2 && pos + mlen + 2 <= end {
                            let anchor = pos + mlen - 2;
                            hash_tab[hash4(&recent, anchor)] = (epoch, anchor as u32);
                        }
                        pos += mlen;
                        continue;
                    }
                }
            }

            bw.put_lit(recent[pos]);
            pos += 1;
        }
    }

    let idat_data = bw.finish_zlib((s2 << 16) | s1);

    let mut png = Vec::with_capacity(64 + idat_data.len());
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat_data);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32fast::hash(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Pure-Rust WCAG 2.1 contrast ratio (`1.0` to `21.0`) between two sRGB colors.
#[must_use]
pub fn wcag_contrast_ratio(fg: RgbaColor, bg: RgbaColor) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

/// Computes `8x8`-window structural similarity index (SSIM, `0.0..=1.0`) across two equal-sized
/// RGBA8 buffers (`#![forbid(unsafe_code)]`) for `papz visual-regression`.
#[must_use]
pub fn compute_rgba_ssim(a: &[u8], b: &[u8], width: u32, height: u32) -> Option<f64> {
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if width == 0 || height == 0 || a.len() != expected || b.len() != expected {
        return None;
    }
    const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
    const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);

    let blocks_x = width.div_ceil(8);
    let blocks_y = height.div_ceil(8);
    let mut ssim_sum = 0.0f64;
    let mut block_count = 0u64;
    let stride_bytes = (width as usize) * 4;

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let x0 = bx * 8;
            let y0 = by * 8;
            let x1 = (x0 + 8).min(width);
            let y1 = (y0 + 8).min(height);

            if x1 - x0 == 8 && y1 - y0 == 8 {
                let off = ((y0 * width + x0) as usize) * 4;
                let (sa, sb, sa2, sb2, sab, _) =
                    papz_simd::ssim_8x8_luma_moments(&a[off..], &b[off..], stride_bytes);
                let mu_a = f64::from(sa) / 64.0;
                let mu_b = f64::from(sb) / 64.0;
                let var_a = (f64::from(sa2) / 64.0 - mu_a * mu_a).max(0.0);
                let var_b = (f64::from(sb2) / 64.0 - mu_b * mu_b).max(0.0);
                let cov = f64::from(sab) / 64.0 - mu_a * mu_b;
                let num = (2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2);
                let den = (mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2);
                ssim_sum += num / den;
                block_count += 1;
                continue;
            }

            let n = f64::from((x1 - x0) * (y1 - y0));
            if n <= 0.0 {
                continue;
            }
            let mut sum_a = 0.0f64;
            let mut sum_b = 0.0f64;
            for y in y0..y1 {
                for x in x0..x1 {
                    let idx = ((y * width + x) as usize) * 4;
                    let la = 0.299 * f64::from(a[idx])
                        + 0.587 * f64::from(a[idx + 1])
                        + 0.114 * f64::from(a[idx + 2]);
                    let lb = 0.299 * f64::from(b[idx])
                        + 0.587 * f64::from(b[idx + 1])
                        + 0.114 * f64::from(b[idx + 2]);
                    sum_a += la;
                    sum_b += lb;
                }
            }
            let mu_a = sum_a / n;
            let mu_b = sum_b / n;
            let mut var_a = 0.0f64;
            let mut var_b = 0.0f64;
            let mut cov = 0.0f64;
            for y in y0..y1 {
                for x in x0..x1 {
                    let idx = ((y * width + x) as usize) * 4;
                    let da = (0.299 * f64::from(a[idx])
                        + 0.587 * f64::from(a[idx + 1])
                        + 0.114 * f64::from(a[idx + 2]))
                        - mu_a;
                    let db = (0.299 * f64::from(b[idx])
                        + 0.587 * f64::from(b[idx + 1])
                        + 0.114 * f64::from(b[idx + 2]))
                        - mu_b;
                    var_a += da * da;
                    var_b += db * db;
                    cov += da * db;
                }
            }
            var_a /= n;
            var_b /= n;
            cov /= n;
            let num = (2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2);
            let den = (mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2);
            ssim_sum += num / den;
            block_count += 1;
        }
    }
    Some(if block_count == 0 {
        1.0
    } else {
        (ssim_sum / (block_count as f64)).clamp(0.0, 1.0)
    })
}

/// Per-image `8x8` SSIM visual-regression diff result including a lossless thermal heatmap PNG.
#[derive(Debug, Clone)]
pub struct SsimDiffResult {
    pub mean_ssim: f64,
    pub min_block_ssim: f64,
    pub changed_blocks: u32,
    pub total_blocks: u32,
    pub width: u32,
    pub height: u32,
    pub heatmap_png: Vec<u8>,
}

/// Summary card entry rendered into `visual-regression-report.html`.
#[derive(Debug, Clone)]
pub struct VisualDiffHtmlEntry {
    pub route_label: String,
    pub viewport: String,
    pub mean_ssim: f64,
    pub changed_blocks: u32,
    pub total_blocks: u32,
    pub passed: bool,
    pub baseline_rel: String,
    pub current_rel: String,
    pub heatmap_rel: String,
}

/// Decodes an 8-bit lossless PNG (Color Types `0`, `2`, `3`, `4`, `6`; Filter Types `0..=4`) into
/// `(width, height, rgba8_pixels)` in pure `#![forbid(unsafe_code)]` Rust via `sqwsh` zlib.
#[must_use]
pub fn decode_png_rgba(png_bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let decoded = decode_png_rgba_with_limits(png_bytes, &ImageDecodeLimits::for_sheet()).ok()?;
    Some((decoded.width, decoded.height, decoded.rgba.to_vec()))
}

/// Computes `8x8`-block SSIM across two RGBA8 buffers and emits a lossless PNG diff heatmap
/// highlighting structural & chromatic regressions over a dimmed ghost of `current`.
#[must_use]
pub fn compute_rgba_ssim_heatmap(
    baseline: &[u8],
    current: &[u8],
    width: u32,
    height: u32,
) -> Option<SsimDiffResult> {
    let expected = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if width == 0 || height == 0 || baseline.len() != expected || current.len() != expected {
        return None;
    }
    const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
    const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);

    let mut heat_fb = TileFramebuffer::new(width, height, RgbaColor::WHITE);
    let blocks_x = width.div_ceil(8);
    let blocks_y = height.div_ceil(8);
    let mut ssim_sum = 0.0f64;
    let mut min_ssim = 1.0f64;
    let mut total_blocks = 0u32;
    let mut changed_blocks = 0u32;
    let stride_bytes = (width as usize) * 4;

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let x0 = bx * 8;
            let y0 = by * 8;
            let x1 = (x0 + 8).min(width);
            let y1 = (y0 + 8).min(height);
            let n = f64::from((x1 - x0) * (y1 - y0));
            if n <= 0.0 {
                continue;
            }

            let (block_ssim, max_chan_diff) = if x1 - x0 == 8 && y1 - y0 == 8 {
                let off = ((y0 * width + x0) as usize) * 4;
                let (sa, sb, sa2, sb2, sab, mdiff) = papz_simd::ssim_8x8_luma_moments(
                    &baseline[off..],
                    &current[off..],
                    stride_bytes,
                );
                let mu_a = f64::from(sa) / 64.0;
                let mu_b = f64::from(sb) / 64.0;
                let var_a = (f64::from(sa2) / 64.0 - mu_a * mu_a).max(0.0);
                let var_b = (f64::from(sb2) / 64.0 - mu_b * mu_b).max(0.0);
                let cov = f64::from(sab) / 64.0 - mu_a * mu_b;
                let s = (((2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2))
                    / ((mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2)))
                    .clamp(0.0, 1.0);
                (s, mdiff)
            } else {
                let mut sum_a = 0.0f64;
                let mut sum_b = 0.0f64;
                let mut max_d = 0u8;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let idx = ((y * width + x) as usize) * 4;
                        let la = 0.299 * f64::from(baseline[idx])
                            + 0.587 * f64::from(baseline[idx + 1])
                            + 0.114 * f64::from(baseline[idx + 2]);
                        let lb = 0.299 * f64::from(current[idx])
                            + 0.587 * f64::from(current[idx + 1])
                            + 0.114 * f64::from(current[idx + 2]);
                        sum_a += la;
                        sum_b += lb;
                        let dr = baseline[idx].abs_diff(current[idx]);
                        let dg = baseline[idx + 1].abs_diff(current[idx + 1]);
                        let db = baseline[idx + 2].abs_diff(current[idx + 2]);
                        max_d = max_d.max(dr).max(dg).max(db);
                    }
                }
                let mu_a = sum_a / n;
                let mu_b = sum_b / n;
                let mut var_a = 0.0f64;
                let mut var_b = 0.0f64;
                let mut cov = 0.0f64;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let idx = ((y * width + x) as usize) * 4;
                        let da = (0.299 * f64::from(baseline[idx])
                            + 0.587 * f64::from(baseline[idx + 1])
                            + 0.114 * f64::from(baseline[idx + 2]))
                            - mu_a;
                        let db = (0.299 * f64::from(current[idx])
                            + 0.587 * f64::from(current[idx + 1])
                            + 0.114 * f64::from(current[idx + 2]))
                            - mu_b;
                        var_a += da * da;
                        var_b += db * db;
                        cov += da * db;
                    }
                }
                var_a /= n;
                var_b /= n;
                cov /= n;
                let s = (((2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2))
                    / ((mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2)))
                    .clamp(0.0, 1.0);
                (s, max_d)
            };

            ssim_sum += block_ssim;
            min_ssim = min_ssim.min(block_ssim);
            total_blocks += 1;

            let is_changed = block_ssim < 0.992 || max_chan_diff > 16;
            if is_changed {
                changed_blocks += 1;
            }

            let overlay: Option<(u8, u8, u8, f32)> = if !is_changed {
                None
            } else if block_ssim < 0.75 || max_chan_diff > 96 {
                Some((229, 0, 79, 0.74)) // Crimson high-delta regression
            } else if block_ssim < 0.93 || max_chan_diff > 48 {
                Some((255, 87, 34, 0.65)) // Deep orange medium delta
            } else {
                Some((255, 179, 0, 0.55)) // Amber minor shift
            };

            for y in y0..y1 {
                for x in x0..x1 {
                    let idx = ((y * width + x) as usize) * 4;
                    let luma = (0.299 * f32::from(current[idx])
                        + 0.587 * f32::from(current[idx + 1])
                        + 0.114 * f32::from(current[idx + 2]))
                    .round() as u8;
                    // Dimmed high-key grayscale ghost of current screenshot for visual context
                    let ghost = ((u16::from(luma) + 255 * 2) / 3) as u8;
                    let (r, g, b) = if let Some((hr, hg, hb, a)) = overlay {
                        let inv = 1.0 - a;
                        (
                            (f32::from(hr) * a + f32::from(ghost) * inv).round() as u8,
                            (f32::from(hg) * a + f32::from(ghost) * inv).round() as u8,
                            (f32::from(hb) * a + f32::from(ghost) * inv).round() as u8,
                        )
                    } else {
                        (ghost, ghost, ghost)
                    };
                    heat_fb.pixels[idx] = r;
                    heat_fb.pixels[idx + 1] = g;
                    heat_fb.pixels[idx + 2] = b;
                    heat_fb.pixels[idx + 3] = 255;
                }
            }
        }
    }

    let mean_ssim = if total_blocks == 0 {
        1.0
    } else {
        (ssim_sum / f64::from(total_blocks)).clamp(0.0, 1.0)
    };
    Some(SsimDiffResult {
        mean_ssim,
        min_block_ssim: min_ssim,
        changed_blocks,
        total_blocks,
        width,
        height,
        heatmap_png: heat_fb.encode_png(),
    })
}

/// Encoded PNG input tile for `compose_png_sheet`.
#[derive(Debug, Clone, Copy)]
pub struct PngSheetInput<'a> {
    pub png_bytes: &'a [u8],
    pub label: Option<&'a str>,
    pub label_color: Option<[u8; 4]>,
}

/// Decodes one or more PNG screenshots, composes them with the shared `sheet` engine
/// (synced from `piccy/src/sheet.rs`), and encodes a fast lossless PNG without external tools.
///
/// # Errors
/// Returns `SheetError` if `inputs` is empty, any PNG fails decoding, or dimensions exceed limits.
pub fn compose_png_sheet(
    inputs: &[PngSheetInput<'_>],
    opts: &SheetOptions,
) -> Result<(u32, u32, Vec<u8>), SheetError> {
    if inputs.is_empty() {
        return Err(SheetError::EmptyTiles);
    }
    let mut decoded: Vec<(u32, u32, Vec<u8>)> = Vec::with_capacity(inputs.len());
    for (index, item) in inputs.iter().enumerate() {
        let Some((w, h, rgba)) = decode_png_rgba(item.png_bytes) else {
            return Err(SheetError::InvalidTileBuffer { index });
        };
        decoded.push((w, h, rgba));
    }
    let tiles: Vec<SheetTile<'_>> = decoded
        .iter()
        .zip(inputs.iter())
        .map(|((w, h, rgba), item)| SheetTile {
            width: *w,
            height: *h,
            rgba: rgba.as_slice(),
            label: item.label,
            label_color: item.label_color,
        })
        .collect();
    let composed = compose_rgba_sheet(&tiles, opts)?;
    let png = encode_rgba_png_fast(&composed.rgba, composed.width, composed.height);
    Ok((composed.width, composed.height, png))
}

/// Decodes one or more PNG, JPEG, or WebP images, composes them with the shared `sheet` engine,
/// and encodes a fast lossless PNG without external tools.
///
/// # Errors
/// Returns `SheetError` if `inputs` is empty, any image fails decoding, or dimensions exceed limits.
pub fn compose_image_sheet(
    inputs: &[PngSheetInput<'_>],
    opts: &SheetOptions,
) -> Result<(u32, u32, Vec<u8>), SheetError> {
    if inputs.is_empty() {
        return Err(SheetError::EmptyTiles);
    }
    let limits = ImageDecodeLimits::for_sheet();
    let mut decoded: Vec<DecodedImage> = Vec::with_capacity(inputs.len());
    for (index, item) in inputs.iter().enumerate() {
        let Ok(img) = decode_image_rgba(item.png_bytes, &limits) else {
            return Err(SheetError::InvalidTileBuffer { index });
        };
        decoded.push(img);
    }
    let tiles: Vec<SheetTile<'_>> = decoded
        .iter()
        .zip(inputs.iter())
        .map(|(img, item)| SheetTile {
            width: img.width,
            height: img.height,
            rgba: img.rgba.as_ref(),
            label: item.label,
            label_color: item.label_color,
        })
        .collect();
    let composed = compose_rgba_sheet(&tiles, opts)?;
    let png = encode_rgba_png_fast(&composed.rgba, composed.width, composed.height);
    Ok((composed.width, composed.height, png))
}

/// Decodes two PNG, JPEG, or WebP screenshots, normalizes mismatched dimensions onto a union
/// canvas, and computes an `8x8` SSIM score + lossless diff heatmap PNG.
#[must_use]
pub fn compare_image_ssim_heatmap(baseline: &[u8], current: &[u8]) -> Option<SsimDiffResult> {
    let limits = ImageDecodeLimits::for_sheet();
    let img_a = decode_image_rgba(baseline, &limits).ok()?;
    let img_b = decode_image_rgba(current, &limits).ok()?;
    if img_a.width == img_b.width && img_a.height == img_b.height {
        return compute_rgba_ssim_heatmap(
            img_a.rgba.as_ref(),
            img_b.rgba.as_ref(),
            img_a.width,
            img_a.height,
        );
    }
    let uw = img_a.width.max(img_b.width);
    let uh = img_a.height.max(img_b.height);
    let norm_a = blit_onto_canvas(img_a.rgba.as_ref(), img_a.width, img_a.height, uw, uh);
    let norm_b = blit_onto_canvas(img_b.rgba.as_ref(), img_b.width, img_b.height, uw, uh);
    compute_rgba_ssim_heatmap(&norm_a, &norm_b, uw, uh)
}

/// Decodes two PNG screenshots, normalizes mismatched viewport heights onto a union canvas,
/// and computes an `8x8` SSIM score + lossless diff heatmap PNG.
#[must_use]
pub fn compare_png_ssim_heatmap(baseline_png: &[u8], current_png: &[u8]) -> Option<SsimDiffResult> {
    let (wa, ha, rgba_a) = decode_png_rgba(baseline_png)?;
    let (wb, hb, rgba_b) = decode_png_rgba(current_png)?;
    if wa == wb && ha == hb {
        return compute_rgba_ssim_heatmap(&rgba_a, &rgba_b, wa, ha);
    }
    let uw = wa.max(wb);
    let uh = ha.max(hb);
    let norm_a = blit_onto_canvas(&rgba_a, wa, ha, uw, uh);
    let norm_b = blit_onto_canvas(&rgba_b, wb, hb, uw, uh);
    compute_rgba_ssim_heatmap(&norm_a, &norm_b, uw, uh)
}

fn blit_onto_canvas(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let mut dst = vec![0u8; (dw as usize) * (dh as usize) * 4];
    let row_src = (sw as usize) * 4;
    let row_dst = (dw as usize) * 4;
    for y in 0..(sh as usize) {
        let s0 = y * row_src;
        let d0 = y * row_dst;
        dst[d0..d0 + row_src].copy_from_slice(&src[s0..s0 + row_src]);
    }
    dst
}

/// Generates a self-contained static HTML visual-regression report comparing Baseline, Current,
/// and `8x8` SSIM thermal heatmaps side by side.
#[must_use]
pub fn render_visual_regression_html(entries: &[VisualDiffHtmlEntry], threshold: f64) -> String {
    let mut out = String::with_capacity(2048 + entries.len() * 768);
    let pass_count = entries.iter().filter(|e| e.passed).count();
    out.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
        <title>papz Visual Regression SSIM Report</title>\
        <style>\
        body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:24px;background:#f8fafc;color:#0f172a}\
        header{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid #cbd5e1;padding-bottom:12px;margin-bottom:20px}\
        .card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:20px}\
        .meta{display:flex;gap:12px;align-items:center;margin-bottom:12px;font-size:14px}\
        .badge{padding:2px 8px;border-radius:4px;font-weight:600;font-size:12px}\
        .pass{background:#dcfce7;color:#166534}.fail{background:#fee2e2;color:#991b1b}\
        .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}\
        figure{margin:0}figcaption{font-size:12px;color:#475569;margin-bottom:4px;font-weight:600}\
        img{width:100%;height:auto;border:1px solid #e2e8f0;border-radius:4px;background:#fff}\
        </style></head><body>",
    );
    out.push_str(&format!(
        "<header><h1>papz 8x8 SSIM Visual Regression</h1>\
        <div><strong>{pass_count} / {}</strong> passed (threshold {:.4})</div></header>",
        entries.len(),
        threshold
    ));
    for e in entries {
        let (cls, label) = if e.passed {
            ("pass", "PASS")
        } else {
            ("fail", "DIFF")
        };
        out.push_str(&format!(
            "<section class=\"card\"><div class=\"meta\">\
            <span class=\"badge {cls}\">{label}</span>\
            <strong>{}</strong><span>({})</span>\
            <span>SSIM: <code>{:.4}</code></span>\
            <span>Changed 8x8 blocks: <code>{} / {}</code></span>\
            </div><div class=\"grid\">\
            <figure><figcaption>Baseline</figcaption><img src=\"{}\" alt=\"Baseline\"></figure>\
            <figure><figcaption>Current</figcaption><img src=\"{}\" alt=\"Current\"></figure>\
            <figure><figcaption>8x8 SSIM Heatmap</figcaption><img src=\"{}\" alt=\"SSIM Heatmap\"></figure>\
            </div></section>",
            escape_html(&e.route_label),
            escape_html(&e.viewport),
            e.mean_ssim,
            e.changed_blocks,
            e.total_blocks,
            escape_html(&e.baseline_rel),
            escape_html(&e.current_rel),
            escape_html(&e.heatmap_rel),
        ));
    }
    out.push_str("</body></html>");
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn relative_luminance(c: RgbaColor) -> f64 {
    let lin = |chan: u8| -> f64 {
        let s = f64::from(chan) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b)
}

/// Emits a clean-room ISO 32000-1 (PDF 1.7) document with selectable Helvetica vector text
/// and painted layout boxes (not a blurry raster JPEG-in-PDF wrapper).
#[must_use]
pub fn render_selectable_pdf(
    title: &str,
    commands: &[PaintCommand],
    page_w: f32,
    page_h: f32,
) -> Vec<u8> {
    let w = page_w.clamp(200.0, 4096.0);
    let h = page_h.clamp(200.0, 8192.0);
    let mut stream = String::new();

    for cmd in commands {
        let pdf_y = (h - cmd.rect.y - cmd.rect.height).max(0.0);
        if let Some(fill) = cmd.fill.filter(|c| c.a > 0) {
            stream.push_str(&format!(
                "{:.3} {:.3} {:.3} rg {:.1} {:.1} {:.1} {:.1} re f\n",
                f32::from(fill.r) / 255.0,
                f32::from(fill.g) / 255.0,
                f32::from(fill.b) / 255.0,
                cmd.rect.x,
                pdf_y,
                cmd.rect.width,
                cmd.rect.height
            ));
        }
        if let Some((bw, bc)) = cmd.border {
            stream.push_str(&format!(
                "{:.1} w {:.3} {:.3} {:.3} RG {:.1} {:.1} {:.1} {:.1} re S\n",
                bw.max(0.5),
                f32::from(bc.r) / 255.0,
                f32::from(bc.g) / 255.0,
                f32::from(bc.b) / 255.0,
                cmd.rect.x,
                pdf_y,
                cmd.rect.width,
                cmd.rect.height
            ));
        }
        if let Some((ref txt, tc, font_px)) = cmd.text {
            let escaped = escape_pdf_literal(txt);
            let text_y = (h - cmd.rect.y - font_px).max(4.0);
            stream.push_str(&format!(
                "BT /F1 {:.1} Tf {:.3} {:.3} {:.3} rg {:.1} {:.1} Td ({escaped}) Tj ET\n",
                font_px.clamp(8.0, 48.0),
                f32::from(tc.r) / 255.0,
                f32::from(tc.g) / 255.0,
                f32::from(tc.b) / 255.0,
                cmd.rect.x + 2.0,
                text_y
            ));
        }
    }

    let safe_title = escape_pdf_literal(title);
    let obj1 = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec();
    let obj2 = b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_vec();
    let obj3 = format!(
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w:.0} {h:.0}] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
    )
    .into_bytes();
    let obj4 = b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n".to_vec();
    let obj5 = format!(
        "5 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
        stream.len()
    )
    .into_bytes();
    let obj6 = format!("6 0 obj\n<< /Title ({safe_title}) /Producer (papz-builtin) >>\nendobj\n")
        .into_bytes();

    let mut pdf = Vec::with_capacity(512 + stream.len());
    pdf.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::with_capacity(6);
    for obj in [&obj1, &obj2, &obj3, &obj4, &obj5, &obj6] {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 7 /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

fn escape_pdf_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            // Encode WinAnsiEncoding (Windows-1252) codepoints as standard PDF octal escapes.
            c => {
                if let Some(b) = unicode_to_winansi(c) {
                    out.push_str(&format!("\\{b:03o}"));
                } else {
                    out.push('?');
                }
            }
        }
    }
    out
}

const fn unicode_to_winansi(ch: char) -> Option<u8> {
    let cp = ch as u32;
    if cp >= 0xA0 && cp <= 0xFF {
        return Some(cp as u8);
    }
    match ch {
        '\u{20AC}' => Some(0x80), // €
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85), // …
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91), // ‘
        '\u{2019}' => Some(0x92), // ’
        '\u{201C}' => Some(0x93), // “
        '\u{201D}' => Some(0x94), // ”
        '\u{2022}' => Some(0x95), // •
        '\u{2013}' => Some(0x96), // –
        '\u{2014}' => Some(0x97), // —
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99), // ™
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        _ => None,
    }
}

const fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10011, 0b10101, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '[' => [
            0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110,
        ],
        ']' => [
            0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100,
        ],
        ':' => [
            0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        ' ' => [0; 7],
        _ => [
            0b01110, 0b10001, 0b00010, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_layout::probe_image_dimensions;

    #[test]
    fn encodes_valid_png_and_selectable_vector_pdf_and_wcag_contrast() {
        let mut fb = TileFramebuffer::new(320, 200, RgbaColor::WHITE);
        fb.fill_rect(
            LayoutRect {
                x: 12.0,
                y: 12.0,
                width: 120.0,
                height: 36.0,
            },
            RgbaColor::BLACK,
        );
        fb.draw_text_line(18.0, 20.0, "[1] SUBMIT", RgbaColor::WHITE, 1);
        let png = fb.encode_png();
        assert_eq!(probe_image_dimensions(&png), Some((320, 200)));

        let pdf = render_selectable_pdf(
            "Test Doc",
            &[PaintCommand {
                rect: LayoutRect {
                    x: 16.0,
                    y: 16.0,
                    width: 200.0,
                    height: 24.0,
                },
                fill: None,
                border: None,
                border_sides: None,
                text: Some(("Hello Vector PDF".into(), RgbaColor::BLACK, 14.0)),
                image: None,
                svg: None,
            }],
            612.0,
            792.0,
        );
        let pdf_str = String::from_utf8_lossy(&pdf);
        assert!(pdf_str.starts_with("%PDF-1.7"));
        assert!(pdf_str.contains("(Hello Vector PDF) Tj"));

        let ratio = wcag_contrast_ratio(
            RgbaColor {
                r: 0,
                g: 0,
                b: 0,
                a: 255,
            },
            RgbaColor::WHITE,
        );
        assert!((ratio - 21.0).abs() < 0.05);
    }

    #[test]
    fn rasterizes_truetype_glyf_outlines_and_generates_png_ssim_heatmaps() {
        // 1. Build a synthetic valid TrueType font (`head`, `maxp`, `hhea`, `hmtx`, `cmap`, `loca`, `glyf`)
        //    whose glyph 1 ('A') has a closed rectangular contour (100,0)->(100,700)->(500,700)->(500,0).
        let ttf_bytes = build_synthetic_glyf_ttf();
        let font = TrueTypeFont::from_bytes(ttf_bytes).expect("parse synthetic glyf ttf");
        assert_eq!(font.glyph_id('A'), 1);

        let mut fb_a = TileFramebuffer::new(128, 64, RgbaColor::WHITE);
        fb_a.draw_text_styled(8.0, 8.0, "AAA", RgbaColor::BLACK, 28.0, Some(&font));
        let non_white = fb_a
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] < 250)
            .count();
        assert!(
            non_white >= 120,
            "TrueType glyf scanline rasterizer must fill glyph interior (got {non_white} px)"
        );

        // Also test live system `.ttf` outline rendering when present on the host!
        if let Some(sys_ttf) = system_default_truetype_font() {
            let mut fb_sys = TileFramebuffer::new(240, 64, RgbaColor::WHITE);
            fb_sys.draw_text_styled(
                8.0,
                8.0,
                "Hello papz!",
                RgbaColor::BLACK,
                22.0,
                Some(sys_ttf),
            );
            let sys_ink = fb_sys
                .pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| px[0] < 250)
                .count();
            assert!(sys_ink >= 80, "system TTF rendered {sys_ink} ink pixels");
        }

        // 2. Round-trip lossless PNG encode -> `decode_png_rgba` -> `compare_png_ssim_heatmap`.
        let png_a = fb_a.encode_png();
        let (dw, dh, decoded_a) = decode_png_rgba(&png_a).expect("decode png");
        assert_eq!((dw, dh), (128, 64));
        assert_eq!(decoded_a, fb_a.pixels);

        let mut fb_b = TileFramebuffer::new(128, 64, RgbaColor::WHITE);
        fb_b.draw_text_styled(8.0, 8.0, "AAA", RgbaColor::BLACK, 28.0, Some(&font));
        fb_b.fill_rect(
            LayoutRect {
                x: 80.0,
                y: 12.0,
                width: 32.0,
                height: 32.0,
            },
            RgbaColor {
                r: 220,
                g: 20,
                b: 60,
                a: 255,
            },
        );
        let png_b = fb_b.encode_png();

        let ident = compare_png_ssim_heatmap(&png_a, &png_a).expect("ident ssim");
        assert!((ident.mean_ssim - 1.0).abs() < 1e-6);
        assert_eq!(ident.changed_blocks, 0);

        let diff = compare_png_ssim_heatmap(&png_a, &png_b).expect("diff ssim");
        assert!(diff.mean_ssim < 0.96, "mean_ssim={}", diff.mean_ssim);
        assert!(diff.changed_blocks >= 16);
        assert_eq!(probe_image_dimensions(&diff.heatmap_png), Some((128, 64)));

        let html = render_visual_regression_html(
            &[VisualDiffHtmlEntry {
                route_label: "/dashboard".into(),
                viewport: "desktop".into(),
                mean_ssim: diff.mean_ssim,
                changed_blocks: diff.changed_blocks,
                total_blocks: diff.total_blocks,
                passed: false,
                baseline_rel: "baseline/root_desktop.png".into(),
                current_rel: "root_desktop.png".into(),
                heatmap_rel: "root_desktop_diff.png".into(),
            }],
            0.985,
        );
        assert!(html.contains("8x8 SSIM Heatmap"));
        assert!(html.contains("root_desktop_diff.png"));
    }

    fn build_synthetic_glyf_ttf() -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000
        head[50..52].copy_from_slice(&1i16.to_be_bytes()); // indexToLocFormat = 1 (long u32 loca)

        let mut maxp = vec![0u8; 6];
        maxp[4..6].copy_from_slice(&2u16.to_be_bytes()); // numGlyphs = 2 (.notdef + 'A')

        let mut hhea = vec![0u8; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes()); // ascender
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes()); // descender
        hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numOfLongHorMetrics = 2

        let mut hmtx = Vec::new();
        hmtx.extend_from_slice(&500u16.to_be_bytes());
        hmtx.extend_from_slice(&0i16.to_be_bytes());
        hmtx.extend_from_slice(&650u16.to_be_bytes());
        hmtx.extend_from_slice(&100i16.to_be_bytes());

        // Format 4 cmap mapping 'A' (65) -> gid 1.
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
        cmap.extend_from_slice(&65u16.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&65u16.to_be_bytes());
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes());
        cmap.extend_from_slice(&(-64i16).to_be_bytes());
        cmap.extend_from_slice(&1i16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());

        // Simple glyph 1: 1 contour of 4 on-curve points: (100,0) -> (100,700) -> (500,700) -> (500,0)
        let mut glyf = Vec::new();
        glyf.extend_from_slice(&1i16.to_be_bytes()); // numberOfContours = 1
        glyf.extend_from_slice(&100i16.to_be_bytes()); // xMin
        glyf.extend_from_slice(&0i16.to_be_bytes()); // yMin
        glyf.extend_from_slice(&500i16.to_be_bytes()); // xMax
        glyf.extend_from_slice(&700i16.to_be_bytes()); // yMax
        glyf.extend_from_slice(&3u16.to_be_bytes()); // endPtsOfContours[0] = 3 (4 points)
        glyf.extend_from_slice(&0u16.to_be_bytes()); // instructionLength = 0
                                                     // 4 flags, all ON_CURVE (0x01) with 16-bit signed deltas (0x00)
        glyf.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]);
        // X deltas: +100, 0, +400, 0
        for dx in [100i16, 0, 400, 0] {
            glyf.extend_from_slice(&dx.to_be_bytes());
        }
        // Y deltas: 0, +700, 0, -700
        for dy in [0i16, 700, 0, -700] {
            glyf.extend_from_slice(&dy.to_be_bytes());
        }

        // Long loca: gid 0 -> 0..0 (empty), gid 1 -> 0..glyf.len()
        let mut loca = Vec::new();
        loca.extend_from_slice(&0u32.to_be_bytes());
        loca.extend_from_slice(&0u32.to_be_bytes());
        loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());

        let tables: [(&[u8; 4], &[u8]); 7] = [
            (b"head", &head),
            (b"maxp", &maxp),
            (b"hhea", &hhea),
            (b"hmtx", &hmtx),
            (b"cmap", &cmap),
            (b"loca", &loca),
            (b"glyf", &glyf),
        ];
        let mut ttf = Vec::new();
        ttf.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        ttf.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        ttf.extend_from_slice(&64u16.to_be_bytes());
        ttf.extend_from_slice(&2u16.to_be_bytes());
        ttf.extend_from_slice(&0u16.to_be_bytes());

        let mut cursor = 12 + tables.len() * 16;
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
        ttf
    }
}
