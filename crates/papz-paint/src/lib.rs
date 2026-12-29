//! Demand-driven Stage-3 CPU 2D painter, lossless PNG encoder, WCAG 2.1 contrast math,
//! and selectable vector PDF 1.7 writer for `papz-builtin`.
//!
//! Allocated strictly when `papz` requests a screenshot, Set-of-Mark annotation, or PDF.

#![forbid(unsafe_code)]

pub mod ttf_glyf;

pub use ttf_glyf::{system_default_truetype_font, TrueTypeFont};

use bytes::BytesMut;
use papz_layout::LayoutRect;
use papz_math::fast_hash_bytes;
use papz_style::RgbaColor;
use sqwsh::http::{
    HttpCompressionPreset, HttpDecodeLimits, HttpDecoder, HttpEncoder, HttpEncoding,
};

pub const TILE_SIZE: u32 = 64;

#[derive(Debug, Clone)]
pub struct PaintCommand {
    pub rect: LayoutRect,
    pub fill: Option<RgbaColor>,
    pub border: Option<(f32, RgbaColor)>,
    pub text: Option<(String, RgbaColor, f32)>,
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
        for px in pixels.as_chunks_mut::<4>().0 {
            px[0] = clear.r;
            px[1] = clear.g;
            px[2] = clear.b;
            px[3] = clear.a;
        }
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
        for y in y0..y1 {
            let row_start = ((y * self.width + x0) as usize) * 4;
            let row_end = ((y * self.width + x1) as usize) * 4;
            for px in self.pixels[row_start..row_end].as_chunks_mut::<4>().0 {
                px[0] = color.r;
                px[1] = color.g;
                px[2] = color.b;
                px[3] = color.a;
            }
        }
        self.mark_rect_dirty(x0, y0, x1, y1);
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

    /// Encodes the RGBA8 framebuffer into a valid lossless PNG image (`#![forbid(unsafe_code)]`).
    #[must_use]
    pub fn encode_png(&self) -> Vec<u8> {
        let row_bytes = (self.width as usize) * 4;
        let mut raw_scanlines = Vec::with_capacity((row_bytes + 1) * (self.height as usize));
        for y in 0..(self.height as usize) {
            raw_scanlines.push(0u8); // Filter type 0 (None)
            let start = y * row_bytes;
            raw_scanlines.extend_from_slice(&self.pixels[start..start + row_bytes]);
        }

        let mut idat_buf = BytesMut::with_capacity(raw_scanlines.len() / 4 + 64);
        if let Ok(mut enc) =
            HttpEncoder::new(HttpEncoding::Deflate, HttpCompressionPreset::WebDynamic)
        {
            let _ = enc.push_chunk(&raw_scanlines, &mut idat_buf);
            let _ = enc.finish(&mut idat_buf);
        }
        let idat_data = idat_buf.to_vec();

        let mut png = Vec::with_capacity(64 + idat_data.len());
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&self.width.to_be_bytes());
        ihdr[4..8].copy_from_slice(&self.height.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // color type RGBA
        write_png_chunk(&mut png, b"IHDR", &ihdr);
        write_png_chunk(&mut png, b"IDAT", &idat_data);
        write_png_chunk(&mut png, b"IEND", &[]);
        png
    }
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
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

/// Decodes an 8-bit lossless PNG (Color Types `0`, `2`, `4`, `6`; Filter Types `0..=4`) into
/// `(width, height, rgba8_pixels)` in pure `#![forbid(unsafe_code)]` Rust via `sqwsh` zlib.
#[must_use]
pub fn decode_png_rgba(png_bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut idat_compressed = Vec::new();

    while pos + 12 <= png_bytes.len() {
        let len = u32::from_be_bytes([
            png_bytes[pos],
            png_bytes[pos + 1],
            png_bytes[pos + 2],
            png_bytes[pos + 3],
        ]) as usize;
        let kind = &png_bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > png_bytes.len() {
            return None;
        }
        let chunk = &png_bytes[data_start..data_end];
        match kind {
            b"IHDR" => {
                if chunk.len() < 13 {
                    return None;
                }
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let bit_depth = chunk[8];
                color_type = chunk[9];
                let interlace = chunk[12];
                if width == 0
                    || height == 0
                    || width > 8_192
                    || height > 8_192
                    || bit_depth != 8
                    || !matches!(color_type, 0 | 2 | 4 | 6)
                    || interlace != 0
                {
                    return None;
                }
                saw_ihdr = true;
            }
            b"IDAT" => {
                if idat_compressed.len().saturating_add(chunk.len()) > 32 * 1024 * 1024 {
                    return None;
                }
                idat_compressed.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if !saw_ihdr || idat_compressed.is_empty() {
        return None;
    }
    let bpp: usize = match color_type {
        0 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return None,
    };
    let stride = (width as usize).checked_mul(bpp)?;
    let expected_raw = (height as usize).checked_mul(stride + 1)?;
    if expected_raw > 128 * 1024 * 1024 {
        return None;
    }

    let limits = HttpDecodeLimits {
        max_output_bytes: (expected_raw + 64) as u64,
        max_ratio: 4096.0,
        ratio_grace_bytes: (expected_raw + 64) as u64,
    };
    let mut dec = HttpDecoder::new(HttpEncoding::Deflate, limits).ok()?;
    let mut raw = BytesMut::with_capacity(expected_raw);
    dec.push_chunk(&idat_compressed, &mut raw).ok()?;
    dec.finish(&mut raw).ok()?;
    if raw.len() < expected_raw {
        return None;
    }

    let mut prev_row = vec![0u8; stride];
    let mut cur_row = vec![0u8; stride];
    let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);

    for y in 0..(height as usize) {
        let row_off = y * (stride + 1);
        let filter = raw[row_off];
        let src = &raw[row_off + 1..row_off + 1 + stride];
        for i in 0..stride {
            let left = if i >= bpp { cur_row[i - bpp] } else { 0 };
            let up = prev_row[i];
            let up_left = if i >= bpp { prev_row[i - bpp] } else { 0 };
            cur_row[i] = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(left),
                2 => src[i].wrapping_add(up),
                3 => src[i].wrapping_add(((u16::from(left) + u16::from(up)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(left, up, up_left)),
                _ => return None,
            };
        }
        match color_type {
            6 => rgba.extend_from_slice(&cur_row),
            2 => {
                for rgb in cur_row.as_chunks::<3>().0 {
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            4 => {
                for ga in cur_row.as_chunks::<2>().0 {
                    rgba.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
                }
            }
            0 => {
                for &g in &cur_row {
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
            }
            _ => return None,
        }
        prev_row.copy_from_slice(&cur_row);
    }
    Some((width, height, rgba))
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let pa = (p - i32::from(a)).abs();
    let pb = (p - i32::from(b)).abs();
    let pc = (p - i32::from(c)).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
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

            let mut sum_a = 0.0f64;
            let mut sum_b = 0.0f64;
            let mut max_chan_diff = 0u8;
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
                    max_chan_diff = max_chan_diff.max(dr).max(dg).max(db);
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
            let block_ssim = (((2.0 * mu_a * mu_b + C1) * (2.0 * cov + C2))
                / ((mu_a * mu_a + mu_b * mu_b + C1) * (var_a + var_b + C2)))
                .clamp(0.0, 1.0);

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
    let obj4 =
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".to_vec();
    let obj5 = format!(
        "5 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
        stream.len()
    )
    .into_bytes();
    let obj6 = format!("6 0 obj\n<< /Title ({safe_title}) /Producer (papz-builtin) >>\nendobj\n")
        .into_bytes();

    let mut pdf = Vec::with_capacity(512 + stream.len());
    pdf.extend_from_slice(b"%PDF-1.7\n");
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
            _ => out.push('?'),
        }
    }
    out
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
                text: Some(("Hello Vector PDF".into(), RgbaColor::BLACK, 14.0)),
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
