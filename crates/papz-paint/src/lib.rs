//! Demand-driven Stage-3 CPU 2D painter, lossless PNG encoder, WCAG 2.1 contrast math,
//! and selectable vector PDF 1.7 writer for `papz-builtin`.
//!
//! Allocated strictly when `papz` requests a screenshot, Set-of-Mark annotation, or PDF.

#![forbid(unsafe_code)]

use bytes::BytesMut;
use papz_layout::LayoutRect;
use papz_math::fast_hash_bytes;
use papz_style::RgbaColor;
use sqwsh::http::{HttpCompressionPreset, HttpEncoder, HttpEncoding};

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
}
