#![forbid(unsafe_code)]

//! Pure-RGBA `#![forbid(unsafe_code)]` contact-sheet, montage, border, and TrueType caption
//! compositor.
//!
//! Canonical shared source owned by `piccy` (`src/sheet.rs`) and kept in sync as a vendored copy
//! inside `papz` (`papz-paint/src/sheet.rs`) alongside `8x8` SSIM heatmaps. Zero external image
//! crate dependencies: operates directly on RGBA8 buffers with SIMD span fills and TrueType `glyf`
//! glyph blending (falling back to a built-in 5x7 ASCII bitmap font on minimal fontless hosts).

use std::fmt;

use crate::ttf_glyf::{draw_truetype_text, system_default_truetype_font, TrueTypeFont};
use papz_simd::fill_rgba_slice;

/// How each input tile is fitted into its target cell when resizing is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetFit {
    /// Aspect-preserving letterbox inside the cell (never crops UI edges).
    Contain,
    /// Aspect-preserving center-crop filling the entire cell.
    Cover,
    /// Non-uniform stretch to exact cell dimensions.
    Stretch,
}

impl SheetFit {
    /// Parse a CLI or config fit string (`contain`, `cover`, `stretch`/`fill`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "contain" | "fit" | "inside" => Some(Self::Contain),
            "cover" | "crop" => Some(Self::Cover),
            "stretch" | "fill" => Some(Self::Stretch),
            _ => None,
        }
    }
}

/// Vertical placement of each tile's caption bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SheetCaptionPos {
    Top,
    Bottom,
}

impl SheetCaptionPos {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "top" | "north" => Some(Self::Top),
            "bottom" | "south" => Some(Self::Bottom),
            _ => None,
        }
    }
}

/// Single RGBA8 input tile to place onto a contact sheet.
#[derive(Debug, Clone, Copy)]
pub struct SheetTile<'a> {
    pub width: u32,
    pub height: u32,
    pub rgba: &'a [u8],
    pub label: Option<&'a str>,
    pub label_color: Option<[u8; 4]>,
}

/// Layout, styling, and bomb-cap configuration for `compose_rgba_sheet`.
#[derive(Debug, Clone)]
pub struct SheetOptions {
    /// Grid column count (`0` = auto: 1 for 1 tile, 2 for 2..=4, 3 for 5..=9, 4 for 10+).
    pub columns: u32,
    /// Target content width per tile cell (`0` = auto from tile dimensions).
    pub cell_width: u32,
    /// Target content height per tile cell (`0` = auto from tile dimensions or aspect ratio).
    pub cell_height: u32,
    /// Tile scaling strategy when source dimensions differ from cell dimensions.
    pub fit: SheetFit,
    /// Pixel gutter between adjacent tiles.
    pub gap: u32,
    /// Outer margin around the entire sheet in pixels.
    pub border: u32,
    /// Outer sheet and gutter fill color (`#09090b` by default).
    pub background: [u8; 4],
    /// Letterbox and alpha-compositing backdrop inside each tile (`#111114` by default).
    pub cell_bg: [u8; 4],
    /// Caption bar height in pixels when any tile has a non-empty label (`0` disables captions).
    pub caption_height: u32,
    /// Caption bar background color (`#111114` by default).
    pub caption_bg: [u8; 4],
    /// Default caption text color when `SheetTile::label_color` is `None`.
    pub caption_fg: [u8; 4],
    /// Caption font size in pixels.
    pub caption_font_size: f32,
    /// Whether tile captions sit above (`Top`) or below (`Bottom`) each tile.
    pub caption_pos: SheetCaptionPos,
    /// Optional sheet-wide header title drawn above the grid.
    pub title: Option<String>,
    /// Height of the sheet title bar in pixels when `title` is non-empty.
    pub title_height: u32,
    /// Sheet title text color.
    pub title_fg: [u8; 4],
    /// Optional 1px border framing each tile card (`Some([39, 39, 42, 255])` by default).
    pub tile_border_color: Option<[u8; 4]>,
    /// Maximum allowed output pixel count (decompression/allocation guard).
    pub max_pixels: u64,
    /// Maximum allowed output edge in pixels.
    pub max_edge: u32,
}

impl Default for SheetOptions {
    fn default() -> Self {
        Self {
            columns: 0,
            cell_width: 0,
            cell_height: 0,
            fit: SheetFit::Contain,
            gap: 16,
            border: 20,
            background: [9, 9, 11, 255],
            cell_bg: [17, 17, 20, 255],
            caption_height: 38,
            caption_bg: [17, 17, 20, 255],
            caption_fg: [228, 228, 231, 255],
            caption_font_size: 16.0,
            caption_pos: SheetCaptionPos::Top,
            title: None,
            title_height: 44,
            title_fg: [250, 250, 250, 255],
            tile_border_color: Some([39, 39, 42, 255]),
            max_pixels: 64_000_000,
            max_edge: 16_384,
        }
    }
}

/// Composed RGBA8 contact sheet output.
#[derive(Debug, Clone)]
pub struct SheetImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub columns: u32,
    pub rows: u32,
}

/// Validation and safety-limit errors returned by `compose_rgba_sheet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SheetError {
    EmptyTiles,
    InvalidTileBuffer { index: usize },
    InvalidOptions(&'static str),
    DimensionsExceeded { width: u32, height: u32 },
}

impl fmt::Display for SheetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTiles => write!(f, "sheet requires at least one input tile"),
            Self::InvalidTileBuffer { index } => {
                write!(f, "tile {index} has invalid dimensions or RGBA buffer length")
            }
            Self::InvalidOptions(msg) => write!(f, "invalid sheet options: {msg}"),
            Self::DimensionsExceeded { width, height } => {
                write!(f, "output sheet dimensions {width}x{height} exceed safety limits")
            }
        }
    }
}

impl std::error::Error for SheetError {}

/// Parse `#rgb`, `#rrggbb`, or `#rrggbbaa` hex color into RGBA8 bytes.
#[must_use]
pub fn parse_hex_color(hex: &str, default: [u8; 4]) -> [u8; 4] {
    let s = hex.trim().trim_start_matches('#');
    match s.len() {
        3 => {
            let r = u8::from_str_radix(&s[0..1], 16).ok();
            let g = u8::from_str_radix(&s[1..2], 16).ok();
            let b = u8::from_str_radix(&s[2..3], 16).ok();
            match (r, g, b) {
                (Some(r), Some(g), Some(b)) => [r * 17, g * 17, b * 17, 255],
                _ => default,
            }
        }
        6 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok();
            let g = u8::from_str_radix(&s[2..4], 16).ok();
            let b = u8::from_str_radix(&s[4..6], 16).ok();
            match (r, g, b) {
                (Some(r), Some(g), Some(b)) => [r, g, b, 255],
                _ => default,
            }
        }
        8 => {
            let r = u8::from_str_radix(&s[0..2], 16).ok();
            let g = u8::from_str_radix(&s[2..4], 16).ok();
            let b = u8::from_str_radix(&s[4..6], 16).ok();
            let a = u8::from_str_radix(&s[6..8], 16).ok();
            match (r, g, b, a) {
                (Some(r), Some(g), Some(b), Some(a)) => [r, g, b, a],
                _ => default,
            }
        }
        _ => default,
    }
}

/// Composes one or more RGBA8 tiles into a labeled, bordered grid or strip contact sheet.
///
/// # Errors
/// Returns `SheetError` if `tiles` is empty, any tile RGBA slice does not match `width * height * 4`,
/// or the computed canvas exceeds `opts.max_pixels` / `opts.max_edge`.
pub fn compose_rgba_sheet(
    tiles: &[SheetTile<'_>],
    opts: &SheetOptions,
) -> Result<SheetImage, SheetError> {
    compose_rgba_sheet_with_font(tiles, opts, system_default_truetype_font())
}

/// Same as `compose_rgba_sheet`, with an explicit optional `TrueTypeFont` (for tests or custom fonts).
///
/// # Errors
/// Returns `SheetError` on invalid input tiles or safety-cap violation.
pub fn compose_rgba_sheet_with_font(
    tiles: &[SheetTile<'_>],
    opts: &SheetOptions,
    font: Option<&TrueTypeFont>,
) -> Result<SheetImage, SheetError> {
    // 1. Validate tile buffers and gather natural maximum dimensions.
    if tiles.is_empty() {
        return Err(SheetError::EmptyTiles);
    }
    let mut max_src_w = 0u32;
    let mut max_src_h = 0u32;
    let mut any_caption = false;
    for (index, tile) in tiles.iter().enumerate() {
        if tile.width == 0 || tile.height == 0 {
            return Err(SheetError::InvalidTileBuffer { index });
        }
        let expected = (tile.width as usize)
            .checked_mul(tile.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(SheetError::InvalidTileBuffer { index })?;
        if tile.rgba.len() != expected {
            return Err(SheetError::InvalidTileBuffer { index });
        }
        max_src_w = max_src_w.max(tile.width);
        max_src_h = max_src_h.max(tile.height);
        if tile.label.is_some_and(|l| !l.trim().is_empty()) {
            any_caption = true;
        }
    }

    // 2. Resolve grid geometry (columns, rows, cell dimensions, caption & title bands).
    let count = tiles.len() as u32;
    let columns = if opts.columns > 0 {
        opts.columns.min(count)
    } else if count <= 1 {
        1
    } else if count <= 4 {
        2
    } else if count <= 9 {
        3
    } else {
        4
    };
    let rows = count.div_ceil(columns);

    let (cell_w, cell_h) = match (opts.cell_width, opts.cell_height) {
        (0, 0) => (max_src_w, max_src_h),
        (w, 0) => {
            let scaled_h = ((u64::from(max_src_h) * u64::from(w) + u64::from(max_src_w) / 2)
                / u64::from(max_src_w))
            .max(1) as u32;
            (w, scaled_h)
        }
        (0, h) => {
            let scaled_w = ((u64::from(max_src_w) * u64::from(h) + u64::from(max_src_h) / 2)
                / u64::from(max_src_h))
            .max(1) as u32;
            (scaled_w, h)
        }
        (w, h) => (w, h),
    };

    let cap_h = if any_caption && opts.caption_height > 0 {
        opts.caption_height
    } else {
        0
    };
    let has_title = opts
        .title
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty())
        && opts.title_height > 0;
    let title_band = if has_title { opts.title_height } else { 0 };
    let title_gap = if has_title { opts.gap.min(16) } else { 0 };
    let frame_px = u32::from(opts.tile_border_color.is_some());

    let card_w = cell_w
        .checked_add(frame_px * 2)
        .ok_or(SheetError::InvalidOptions("cell width overflow"))?;
    let card_h = cell_h
        .checked_add(cap_h)
        .and_then(|v| v.checked_add(frame_px * 2))
        .ok_or(SheetError::InvalidOptions("cell height overflow"))?;

    let grid_w = columns
        .checked_mul(card_w)
        .and_then(|v| v.checked_add(opts.gap.saturating_mul(columns.saturating_sub(1))))
        .ok_or(SheetError::InvalidOptions("sheet width overflow"))?;
    let grid_h = rows
        .checked_mul(card_h)
        .and_then(|v| v.checked_add(opts.gap.saturating_mul(rows.saturating_sub(1))))
        .ok_or(SheetError::InvalidOptions("sheet height overflow"))?;

    let total_w = grid_w
        .checked_add(opts.border.saturating_mul(2))
        .ok_or(SheetError::InvalidOptions("total width overflow"))?;
    let total_h = grid_h
        .checked_add(opts.border.saturating_mul(2))
        .and_then(|v| v.checked_add(title_band))
        .and_then(|v| v.checked_add(title_gap))
        .ok_or(SheetError::InvalidOptions("total height overflow"))?;

    let total_pixels = u64::from(total_w) * u64::from(total_h);
    if total_w > opts.max_edge || total_h > opts.max_edge || total_pixels > opts.max_pixels {
        return Err(SheetError::DimensionsExceeded {
            width: total_w,
            height: total_h,
        });
    }

    // 3. Allocate and fill canvas background via SIMD span fill.
    let mut canvas = vec![0u8; (total_pixels as usize) * 4];
    fill_rgba_slice(&mut canvas, opts.background);

    // 4. Optional top sheet-wide title banner.
    if has_title {
        if let Some(title) = opts.title.as_deref() {
            let title_size = (opts.caption_font_size * 1.25).clamp(12.0, 48.0);
            draw_centered_single_line(
                &mut canvas,
                total_w,
                total_h,
                opts.border,
                opts.border,
                grid_w,
                title_band,
                title.trim(),
                opts.title_fg,
                title_size,
                font,
            );
        }
    }

    // 5. Render each tile card: optional 1px border, caption bar, and fitted/resampled RGBA image.
    let grid_y0 = opts.border + title_band + title_gap;
    for (idx, tile) in tiles.iter().enumerate() {
        let col = (idx as u32) % columns;
        let row = (idx as u32) / columns;
        let card_x = opts.border + col * (card_w + opts.gap);
        let card_y = grid_y0 + row * (card_h + opts.gap);

        if let Some(border_rgba) = opts.tile_border_color {
            fill_rgba_rect(
                &mut canvas,
                total_w,
                total_h,
                card_x,
                card_y,
                card_w,
                card_h,
                border_rgba,
            );
        }

        let inner_x = card_x + frame_px;
        let inner_y = card_y + frame_px;
        let (cap_y, img_y) = match opts.caption_pos {
            SheetCaptionPos::Top => (inner_y, inner_y + cap_h),
            SheetCaptionPos::Bottom => (inner_y + cell_h, inner_y),
        };

        // Fill image slot backdrop so Contain letterbox or transparent PNGs sit on clean cell_bg.
        fill_rgba_rect(
            &mut canvas,
            total_w,
            total_h,
            inner_x,
            img_y,
            cell_w,
            cell_h,
            opts.cell_bg,
        );

        // Draw caption bar + crisp text (with subtle 1px divider between caption and screenshot).
        if cap_h > 0 {
            fill_rgba_rect(
                &mut canvas,
                total_w,
                total_h,
                inner_x,
                cap_y,
                cell_w,
                cap_h,
                opts.caption_bg,
            );
            if let Some(border_rgba) = opts.tile_border_color {
                let div_y = match opts.caption_pos {
                    SheetCaptionPos::Top => cap_y + cap_h.saturating_sub(1),
                    SheetCaptionPos::Bottom => cap_y,
                };
                fill_rgba_rect(
                    &mut canvas,
                    total_w,
                    total_h,
                    inner_x,
                    div_y,
                    cell_w,
                    1,
                    border_rgba,
                );
            }
            if let Some(raw_label) = tile.label {
                let label = raw_label.trim();
                if !label.is_empty() {
                    let fg = tile.label_color.unwrap_or(opts.caption_fg);
                    draw_centered_single_line(
                        &mut canvas,
                        total_w,
                        total_h,
                        inner_x,
                        cap_y,
                        cell_w,
                        cap_h,
                        label,
                        fg,
                        opts.caption_font_size,
                        font,
                    );
                }
            }
        }

        // Fit & blit the RGBA tile into `(inner_x, img_y, cell_w, cell_h)`.
        blit_fitted_tile(
            &mut canvas,
            total_w,
            tile,
            inner_x,
            img_y,
            cell_w,
            cell_h,
            opts.fit,
            opts.cell_bg,
        );
    }

    Ok(SheetImage {
        width: total_w,
        height: total_h,
        rgba: canvas,
        columns,
        rows,
    })
}

#[allow(clippy::too_many_arguments)]
fn fill_rgba_rect(
    dst: &mut [u8],
    dst_w: u32,
    dst_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    color: [u8; 4],
) {
    if w == 0 || h == 0 || x >= dst_w || y >= dst_h {
        return;
    }
    let x1 = x.saturating_add(w).min(dst_w) as usize;
    let y1 = y.saturating_add(h).min(dst_h) as usize;
    let x0 = x as usize;
    let stride = (dst_w as usize) * 4;
    for row in (y as usize)..y1 {
        let start = row * stride + x0 * 4;
        let end = row * stride + x1 * 4;
        fill_rgba_slice(&mut dst[start..end], color);
    }
}

/// Blits `tile` into `(dst_x, dst_y, cell_w, cell_h)` using area-averaging for downscales
/// (prevents 1px UI border aliasing) and bilinear sampling for upscales.
#[allow(clippy::too_many_arguments)]
fn blit_fitted_tile(
    dst: &mut [u8],
    dst_stride_px: u32,
    tile: &SheetTile<'_>,
    dst_x: u32,
    dst_y: u32,
    cell_w: u32,
    cell_h: u32,
    fit: SheetFit,
    cell_bg: [u8; 4],
) {
    let sw = tile.width;
    let sh = tile.height;
    let (src_x0, src_y0, src_crop_w, src_crop_h, out_x, out_y, out_w, out_h) = match fit {
        SheetFit::Stretch => (0u32, 0u32, sw, sh, dst_x, dst_y, cell_w, cell_h),
        SheetFit::Contain => {
            let scale_x = f64::from(cell_w) / f64::from(sw);
            let scale_y = f64::from(cell_h) / f64::from(sh);
            let scale = scale_x.min(scale_y);
            let rw = ((f64::from(sw) * scale).round() as u32).clamp(1, cell_w);
            let rh = ((f64::from(sh) * scale).round() as u32).clamp(1, cell_h);
            let ox = dst_x + (cell_w - rw) / 2;
            let oy = dst_y + (cell_h - rh) / 2;
            (0, 0, sw, sh, ox, oy, rw, rh)
        }
        SheetFit::Cover => {
            let scale_x = f64::from(cell_w) / f64::from(sw);
            let scale_y = f64::from(cell_h) / f64::from(sh);
            let scale = scale_x.max(scale_y);
            let cw = ((f64::from(cell_w) / scale).round() as u32).clamp(1, sw);
            let ch = ((f64::from(cell_h) / scale).round() as u32).clamp(1, sh);
            let cx = (sw - cw) / 2;
            let cy = (sh - ch) / 2;
            (cx, cy, cw, ch, dst_x, dst_y, cell_w, cell_h)
        }
    };

    let dst_stride = (dst_stride_px as usize) * 4;
    let src_stride = (sw as usize) * 4;

    // Fast 1:1 copy path when source crop already matches output dimensions.
    if src_crop_w == out_w && src_crop_h == out_h {
        for row in 0..(out_h as usize) {
            let s_off = (src_y0 as usize + row) * src_stride + (src_x0 as usize) * 4;
            let d_off = (out_y as usize + row) * dst_stride + (out_x as usize) * 4;
            let src_row = &tile.rgba[s_off..s_off + (out_w as usize) * 4];
            let dst_row = &mut dst[d_off..d_off + (out_w as usize) * 4];
            let all_opaque = src_row.as_chunks::<4>().0.iter().all(|px| px[3] == 255);
            if all_opaque {
                dst_row.copy_from_slice(src_row);
            } else {
                for (s, d) in src_row
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
                {
                    composite_over_opaque(d, *s, cell_bg);
                }
            }
        }
        return;
    }

    let downscale = src_crop_w > out_w || src_crop_h > out_h;
    if downscale {
        let sx_step = f64::from(src_crop_w) / f64::from(out_w);
        let sy_step = f64::from(src_crop_h) / f64::from(out_h);
        for dy in 0..out_h {
            let fy0 = f64::from(src_y0) + f64::from(dy) * sy_step;
            let fy1 = (fy0 + sy_step).min(f64::from(src_y0 + src_crop_h));
            let iy0 = (fy0.floor() as u32).min(sh - 1);
            let iy1 = (fy1.ceil() as u32).clamp(iy0 + 1, sh);
            let d_row = (out_y as usize + dy as usize) * dst_stride + (out_x as usize) * 4;

            for dx in 0..out_w {
                let fx0 = f64::from(src_x0) + f64::from(dx) * sx_step;
                let fx1 = (fx0 + sx_step).min(f64::from(src_x0 + src_crop_w));
                let ix0 = (fx0.floor() as u32).min(sw - 1);
                let ix1 = (fx1.ceil() as u32).clamp(ix0 + 1, sw);

                let mut r_acc = 0.0f64;
                let mut g_acc = 0.0f64;
                let mut b_acc = 0.0f64;
                let mut a_acc = 0.0f64;
                let mut w_acc = 0.0f64;

                for sy in iy0..iy1 {
                    let wy = (f64::from(sy + 1).min(fy1) - f64::from(sy).max(fy0)).max(0.0);
                    let row_off = (sy as usize) * src_stride;
                    for sx in ix0..ix1 {
                        let wx = (f64::from(sx + 1).min(fx1) - f64::from(sx).max(fx0)).max(0.0);
                        let wt = wx * wy;
                        let p = row_off + (sx as usize) * 4;
                        r_acc += f64::from(tile.rgba[p]) * wt;
                        g_acc += f64::from(tile.rgba[p + 1]) * wt;
                        b_acc += f64::from(tile.rgba[p + 2]) * wt;
                        a_acc += f64::from(tile.rgba[p + 3]) * wt;
                        w_acc += wt;
                    }
                }
                let inv = if w_acc > 0.0 { 1.0 / w_acc } else { 1.0 };
                let sampled = [
                    (r_acc * inv + 0.5).clamp(0.0, 255.0) as u8,
                    (g_acc * inv + 0.5).clamp(0.0, 255.0) as u8,
                    (b_acc * inv + 0.5).clamp(0.0, 255.0) as u8,
                    (a_acc * inv + 0.5).clamp(0.0, 255.0) as u8,
                ];
                let d_off = d_row + (dx as usize) * 4;
                composite_over_opaque(&mut dst[d_off..d_off + 4], sampled, cell_bg);
            }
        }
    } else {
        // Bilinear sampling for upscales.
        let sx_scale = f64::from(src_crop_w) / f64::from(out_w);
        let sy_scale = f64::from(src_crop_h) / f64::from(out_h);
        let max_sx = src_x0 + src_crop_w - 1;
        let max_sy = src_y0 + src_crop_h - 1;
        for dy in 0..out_h {
            let fy = (f64::from(src_y0) + (f64::from(dy) + 0.5) * sy_scale - 0.5)
                .clamp(f64::from(src_y0), f64::from(max_sy));
            let y0 = fy.floor() as u32;
            let y1 = (y0 + 1).min(max_sy);
            let ty = fy - f64::from(y0);
            let row0 = (y0 as usize) * src_stride;
            let row1 = (y1 as usize) * src_stride;
            let d_row = (out_y as usize + dy as usize) * dst_stride + (out_x as usize) * 4;

            for dx in 0..out_w {
                let fx = (f64::from(src_x0) + (f64::from(dx) + 0.5) * sx_scale - 0.5)
                    .clamp(f64::from(src_x0), f64::from(max_sx));
                let x0 = fx.floor() as u32;
                let x1 = (x0 + 1).min(max_sx);
                let tx = fx - f64::from(x0);

                let p00 = row0 + (x0 as usize) * 4;
                let p10 = row0 + (x1 as usize) * 4;
                let p01 = row1 + (x0 as usize) * 4;
                let p11 = row1 + (x1 as usize) * 4;
                let w00 = (1.0 - tx) * (1.0 - ty);
                let w10 = tx * (1.0 - ty);
                let w01 = (1.0 - tx) * ty;
                let w11 = tx * ty;

                let mut sampled = [0u8; 4];
                for c in 0..4 {
                    let v = f64::from(tile.rgba[p00 + c]) * w00
                        + f64::from(tile.rgba[p10 + c]) * w10
                        + f64::from(tile.rgba[p01 + c]) * w01
                        + f64::from(tile.rgba[p11 + c]) * w11;
                    sampled[c] = (v + 0.5).clamp(0.0, 255.0) as u8;
                }
                let d_off = d_row + (dx as usize) * 4;
                composite_over_opaque(&mut dst[d_off..d_off + 4], sampled, cell_bg);
            }
        }
    }
}

#[inline]
fn composite_over_opaque(dst: &mut [u8], src: [u8; 4], bg: [u8; 4]) {
    let a = u32::from(src[3]);
    if a == 255 {
        dst.copy_from_slice(&src);
    } else if a == 0 {
        dst.copy_from_slice(&bg);
    } else {
        let inv = 255 - a;
        dst[0] = ((u32::from(src[0]) * a + u32::from(bg[0]) * inv + 127) / 255) as u8;
        dst[1] = ((u32::from(src[1]) * a + u32::from(bg[1]) * inv + 127) / 255) as u8;
        dst[2] = ((u32::from(src[2]) * a + u32::from(bg[2]) * inv + 127) / 255) as u8;
        dst[3] = 255;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_centered_single_line(
    canvas: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    box_x: u32,
    box_y: u32,
    box_w: u32,
    box_h: u32,
    text: &str,
    fg: [u8; 4],
    font_size_px: f32,
    font: Option<&TrueTypeFont>,
) {
    if box_w < 16 || box_h < 8 || text.is_empty() {
        return;
    }
    let pad_x = 12.0f32;
    let max_w = (box_w as f32 - pad_x * 2.0).max(8.0);
    let px_size = font_size_px.clamp(9.0, (box_h as f32 - 6.0).max(9.0));

    if let Some(ttf) = font {
        let (fitted, text_w) = fit_truetype_line(ttf, text, px_size, max_w);
        let draw_x = box_x as f32 + ((box_w as f32 - text_w) * 0.5).max(pad_x);
        let draw_y = box_y as f32 + ((box_h as f32 - px_size) * 0.5).max(1.0);
        if draw_truetype_text(
            canvas, fb_w, fb_h, draw_x, draw_y, px_size, &fitted, fg, ttf,
        )
        .is_some()
        {
            return;
        }
    }

    // Fontless container fallback: crisp integer-scaled 5x7 ASCII bitmap glyphs.
    let scale = ((px_size / 10.0).round() as u32).clamp(1, 3);
    let char_w = 6 * scale;
    let max_chars = ((max_w as u32) / char_w).max(1) as usize;
    let fitted = truncate_chars(text, max_chars);
    let text_w = (fitted.chars().count() as u32) * char_w;
    let draw_x = box_x + box_w.saturating_sub(text_w) / 2;
    let draw_y = box_y + box_h.saturating_sub(7 * scale) / 2;
    draw_bitmap_5x7(canvas, fb_w, fb_h, draw_x, draw_y, &fitted, fg, scale);
}

fn fit_truetype_line(font: &TrueTypeFont, text: &str, px_size: f32, max_w: f32) -> (String, f32) {
    let full_w: f32 = text
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| font.char_advance_px(c, px_size))
        .sum();
    if full_w <= max_w {
        return (text.to_string(), full_w);
    }
    let ellipsis_w = font.char_advance_px('.', px_size) * 3.0;
    let budget = (max_w - ellipsis_w).max(0.0);
    let mut out = String::new();
    let mut acc = 0.0f32;
    for ch in text.chars().filter(|c| !c.is_control()) {
        let adv = font.char_advance_px(ch, px_size);
        if acc + adv > budget && !out.is_empty() {
            break;
        }
        out.push(ch);
        acc += adv;
    }
    out.push_str("...");
    (out, acc + ellipsis_w)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut s: String = text.chars().take(max_chars - 3).collect();
    s.push_str("...");
    s
}

#[allow(clippy::too_many_arguments)]
fn draw_bitmap_5x7(
    canvas: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    x: u32,
    y: u32,
    text: &str,
    fg: [u8; 4],
    scale: u32,
) {
    let mut pen_x = x;
    for ch in text.chars() {
        if pen_x + 5 * scale > fb_w {
            break;
        }
        let rows = glyph_5x7_ascii(ch);
        for (ry, &bits) in rows.iter().enumerate() {
            for cx in 0..5u32 {
                if (bits & (1 << (4 - cx))) != 0 {
                    fill_rgba_rect(
                        canvas,
                        fb_w,
                        fb_h,
                        pen_x + cx * scale,
                        y + (ry as u32) * scale,
                        scale,
                        scale,
                        fg,
                    );
                }
            }
        }
        pen_x = pen_x.saturating_add(6 * scale);
    }
}

fn glyph_5x7_ascii(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x10, 0x1E, 0x01, 0x01, 0x1E],
        '6' => [0x0E, 0x10, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '-' | '_' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        '%' => [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        ' ' => [0x00; 7],
        _ => [0x00, 0x0E, 0x01, 0x06, 0x04, 0x00, 0x04],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid_rgba(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
        fill_rgba_slice(&mut buf, rgba);
        buf
    }

    #[test]
    fn composes_2x2_grid_with_captions_and_borders() {
        let red = solid_rgba(80, 60, [220, 40, 40, 255]);
        let green = solid_rgba(80, 60, [40, 200, 80, 255]);
        let blue = solid_rgba(80, 60, [40, 100, 220, 255]);
        let amber = solid_rgba(80, 60, [240, 180, 40, 255]);

        let tiles = [
            SheetTile {
                width: 80,
                height: 60,
                rgba: &red,
                label: Some("Screen 1"),
                label_color: Some([52, 211, 153, 255]),
            },
            SheetTile {
                width: 80,
                height: 60,
                rgba: &green,
                label: Some("Screen 2"),
                label_color: None,
            },
            SheetTile {
                width: 80,
                height: 60,
                rgba: &blue,
                label: Some("Screen 3"),
                label_color: None,
            },
            SheetTile {
                width: 80,
                height: 60,
                rgba: &amber,
                label: Some("Screen 4"),
                label_color: None,
            },
        ];

        let opts = SheetOptions {
            gap: 10,
            border: 12,
            caption_height: 28,
            ..SheetOptions::default()
        };
        let sheet = compose_rgba_sheet(&tiles, &opts).expect("2x2 sheet");
        assert_eq!(sheet.columns, 2);
        assert_eq!(sheet.rows, 2);
        // Each card is (80 + 2) x (60 + 28 + 2) = 82 x 90
        assert_eq!(sheet.width, 12 * 2 + 82 * 2 + 10);
        assert_eq!(sheet.height, 12 * 2 + 90 * 2 + 10);
        assert_eq!(sheet.rgba.len(), (sheet.width * sheet.height * 4) as usize);

        // Verify top-left tile body pixel is red.
        let px_x = (12 + 1 + 10) as usize;
        let px_y = (12 + 1 + 28 + 10) as usize;
        let off = (px_y * sheet.width as usize + px_x) * 4;
        assert_eq!(&sheet.rgba[off..off + 4], &[220, 40, 40, 255]);
    }

    #[test]
    fn downscales_and_strips_horizontally_with_title() {
        let a = solid_rgba(160, 100, [20, 180, 120, 255]);
        let b = solid_rgba(160, 100, [180, 60, 200, 255]);
        let tiles = [
            SheetTile {
                width: 160,
                height: 100,
                rgba: &a,
                label: Some("Before"),
                label_color: None,
            },
            SheetTile {
                width: 160,
                height: 100,
                rgba: &b,
                label: Some("After"),
                label_color: None,
            },
        ];
        let opts = SheetOptions {
            columns: 2,
            cell_width: 80,
            cell_height: 0,
            title: Some("Comparison".to_string()),
            tile_border_color: None,
            gap: 8,
            border: 10,
            caption_height: 24,
            title_height: 30,
            ..SheetOptions::default()
        };
        let sheet = compose_rgba_sheet(&tiles, &opts).expect("strip ok");
        assert_eq!(sheet.columns, 2);
        assert_eq!(sheet.rows, 1);
        assert_eq!(sheet.width, 10 * 2 + 80 * 2 + 8);
        assert_eq!(sheet.height, 10 * 2 + 30 + 8 + 50 + 24);
    }

    #[test]
    fn enforces_safety_caps_and_input_validation() {
        let px = solid_rgba(10, 10, [1, 2, 3, 255]);
        assert_eq!(
            compose_rgba_sheet(&[], &SheetOptions::default()).unwrap_err(),
            SheetError::EmptyTiles
        );
        let bad = [SheetTile {
            width: 10,
            height: 10,
            rgba: &px[..12],
            label: None,
            label_color: None,
        }];
        assert_eq!(
            compose_rgba_sheet(&bad, &SheetOptions::default()).unwrap_err(),
            SheetError::InvalidTileBuffer { index: 0 }
        );

        let ok = [SheetTile {
            width: 10,
            height: 10,
            rgba: &px,
            label: None,
            label_color: None,
        }];
        let tight = SheetOptions {
            max_edge: 16,
            ..SheetOptions::default()
        };
        assert!(matches!(
            compose_rgba_sheet(&ok, &tight),
            Err(SheetError::DimensionsExceeded { .. })
        ));
    }

    #[test]
    fn parses_hex_colors() {
        assert_eq!(parse_hex_color("#34d399", [0; 4]), [52, 211, 153, 255]);
        assert_eq!(parse_hex_color("f0a", [0; 4]), [255, 0, 170, 255]);
        assert_eq!(parse_hex_color("#11223344", [0; 4]), [17, 34, 51, 68]);
        assert_eq!(parse_hex_color("nope", [9, 8, 7, 6]), [9, 8, 7, 6]);
    }
}
