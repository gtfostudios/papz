//! Tile-aligned lossless WebP VLM observation pipeline & GUI-Geass Dual-View engine.
//!
//! Aligns outgoing screenshots to frontier VLM vision grids (Gemini `768×768` = 258 tok/tile)
//! and encodes with lossless WebP (`image-webp`) so rendered web text, buttons, and DevTools
//! panels stay 100% sharp at 30–60% smaller wire payloads than PNG, while providing exact
//! [`CoordScaleHint`] metadata to map clicks back to CSS viewport pixels.

#![forbid(unsafe_code)]

use crate::image::{decode_image_rgba, ImageDecodeLimits};
use image_webp::{ColorType, WebPEncoder};

/// Gemini vision tile dimension (`768×768` pixels = 258 tokens per tile).
pub const GEMINI_TILE_PX: u32 = 768;
/// Tokens charged per Gemini vision tile.
pub const GEMINI_TOKENS_PER_TILE: u32 = 258;
/// Padding (px) added around paint-damage rects so surrounding UI controls remain visible.
pub const DIRTY_CROP_PAD_PX: u32 = 24;

/// Token-budgeted VLM observation preset shared across `papz`, `papz-mobile`, and `papz-desktop`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ObservationPreset {
    /// Whole viewport downscaled to `<= 768 px` long edge (**1 Gemini tile = 258 tokens**).
    Overview,
    /// Balanced default: `<= 1280 px` long edge (**2 Gemini tiles = 516 tokens**).
    #[default]
    Agent,
    /// 1:1 native crop of `paintDamageSince` dirty rects (+ 24 px padding, ~**1 tile = 258 tok**).
    DirtyCrop,
    /// **GUI-Geass Dual-View**: `768 px overview` (258 tok) + `1:1 dirty_crop` (258 tok) = **516 tok**.
    Dual,
    /// Native 1:1 lossless WebP capture.
    Native,
}

impl ObservationPreset {
    /// Parses a preset string (`overview`, `agent`, `dirty_crop`, `dual`, `native`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "overview" => Some(Self::Overview),
            "agent" => Some(Self::Agent),
            "dirty_crop" | "dirty-crop" | "dirty" => Some(Self::DirtyCrop),
            "dual" | "dual_view" | "gui_geass" => Some(Self::Dual),
            "native" | "full" => Some(Self::Native),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Agent => "agent",
            Self::DirtyCrop => "dirty_crop",
            Self::Dual => "dual",
            Self::Native => "native",
        }
    }
}

/// Axis-aligned pixel damage rectangle in viewport coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DamageRect {
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub fn union(self, other: Self) -> Self {
        if self.width == 0 || self.height == 0 {
            return other;
        }
        if other.width == 0 || other.height == 0 {
            return self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let y1 = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));
        Self {
            x: x0,
            y: y0,
            width: x1.saturating_sub(x0),
            height: y1.saturating_sub(y0),
        }
    }
}

/// Exact coordinate transform mapping scaled/cropped image coordinates `(ix, iy)` back to
/// native viewport pixels `(vx, vy)`:
/// `vx = origin_x + round(ix * scale_x)`, `vy = origin_y + round(iy * scale_y)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoordScaleHint {
    pub origin_x: u32,
    pub origin_y: u32,
    pub source_width: u32,
    pub source_height: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub scale_x: f64,
    pub scale_y: f64,
}

impl CoordScaleHint {
    #[must_use]
    pub fn format_one_line(&self) -> String {
        format!(
            "origin=({},{}) src={}x{} out={}x{} scale=({:.3},{:.3})",
            self.origin_x,
            self.origin_y,
            self.source_width,
            self.source_height,
            self.image_width,
            self.image_height,
            self.scale_x,
            self.scale_y
        )
    }
}

/// Single lossless WebP encoded observation image.
#[derive(Debug, Clone)]
pub struct EncodedObservationImage {
    pub role: &'static str,
    pub mime_type: &'static str,
    pub width: u32,
    pub height: u32,
    pub est_gemini_tiles: u32,
    pub est_gemini_tokens: u32,
    pub coord_hint: CoordScaleHint,
    pub bytes: Vec<u8>,
}

/// Complete token-budgeted observation bundle.
#[derive(Debug, Clone)]
pub struct ObservationBundle {
    pub preset: ObservationPreset,
    pub unchanged: bool,
    pub surface_width: u32,
    pub surface_height: u32,
    pub total_est_gemini_tokens: u32,
    pub images: Vec<EncodedObservationImage>,
}

/// Estimates Gemini vision tile count (`768×768` grid).
#[must_use]
pub fn estimate_gemini_tiles(width: u32, height: u32) -> u32 {
    if width == 0 || height == 0 {
        return 0;
    }
    if width <= 384 && height <= 384 {
        return 1;
    }
    width.div_ceil(GEMINI_TILE_PX) * height.div_ceil(GEMINI_TILE_PX)
}

/// Estimates Gemini vision token cost (`258 * tiles`).
#[must_use]
pub fn estimate_gemini_tokens(width: u32, height: u32) -> u32 {
    estimate_gemini_tiles(width, height) * GEMINI_TOKENS_PER_TILE
}

/// Encodes raw RGBA8888 pixels as lossless WebP (`#![forbid(unsafe_code)]`).
#[must_use]
pub fn encode_lossless_webp_rgba(rgba: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || rgba.len() < (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut out = Vec::with_capacity((rgba.len() / 4).max(256));
    let enc = WebPEncoder::new(&mut out);
    enc.encode(rgba, width, height, ColorType::Rgba8).ok()?;
    Some(out)
}

/// Decodes a captured PNG/JPEG/WebP screenshot and produces a token-budgeted lossless WebP
/// [`ObservationBundle`] for the requested [`ObservationPreset`].
#[must_use]
pub fn build_observation_from_encoded(
    encoded_bytes: &[u8],
    dirty_rects: &[DamageRect],
    preset: ObservationPreset,
) -> Option<ObservationBundle> {
    let decoded = decode_image_rgba(encoded_bytes, &ImageDecodeLimits::for_sheet()).ok()?;
    build_observation_from_rgba(&decoded.rgba, decoded.width, decoded.height, dirty_rects, preset)
}

/// Builds a token-budgeted lossless WebP [`ObservationBundle`] directly from an RGBA8888 buffer.
#[must_use]
pub fn build_observation_from_rgba(
    rgba: &[u8],
    width: u32,
    height: u32,
    dirty_rects: &[DamageRect],
    preset: ObservationPreset,
) -> Option<ObservationBundle> {
    if width == 0 || height == 0 || rgba.len() < (width as usize) * (height as usize) * 4 {
        return None;
    }
    let mut images = Vec::new();
    match preset {
        ObservationPreset::Overview => {
            images.push(encode_scaled_view(rgba, width, height, GEMINI_TILE_PX, "overview")?);
        }
        ObservationPreset::Agent => {
            images.push(encode_scaled_view(rgba, width, height, 1280, "agent")?);
        }
        ObservationPreset::Native => {
            images.push(encode_scaled_view(rgba, width, height, u32::MAX, "native")?);
        }
        ObservationPreset::DirtyCrop => {
            if let Some(crop) = encode_dirty_crop(rgba, width, height, dirty_rects, GEMINI_TILE_PX)
            {
                images.push(crop);
            } else {
                images.push(encode_scaled_view(rgba, width, height, 1280, "agent_fallback")?);
            }
        }
        ObservationPreset::Dual => {
            images.push(encode_scaled_view(rgba, width, height, GEMINI_TILE_PX, "overview")?);
            if let Some(crop) = encode_dirty_crop(rgba, width, height, dirty_rects, GEMINI_TILE_PX)
            {
                images.push(crop);
            }
        }
    }

    let total_est_gemini_tokens = images.iter().map(|i| i.est_gemini_tokens).sum();
    Some(ObservationBundle {
        preset,
        unchanged: false,
        surface_width: width,
        surface_height: height,
        total_est_gemini_tokens,
        images,
    })
}

fn encode_scaled_view(
    rgba: &[u8],
    src_w: u32,
    src_h: u32,
    max_edge: u32,
    role: &'static str,
) -> Option<EncodedObservationImage> {
    let long_edge = src_w.max(src_h);
    let (dst_w, dst_h, scaled) = if long_edge <= max_edge {
        (src_w, src_h, rgba.to_vec())
    } else {
        let ratio = f64::from(max_edge) / f64::from(long_edge);
        let nw = ((f64::from(src_w) * ratio).round() as u32).max(1);
        let nh = ((f64::from(src_h) * ratio).round() as u32).max(1);
        (nw, nh, resize_bilinear_rgba(rgba, src_w, src_h, nw, nh))
    };

    let bytes = encode_lossless_webp_rgba(&scaled, dst_w, dst_h)?;
    let tiles = estimate_gemini_tiles(dst_w, dst_h);
    Some(EncodedObservationImage {
        role,
        mime_type: "image/webp",
        width: dst_w,
        height: dst_h,
        est_gemini_tiles: tiles,
        est_gemini_tokens: tiles * GEMINI_TOKENS_PER_TILE,
        coord_hint: CoordScaleHint {
            origin_x: 0,
            origin_y: 0,
            source_width: src_w,
            source_height: src_h,
            image_width: dst_w,
            image_height: dst_h,
            scale_x: f64::from(src_w) / f64::from(dst_w),
            scale_y: f64::from(src_h) / f64::from(dst_h),
        },
        bytes,
    })
}

fn encode_dirty_crop(
    rgba: &[u8],
    src_w: u32,
    src_h: u32,
    dirty_rects: &[DamageRect],
    max_edge: u32,
) -> Option<EncodedObservationImage> {
    let first = *dirty_rects.first()?;
    let bbox = dirty_rects[1..]
        .iter()
        .copied()
        .fold(first, DamageRect::union);
    if bbox.width == 0 || bbox.height == 0 {
        return None;
    }

    let x0 = bbox.x.saturating_sub(DIRTY_CROP_PAD_PX).min(src_w);
    let y0 = bbox.y.saturating_sub(DIRTY_CROP_PAD_PX).min(src_h);
    let x1 = bbox
        .x
        .saturating_add(bbox.width)
        .saturating_add(DIRTY_CROP_PAD_PX)
        .min(src_w);
    let y1 = bbox
        .y
        .saturating_add(bbox.height)
        .saturating_add(DIRTY_CROP_PAD_PX)
        .min(src_h);
    let cw = x1.saturating_sub(x0);
    let ch = y1.saturating_sub(y0);
    if cw == 0 || ch == 0 {
        return None;
    }

    let mut crop = vec![0u8; (cw as usize) * (ch as usize) * 4];
    let src_stride = (src_w as usize) * 4;
    let dst_stride = (cw as usize) * 4;
    for row in 0..(ch as usize) {
        let s_off = (y0 as usize + row) * src_stride + (x0 as usize) * 4;
        let d_off = row * dst_stride;
        crop[d_off..d_off + dst_stride].copy_from_slice(&rgba[s_off..s_off + dst_stride]);
    }

    let long_edge = cw.max(ch);
    let (dst_w, dst_h, final_rgba) = if long_edge <= max_edge {
        (cw, ch, crop)
    } else {
        let ratio = f64::from(max_edge) / f64::from(long_edge);
        let nw = ((f64::from(cw) * ratio).round() as u32).max(1);
        let nh = ((f64::from(ch) * ratio).round() as u32).max(1);
        (nw, nh, resize_bilinear_rgba(&crop, cw, ch, nw, nh))
    };

    let bytes = encode_lossless_webp_rgba(&final_rgba, dst_w, dst_h)?;
    let tiles = estimate_gemini_tiles(dst_w, dst_h);
    Some(EncodedObservationImage {
        role: "dirty_crop",
        mime_type: "image/webp",
        width: dst_w,
        height: dst_h,
        est_gemini_tiles: tiles,
        est_gemini_tokens: tiles * GEMINI_TOKENS_PER_TILE,
        coord_hint: CoordScaleHint {
            origin_x: x0,
            origin_y: y0,
            source_width: cw,
            source_height: ch,
            image_width: dst_w,
            image_height: dst_h,
            scale_x: f64::from(cw) / f64::from(dst_w),
            scale_y: f64::from(ch) / f64::from(dst_h),
        },
        bytes,
    })
}

fn resize_bilinear_rgba(src: &[u8], sw: u32, sh: u32, dw: u32, dh: u32) -> Vec<u8> {
    let mut dst = vec![0u8; (dw as usize) * (dh as usize) * 4];
    let sw_f = f64::from(sw);
    let sh_f = f64::from(sh);
    let dw_f = f64::from(dw);
    let dh_f = f64::from(dh);

    for y in 0..dh {
        let sy = ((f64::from(y) + 0.5) * sh_f / dh_f - 0.5).clamp(0.0, f64::from(sh - 1));
        let y0 = sy.floor() as u32;
        let y1 = (y0 + 1).min(sh - 1);
        let fy = sy - f64::from(y0);
        for x in 0..dw {
            let sx = ((f64::from(x) + 0.5) * sw_f / dw_f - 0.5).clamp(0.0, f64::from(sw - 1));
            let x0 = sx.floor() as u32;
            let x1 = (x0 + 1).min(sw - 1);
            let fx = sx - f64::from(x0);

            let i00 = ((y0 * sw + x0) as usize) * 4;
            let i10 = ((y0 * sw + x1) as usize) * 4;
            let i01 = ((y1 * sw + x0) as usize) * 4;
            let i11 = ((y1 * sw + x1) as usize) * 4;
            let d = ((y * dw + x) as usize) * 4;

            for c in 0..4 {
                let top = f64::from(src[i00 + c]) * (1.0 - fx) + f64::from(src[i10 + c]) * fx;
                let bot = f64::from(src[i01 + c]) * (1.0 - fx) + f64::from(src[i11 + c]) * fx;
                dst[d + c] = (top * (1.0 - fy) + bot * fy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_view_and_dirty_crop_encode_tile_aligned_lossless_webp() {
        let (sw, sh) = (1920u32, 1080u32);
        let mut rgba = vec![32u8; (sw as usize) * (sh as usize) * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[3] = 255;
        }
        let dirty = [DamageRect::new(1100, 620, 280, 140)];
        let dual = build_observation_from_rgba(&rgba, sw, sh, &dirty, ObservationPreset::Dual)
            .expect("dual observation");
        assert_eq!(dual.images.len(), 2);
        assert_eq!(dual.images[0].role, "overview");
        assert_eq!(dual.images[0].est_gemini_tokens, 258);
        assert_eq!(dual.images[1].role, "dirty_crop");
        assert_eq!(dual.images[1].est_gemini_tokens, 258);
        assert_eq!(dual.total_est_gemini_tokens, 516);
        assert!(dual.images[0].bytes.starts_with(b"RIFF"));
        assert!(dual.images[1].bytes.starts_with(b"RIFF"));
    }
}
