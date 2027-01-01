//! Pure-Rust `#![forbid(unsafe_code)]` PNG, JPEG, and WebP RGBA8 decoder and Stage-3
//! image compositor with strict decompression-bomb guards, `object-fit` geometry mapping,
//! and bilinear / box-average / nearest-neighbor scaling.

#![forbid(unsafe_code)]

use bytes::BytesMut;
use papz_layout::LayoutRect;
use papz_style::{ImageRendering, ObjectFit};
use sqwsh::http::{HttpDecodeLimits, HttpDecoder, HttpEncoding};
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// Decompression-bomb safety limits enforced prior to full pixel-buffer allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDecodeLimits {
    /// Maximum encoded input payload size in bytes (default: 16 MiB).
    pub max_encoded_bytes: usize,
    /// Maximum decoded image width in pixels (default: 4096).
    pub max_width: u32,
    /// Maximum decoded image height in pixels (default: 4096).
    pub max_height: u32,
    /// Maximum decoded pixel count (`width * height`, default: 16_777_216 = 64 MiB RGBA).
    pub max_pixels: u64,
}

impl Default for ImageDecodeLimits {
    fn default() -> Self {
        Self {
            max_encoded_bytes: 16 * 1024 * 1024,
            max_width: 4_096,
            max_height: 4_096,
            max_pixels: 16_777_216,
        }
    }
}

impl ImageDecodeLimits {
    /// Limits suitable for contact-sheet composition (allows larger multi-viewport captures).
    #[must_use]
    pub const fn for_sheet() -> Self {
        Self {
            max_encoded_bytes: 32 * 1024 * 1024,
            max_width: 8_192,
            max_height: 8_192,
            max_pixels: 33_554_432,
        }
    }

    /// Validates image dimensions against width, height, and total pixel-budget caps.
    ///
    /// # Errors
    /// Returns `ImageDecodeError::DimensionsExceeded` if dimensions are zero or exceed limits.
    pub fn check_dimensions(&self, width: u32, height: u32) -> Result<(), ImageDecodeError> {
        let pixels = u64::from(width).saturating_mul(u64::from(height));
        if width == 0
            || height == 0
            || width > self.max_width
            || height > self.max_height
            || pixels > self.max_pixels
        {
            return Err(ImageDecodeError::DimensionsExceeded {
                width,
                height,
                max_width: self.max_width,
                max_height: self.max_height,
                max_pixels: self.max_pixels,
            });
        }
        Ok(())
    }
}

/// Errors produced by `decode_image_rgba`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageDecodeError {
    EmptyInput,
    InputTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    UnsupportedFormat,
    DimensionsExceeded {
        width: u32,
        height: u32,
        max_width: u32,
        max_height: u32,
        max_pixels: u64,
    },
    CorruptData(String),
}

impl fmt::Display for ImageDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "empty image payload"),
            Self::InputTooLarge { bytes, max_bytes } => {
                write!(
                    f,
                    "encoded image payload ({bytes} bytes) exceeds cap ({max_bytes} bytes)"
                )
            }
            Self::UnsupportedFormat => write!(f, "unsupported image format (expected PNG, JPEG, or WebP)"),
            Self::DimensionsExceeded {
                width,
                height,
                max_width,
                max_height,
                max_pixels,
            } => write!(
                f,
                "image dimensions {width}x{height} exceed safety limits ({max_width}x{max_height}, max {max_pixels} px)"
            ),
            Self::CorruptData(msg) => write!(f, "corrupt image payload: {msg}"),
        }
    }
}

impl std::error::Error for ImageDecodeError {}

/// Immutable decoded RGBA8 image surface shareable across caches and paint commands.
#[derive(Debug, Clone)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Arc<[u8]>,
}

impl DecodedImage {
    /// Returns the decoded RGBA8 buffer size in bytes (`width * height * 4`).
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.rgba.len()
    }
}

/// CSS `object-fit` placement mode for Stage-3 image compositing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageFit {
    #[default]
    Fill,
    Contain,
    Cover,
    None,
    ScaleDown,
}

impl From<ObjectFit> for ImageFit {
    fn from(value: ObjectFit) -> Self {
        match value {
            ObjectFit::Fill => Self::Fill,
            ObjectFit::Contain => Self::Contain,
            ObjectFit::Cover => Self::Cover,
            ObjectFit::None => Self::None,
            ObjectFit::ScaleDown => Self::ScaleDown,
        }
    }
}

/// Sampling filter used when scaling a decoded image into its layout rect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageScaling {
    #[default]
    Bilinear,
    Nearest,
}

impl From<ImageRendering> for ImageScaling {
    fn from(value: ImageRendering) -> Self {
        match value {
            ImageRendering::Auto => Self::Bilinear,
            ImageRendering::Pixelated => Self::Nearest,
        }
    }
}

/// Image paint descriptor attached to a Stage-3 `PaintCommand`.
#[derive(Debug, Clone)]
pub struct PaintImage {
    pub image: DecodedImage,
    pub fit: ImageFit,
    pub scaling: ImageScaling,
}

/// Sniffs magic bytes and decodes a `PNG`, `JPEG`, or `WebP` payload into a bomb-capped RGBA8
/// `DecodedImage` using pure `#![forbid(unsafe_code)]` decoders.
///
/// # Errors
/// Returns `ImageDecodeError` if the input is empty, exceeds `limits`, is an unsupported format,
/// or fails structural decoding.
pub fn decode_image_rgba(
    bytes: &[u8],
    limits: &ImageDecodeLimits,
) -> Result<DecodedImage, ImageDecodeError> {
    if bytes.is_empty() {
        return Err(ImageDecodeError::EmptyInput);
    }
    if bytes.len() > limits.max_encoded_bytes {
        return Err(ImageDecodeError::InputTooLarge {
            bytes: bytes.len(),
            max_bytes: limits.max_encoded_bytes,
        });
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        decode_png_rgba_with_limits(bytes, limits)
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        decode_jpeg_rgba_with_limits(bytes, limits)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        decode_webp_rgba_with_limits(bytes, limits)
    } else {
        Err(ImageDecodeError::UnsupportedFormat)
    }
}

/// Decodes an 8-bit lossless PNG (Color Types `0`, `2`, `3` (`PLTE`+`tRNS`), `4`, `6`;
/// Filter Types `0..=4`) into an RGBA8 `DecodedImage` under strict decompression-bomb caps.
///
/// # Errors
/// Returns `ImageDecodeError` on malformed chunks, unsupported bit depth/interlacing, or cap hits.
pub fn decode_png_rgba_with_limits(
    png_bytes: &[u8],
    limits: &ImageDecodeLimits,
) -> Result<DecodedImage, ImageDecodeError> {
    if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(ImageDecodeError::UnsupportedFormat);
    }
    if png_bytes.len() > limits.max_encoded_bytes {
        return Err(ImageDecodeError::InputTooLarge {
            bytes: png_bytes.len(),
            max_bytes: limits.max_encoded_bytes,
        });
    }

    // 1. Parse IHDR, optional PLTE/tRNS, and concatenate IDAT chunks within caps.
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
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
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| ImageDecodeError::CorruptData("PNG chunk length overflow".into()))?;
        if data_end + 4 > png_bytes.len() {
            return Err(ImageDecodeError::CorruptData(
                "truncated PNG chunk".to_string(),
            ));
        }
        let chunk = &png_bytes[data_start..data_end];
        match kind {
            b"IHDR" => {
                if chunk.len() < 13 {
                    return Err(ImageDecodeError::CorruptData("truncated PNG IHDR".into()));
                }
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let bit_depth = chunk[8];
                color_type = chunk[9];
                let interlace = chunk[12];
                limits.check_dimensions(width, height)?;
                if bit_depth != 8 || !matches!(color_type, 0 | 2 | 3 | 4 | 6) || interlace != 0 {
                    return Err(ImageDecodeError::CorruptData(format!(
                        "unsupported PNG mode (depth={bit_depth}, color_type={color_type}, interlace={interlace})"
                    )));
                }
                saw_ihdr = true;
            }
            b"PLTE" => {
                if chunk.len() % 3 != 0 || chunk.len() > 256 * 3 {
                    return Err(ImageDecodeError::CorruptData("invalid PNG PLTE".into()));
                }
                palette.clear();
                for rgb in chunk.as_chunks::<3>().0 {
                    palette.push(*rgb);
                }
            }
            b"tRNS" => {
                if chunk.len() <= 256 {
                    trns = chunk.to_vec();
                }
            }
            b"IDAT" => {
                if idat_compressed.len().saturating_add(chunk.len()) > limits.max_encoded_bytes {
                    return Err(ImageDecodeError::InputTooLarge {
                        bytes: idat_compressed.len().saturating_add(chunk.len()),
                        max_bytes: limits.max_encoded_bytes,
                    });
                }
                idat_compressed.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if !saw_ihdr || idat_compressed.is_empty() {
        return Err(ImageDecodeError::CorruptData(
            "PNG missing IHDR or IDAT".into(),
        ));
    }
    if color_type == 3 && palette.is_empty() {
        return Err(ImageDecodeError::CorruptData(
            "indexed PNG missing PLTE".into(),
        ));
    }

    // 2. Inflate zlib stream under strict raw-size bomb cap.
    let bpp: usize = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return Err(ImageDecodeError::CorruptData("invalid PNG color type".into())),
    };
    let stride = (width as usize)
        .checked_mul(bpp)
        .ok_or_else(|| ImageDecodeError::CorruptData("PNG stride overflow".into()))?;
    let expected_raw = (height as usize)
        .checked_mul(stride + 1)
        .ok_or_else(|| ImageDecodeError::CorruptData("PNG raw size overflow".into()))?;

    let decode_limits = HttpDecodeLimits {
        max_output_bytes: (expected_raw + 64) as u64,
        max_ratio: 4096.0,
        ratio_grace_bytes: (expected_raw + 64) as u64,
    };
    let mut dec = HttpDecoder::new(HttpEncoding::Deflate, decode_limits)
        .map_err(|e| ImageDecodeError::CorruptData(format!("PNG zlib init: {e}")))?;
    let mut raw = BytesMut::with_capacity(expected_raw);
    dec.push_chunk(&idat_compressed, &mut raw)
        .map_err(|e| ImageDecodeError::CorruptData(format!("PNG zlib decode: {e}")))?;
    dec.finish(&mut raw)
        .map_err(|e| ImageDecodeError::CorruptData(format!("PNG zlib finish: {e}")))?;
    if raw.len() < expected_raw {
        return Err(ImageDecodeError::CorruptData(
            "truncated PNG inflated scanlines".into(),
        ));
    }

    // 3. Reconstruct PNG scanline filters and expand to RGBA8.
    let trns_gray = (color_type == 0 && trns.len() >= 2).then(|| trns[1]);
    let trns_rgb =
        (color_type == 2 && trns.len() >= 6).then(|| [trns[1], trns[3], trns[5]]);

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
                _ => {
                    return Err(ImageDecodeError::CorruptData(format!(
                        "invalid PNG filter {filter}"
                    )))
                }
            };
        }
        match color_type {
            6 => rgba.extend_from_slice(&cur_row),
            2 => {
                for rgb in cur_row.as_chunks::<3>().0 {
                    let a = if trns_rgb == Some(*rgb) { 0 } else { 255 };
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
            }
            3 => {
                for &idx in &cur_row {
                    let rgb = palette.get(usize::from(idx)).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(usize::from(idx)).copied().unwrap_or(255);
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
            }
            4 => {
                for ga in cur_row.as_chunks::<2>().0 {
                    rgba.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
                }
            }
            0 => {
                for &g in &cur_row {
                    let a = if trns_gray == Some(g) { 0 } else { 255 };
                    rgba.extend_from_slice(&[g, g, g, a]);
                }
            }
            _ => unreachable!(),
        }
        prev_row.copy_from_slice(&cur_row);
    }

    Ok(DecodedImage {
        width,
        height,
        rgba: Arc::from(rgba),
    })
}

fn decode_jpeg_rgba_with_limits(
    bytes: &[u8],
    limits: &ImageDecodeLimits,
) -> Result<DecodedImage, ImageDecodeError> {
    let opts = DecoderOptions::new_fast()
        .set_use_unsafe(false)
        .set_max_width(limits.max_width as usize)
        .set_max_height(limits.max_height as usize)
        .jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(bytes), opts);
    decoder
        .decode_headers()
        .map_err(|e| ImageDecodeError::CorruptData(format!("JPEG header error: {e:?}")))?;
    let info = decoder
        .info()
        .ok_or_else(|| ImageDecodeError::CorruptData("JPEG missing SOF info".into()))?;
    let width = u32::from(info.width);
    let height = u32::from(info.height);
    limits.check_dimensions(width, height)?;

    let decoded = decoder
        .decode()
        .map_err(|e| ImageDecodeError::CorruptData(format!("JPEG decode error: {e:?}")))?;
    let px_count = (width as usize) * (height as usize);
    let rgba = if decoded.len() == px_count * 4 {
        decoded
    } else if decoded.len() == px_count * 3 {
        let mut out = Vec::with_capacity(px_count * 4);
        for rgb in decoded.as_chunks::<3>().0 {
            out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
        }
        out
    } else if decoded.len() == px_count {
        let mut out = Vec::with_capacity(px_count * 4);
        for &g in &decoded {
            out.extend_from_slice(&[g, g, g, 255]);
        }
        out
    } else {
        return Err(ImageDecodeError::CorruptData(format!(
            "unexpected JPEG output size {} for {width}x{height}",
            decoded.len()
        )));
    };

    Ok(DecodedImage {
        width,
        height,
        rgba: Arc::from(rgba),
    })
}

fn decode_webp_rgba_with_limits(
    bytes: &[u8],
    limits: &ImageDecodeLimits,
) -> Result<DecodedImage, ImageDecodeError> {
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(bytes))
        .map_err(|e| ImageDecodeError::CorruptData(format!("WebP header error: {e}")))?;
    let mem_cap = limits
        .max_pixels
        .saturating_mul(4)
        .saturating_add(4 * 1024 * 1024)
        .min(usize::MAX as u64) as usize;
    decoder.set_memory_limit(mem_cap);

    let (width, height) = decoder.dimensions();
    limits.check_dimensions(width, height)?;

    let out_len = decoder
        .output_buffer_size()
        .ok_or_else(|| ImageDecodeError::CorruptData("WebP output buffer size overflow".into()))?;
    let expected_rgba = (width as usize) * (height as usize) * 4;
    if out_len > expected_rgba {
        return Err(ImageDecodeError::DimensionsExceeded {
            width,
            height,
            max_width: limits.max_width,
            max_height: limits.max_height,
            max_pixels: limits.max_pixels,
        });
    }

    let mut raw = vec![0u8; out_len];
    decoder
        .read_image(&mut raw)
        .map_err(|e| ImageDecodeError::CorruptData(format!("WebP decode error: {e}")))?;

    let rgba = if decoder.has_alpha() {
        if raw.len() != expected_rgba {
            return Err(ImageDecodeError::CorruptData(
                "WebP RGBA length mismatch".into(),
            ));
        }
        raw
    } else {
        let expected_rgb = (width as usize) * (height as usize) * 3;
        if raw.len() != expected_rgb {
            return Err(ImageDecodeError::CorruptData(
                "WebP RGB length mismatch".into(),
            ));
        }
        let mut out = Vec::with_capacity(expected_rgba);
        for rgb in raw.as_chunks::<3>().0 {
            out.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
        }
        out
    };

    Ok(DecodedImage {
        width,
        height,
        rgba: Arc::from(rgba),
    })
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

/// Resolved source-crop and destination placement rectangles for `object-fit` blitting.
#[derive(Debug, Clone, Copy)]
struct FitGeometry {
    src_x0: f64,
    src_y0: f64,
    src_w: f64,
    src_h: f64,
    dst_x: i32,
    dst_y: i32,
    dst_w: u32,
    dst_h: u32,
}

fn compute_fit_geometry(
    sw: u32,
    sh: u32,
    rect: LayoutRect,
    fit: ImageFit,
) -> Option<FitGeometry> {
    if sw == 0 || sh == 0 || rect.width <= 0.0 || rect.height <= 0.0 {
        return None;
    }
    let rx = rect.x.round() as i32;
    let ry = rect.y.round() as i32;
    let rw = (rect.width.round() as i32).max(0) as u32;
    let rh = (rect.height.round() as i32).max(0) as u32;
    if rw == 0 || rh == 0 {
        return None;
    }

    let eff_fit = match fit {
        ImageFit::ScaleDown => {
            if sw <= rw && sh <= rh {
                ImageFit::None
            } else {
                ImageFit::Contain
            }
        }
        other => other,
    };

    let sw_f = f64::from(sw);
    let sh_f = f64::from(sh);
    let rw_f = f64::from(rw);
    let rh_f = f64::from(rh);

    let geom = match eff_fit {
        ImageFit::Fill => FitGeometry {
            src_x0: 0.0,
            src_y0: 0.0,
            src_w: sw_f,
            src_h: sh_f,
            dst_x: rx,
            dst_y: ry,
            dst_w: rw,
            dst_h: rh,
        },
        ImageFit::Contain | ImageFit::ScaleDown => {
            let scale = (rw_f / sw_f).min(rh_f / sh_f);
            let out_w = ((sw_f * scale).round() as u32).clamp(1, rw);
            let out_h = ((sh_f * scale).round() as u32).clamp(1, rh);
            let ox = rx + ((rw - out_w) / 2) as i32;
            let oy = ry + ((rh - out_h) / 2) as i32;
            FitGeometry {
                src_x0: 0.0,
                src_y0: 0.0,
                src_w: sw_f,
                src_h: sh_f,
                dst_x: ox,
                dst_y: oy,
                dst_w: out_w,
                dst_h: out_h,
            }
        }
        ImageFit::Cover => {
            let scale = (rw_f / sw_f).max(rh_f / sh_f);
            let crop_w = (rw_f / scale).clamp(1.0, sw_f);
            let crop_h = (rh_f / scale).clamp(1.0, sh_f);
            let cx = (sw_f - crop_w) * 0.5;
            let cy = (sh_f - crop_h) * 0.5;
            FitGeometry {
                src_x0: cx,
                src_y0: cy,
                src_w: crop_w,
                src_h: crop_h,
                dst_x: rx,
                dst_y: ry,
                dst_w: rw,
                dst_h: rh,
            }
        }
        ImageFit::None => {
            let (sx, scw, dx, dw) = if sw <= rw {
                (0.0, sw_f, rx + ((rw - sw) / 2) as i32, sw)
            } else {
                ((sw_f - rw_f) * 0.5, rw_f, rx, rw)
            };
            let (sy, sch, dy, dh) = if sh <= rh {
                (0.0, sh_f, ry + ((rh - sh) / 2) as i32, sh)
            } else {
                ((sh_f - rh_f) * 0.5, rh_f, ry, rh)
            };
            FitGeometry {
                src_x0: sx,
                src_y0: sy,
                src_w: scw,
                src_h: sch,
                dst_x: dx,
                dst_y: dy,
                dst_w: dw,
                dst_h: dh,
            }
        }
    };
    Some(geom)
}

/// Composites `paint_img` into horizontal framebuffer slice `band_pixels` covering scanlines
/// `[band_y0..band_y1)` of a `fb_width`-wide RGBA8 canvas. Returns dirty `(x0, y0, x1, y1)`
/// in full-framebuffer coordinates when at least one pixel was painted.
pub fn blit_image_into_band(
    band_pixels: &mut [u8],
    fb_width: u32,
    band_y0: u32,
    band_y1: u32,
    rect: LayoutRect,
    paint_img: &PaintImage,
) -> Option<(u32, u32, u32, u32)> {
    let img = &paint_img.image;
    let sw = img.width;
    let sh = img.height;
    let expected = (sw as usize).checked_mul(sh as usize)?.checked_mul(4)?;
    if img.rgba.len() != expected {
        return None;
    }

    let geom = compute_fit_geometry(sw, sh, rect, paint_img.fit)?;
    let fb_w_i = fb_width as i32;
    let by0_i = band_y0 as i32;
    let by1_i = band_y1 as i32;

    let clip_x0 = geom.dst_x.max(0);
    let clip_x1 = (geom.dst_x + geom.dst_w as i32).min(fb_w_i);
    let clip_y0 = geom.dst_y.max(by0_i);
    let clip_y1 = (geom.dst_y + geom.dst_h as i32).min(by1_i);
    if clip_x0 >= clip_x1 || clip_y0 >= clip_y1 {
        return None;
    }

    let src = img.rgba.as_ref();
    let src_stride = (sw as usize) * 4;
    let dst_stride = (fb_width as usize) * 4;

    // 1. Fast 1:1 unscaled copy/blend when source crop matches destination pixel size.
    let exact_1to1 = (geom.src_w - f64::from(geom.dst_w)).abs() < 1e-6
        && (geom.src_h - f64::from(geom.dst_h)).abs() < 1e-6
        && (geom.src_x0 - geom.src_x0.round()).abs() < 1e-6
        && (geom.src_y0 - geom.src_y0.round()).abs() < 1e-6;
    if exact_1to1 {
        let sx_base = (geom.src_x0.round() as i32).clamp(0, sw as i32 - 1);
        let sy_base = (geom.src_y0.round() as i32).clamp(0, sh as i32 - 1);
        for py in clip_y0..clip_y1 {
            let sy = (sy_base + (py - geom.dst_y)).clamp(0, sh as i32 - 1) as usize;
            let sx0 = (sx_base + (clip_x0 - geom.dst_x)).clamp(0, sw as i32 - 1) as usize;
            let span = (clip_x1 - clip_x0) as usize;
            let s_off = sy * src_stride + sx0 * 4;
            let d_off = ((py - by0_i) as usize) * dst_stride + (clip_x0 as usize) * 4;
            let s_row = &src[s_off..s_off + span * 4];
            let d_row = &mut band_pixels[d_off..d_off + span * 4];
            for (sp, dp) in s_row
                .as_chunks::<4>()
                .0
                .iter()
                .zip(d_row.as_chunks_mut::<4>().0.iter_mut())
            {
                blend_src_over(dp, *sp);
            }
        }
        return Some((
            clip_x0 as u32,
            clip_y0 as u32,
            clip_x1 as u32,
            clip_y1 as u32,
        ));
    }

    let sx_step = geom.src_w / f64::from(geom.dst_w);
    let sy_step = geom.src_h / f64::from(geom.dst_h);
    let max_sx = (sw - 1) as f64;
    let max_sy = (sh - 1) as f64;

    // 2. Nearest-neighbor sampling (`image-rendering: pixelated`).
    if paint_img.scaling == ImageScaling::Nearest {
        for py in clip_y0..clip_y1 {
            let dy = (py - geom.dst_y) as f64;
            let sy = (geom.src_y0 + (dy + 0.5) * sy_step)
                .floor()
                .clamp(0.0, max_sy) as usize;
            let s_row = sy * src_stride;
            let d_row = ((py - by0_i) as usize) * dst_stride;
            for px in clip_x0..clip_x1 {
                let dx = (px - geom.dst_x) as f64;
                let sx = (geom.src_x0 + (dx + 0.5) * sx_step)
                    .floor()
                    .clamp(0.0, max_sx) as usize;
                let sp = s_row + sx * 4;
                let dp = d_row + (px as usize) * 4;
                blend_src_over(
                    &mut band_pixels[dp..dp + 4],
                    [src[sp], src[sp + 1], src[sp + 2], src[sp + 3]],
                );
            }
        }
        return Some((
            clip_x0 as u32,
            clip_y0 as u32,
            clip_x1 as u32,
            clip_y1 as u32,
        ));
    }

    // 3. Area-weighted box filter when downscaling, bilinear interpolation when upscaling.
    let downscale = geom.src_w > f64::from(geom.dst_w) || geom.src_h > f64::from(geom.dst_h);
    if downscale {
        let src_x_max = (geom.src_x0 + geom.src_w).min(f64::from(sw));
        let src_y_max = (geom.src_y0 + geom.src_h).min(f64::from(sh));
        for py in clip_y0..clip_y1 {
            let dy = (py - geom.dst_y) as f64;
            let fy0 = geom.src_y0 + dy * sy_step;
            let fy1 = (fy0 + sy_step).min(src_y_max);
            let iy0 = (fy0.floor() as u32).min(sh - 1);
            let iy1 = (fy1.ceil() as u32).clamp(iy0 + 1, sh);
            let d_row = ((py - by0_i) as usize) * dst_stride;

            for px in clip_x0..clip_x1 {
                let dx = (px - geom.dst_x) as f64;
                let fx0 = geom.src_x0 + dx * sx_step;
                let fx1 = (fx0 + sx_step).min(src_x_max);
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
                        r_acc += f64::from(src[p]) * wt;
                        g_acc += f64::from(src[p + 1]) * wt;
                        b_acc += f64::from(src[p + 2]) * wt;
                        a_acc += f64::from(src[p + 3]) * wt;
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
                let dp = d_row + (px as usize) * 4;
                blend_src_over(&mut band_pixels[dp..dp + 4], sampled);
            }
        }
    } else {
        for py in clip_y0..clip_y1 {
            let dy = (py - geom.dst_y) as f64;
            let fy = (geom.src_y0 + (dy + 0.5) * sy_step - 0.5).clamp(0.0, max_sy);
            let y0 = fy.floor() as u32;
            let y1 = (y0 + 1).min(sh - 1);
            let ty = fy - f64::from(y0);
            let row0 = (y0 as usize) * src_stride;
            let row1 = (y1 as usize) * src_stride;
            let d_row = ((py - by0_i) as usize) * dst_stride;

            for px in clip_x0..clip_x1 {
                let dx = (px - geom.dst_x) as f64;
                let fx = (geom.src_x0 + (dx + 0.5) * sx_step - 0.5).clamp(0.0, max_sx);
                let x0 = fx.floor() as u32;
                let x1 = (x0 + 1).min(sw - 1);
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
                    let v = f64::from(src[p00 + c]) * w00
                        + f64::from(src[p10 + c]) * w10
                        + f64::from(src[p01 + c]) * w01
                        + f64::from(src[p11 + c]) * w11;
                    sampled[c] = (v + 0.5).clamp(0.0, 255.0) as u8;
                }
                let dp = d_row + (px as usize) * 4;
                blend_src_over(&mut band_pixels[dp..dp + 4], sampled);
            }
        }
    }

    Some((
        clip_x0 as u32,
        clip_y0 as u32,
        clip_x1 as u32,
        clip_y1 as u32,
    ))
}

#[inline]
fn blend_src_over(dst: &mut [u8], src: [u8; 4]) {
    let sa = u32::from(src[3]);
    if sa == 255 {
        dst.copy_from_slice(&src);
    } else if sa > 0 {
        let inv = 255 - sa;
        dst[0] = ((u32::from(src[0]) * sa + u32::from(dst[0]) * inv + 127) / 255) as u8;
        dst[1] = ((u32::from(src[1]) * sa + u32::from(dst[1]) * inv + 127) / 255) as u8;
        dst[2] = ((u32::from(src[2]) * sa + u32::from(dst[2]) * inv + 127) / 255) as u8;
        dst[3] = ((sa * 255 + u32::from(dst[3]) * inv + 127) / 255).min(255) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{render_commands_to_png, PaintCommand, TileFramebuffer};
    use papz_style::RgbaColor;

    fn solid_png(w: u32, h: u32, color: RgbaColor) -> Vec<u8> {
        TileFramebuffer::new(w, h, color).encode_png()
    }

    fn solid_webp(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut pixels = Vec::with_capacity((w as usize) * (h as usize) * 4);
        for _ in 0..(w as usize * h as usize) {
            pixels.extend_from_slice(&rgba);
        }
        let mut out = Vec::new();
        let encoder = image_webp::WebPEncoder::new(&mut out);
        encoder
            .encode(&pixels, w, h, image_webp::ColorType::Rgba8)
            .expect("encode lossless webp");
        out
    }

    /// Builds a valid minimal 8x8 baseline JFIF JPEG filled with a solid RGB color (DC-only MCUs).
    pub(crate) fn solid_jpeg_8x8(r: u8, g: u8, b: u8) -> Vec<u8> {
        let rf = f64::from(r);
        let gf = f64::from(g);
        let bf = f64::from(b);
        let y_val = (0.299 * rf + 0.587 * gf + 0.114 * bf).clamp(0.0, 255.0);
        let cb_val = (-0.168736 * rf - 0.331264 * gf + 0.5 * bf + 128.0).clamp(0.0, 255.0);
        let cr_val = (0.5 * rf - 0.418688 * gf - 0.081312 * bf + 128.0).clamp(0.0, 255.0);

        // Quantization table of all 1s: DC coeff = round((level - 128) * 8).
        let dc_y = ((y_val - 128.0) * 8.0).round() as i32;
        let dc_cb = ((cb_val - 128.0) * 8.0).round() as i32;
        let dc_cr = ((cr_val - 128.0) * 8.0).round() as i32;

        // Simple canonical DC Huffman table covering categories 0..=11 (code length = cat + 1 for 0..10, 11 bits for 11)
        // Actually use standard 4-bit fixed codes for symbols 0..=11 (12 symbols of length 4: 0000..1011).
        let mut out = Vec::new();
        out.extend_from_slice(&[0xFF, 0xD8]); // SOI
        // DQT table 0 (all 1s)
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        out.extend_from_slice(&[1u8; 64]);
        // SOF0: 8-bit, 8x8, 3 components (Y, Cb, Cr) 1x1 sampling, qt 0
        out.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x11, 8, 0, 8, 0, 8, 3, // header
            1, 0x11, 0, // Y
            2, 0x11, 0, // Cb
            3, 0x11, 0, // Cr
        ]);
        // DHT DC table 0: 12 symbols (0..=11), all 4 bits long -> codes 0000..1011
        out.extend_from_slice(&[0xFF, 0xC4, 0x00, 31, 0x00]);
        out.extend_from_slice(&[0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        // DHT AC table 0: 1 symbol (0x00 = EOB) of 1 bit -> code 0
        out.extend_from_slice(&[0xFF, 0xC4, 0x00, 20, 0x10]);
        out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.push(0x00);
        // SOS: 3 components all using DC table 0, AC table 0
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0]);

        // Bitstream encoder with JPEG 0xFF byte stuffing.
        let mut bit_buf: u32 = 0;
        let mut bit_len: u8 = 0;
        let emit_bits = |bit_buf: &mut u32, bit_len: &mut u8, val: u32, len: u8, dst: &mut Vec<u8>| {
            *bit_buf = (*bit_buf << len) | (val & ((1u32 << len) - 1));
            *bit_len += len;
            while *bit_len >= 8 {
                *bit_len -= 8;
                let byte = ((*bit_buf >> *bit_len) & 0xFF) as u8;
                dst.push(byte);
                if byte == 0xFF {
                    dst.push(0x00);
                }
            }
        };

        for dc in [dc_y, dc_cb, dc_cr] {
            let abs = dc.unsigned_abs();
            let cat = if abs == 0 {
                0u8
            } else {
                (32 - abs.leading_zeros()) as u8
            };
            // DC Huffman code for `cat` is `cat` in 4 bits.
            emit_bits(&mut bit_buf, &mut bit_len, u32::from(cat), 4, &mut out);
            if cat > 0 {
                let encoded = if dc >= 0 {
                    dc as u32
                } else {
                    ((1i32 << cat) - 1 + dc) as u32
                };
                emit_bits(&mut bit_buf, &mut bit_len, encoded, cat, &mut out);
            }
            // AC EOB (0x00) = 1 bit `0`.
            emit_bits(&mut bit_buf, &mut bit_len, 0, 1, &mut out);
        }
        if bit_len > 0 {
            let pad = 8 - bit_len;
            emit_bits(&mut bit_buf, &mut bit_len, (1u32 << pad) - 1, pad, &mut out);
        }
        out.extend_from_slice(&[0xFF, 0xD9]); // EOI
        out
    }

    #[test]
    fn decodes_png_jpeg_and_webp_and_enforces_bomb_caps() {
        let limits = ImageDecodeLimits::default();

        // 1. PNG decode
        let png = solid_png(
            16,
            12,
            RgbaColor {
                r: 220,
                g: 40,
                b: 60,
                a: 255,
            },
        );
        let d_png = decode_image_rgba(&png, &limits).expect("decode png");
        assert_eq!((d_png.width, d_png.height), (16, 12));
        assert_eq!(&d_png.rgba[0..4], &[220, 40, 60, 255]);

        // 2. JPEG decode
        let jpeg = solid_jpeg_8x8(30, 180, 60);
        let d_jpg = decode_image_rgba(&jpeg, &limits).expect("decode jpeg");
        assert_eq!((d_jpg.width, d_jpg.height), (8, 8));
        assert!(d_jpg.rgba[0] < 50 && d_jpg.rgba[1] > 160 && d_jpg.rgba[2] < 80);

        // 3. WebP decode (with alpha)
        let webp = solid_webp(12, 10, [40, 90, 240, 200]);
        let d_webp = decode_image_rgba(&webp, &limits).expect("decode webp");
        assert_eq!((d_webp.width, d_webp.height), (12, 10));
        assert_eq!(&d_webp.rgba[0..4], &[40, 90, 240, 200]);

        // 4. Decompression bomb caps reject oversize headers before allocation.
        let tight = ImageDecodeLimits {
            max_encoded_bytes: 1024 * 1024,
            max_width: 8,
            max_height: 8,
            max_pixels: 64,
        };
        assert!(matches!(
            decode_image_rgba(&png, &tight),
            Err(ImageDecodeError::DimensionsExceeded { .. })
        ));
        assert!(matches!(
            decode_image_rgba(&webp, &tight),
            Err(ImageDecodeError::DimensionsExceeded { .. })
        ));

        // 5. Pixel-budget cap catches 8x8 JPEG when max_pixels = 32.
        let px_tight = ImageDecodeLimits {
            max_pixels: 32,
            ..tight
        };
        assert!(matches!(
            decode_image_rgba(&jpeg, &px_tight),
            Err(ImageDecodeError::DimensionsExceeded { .. })
        ));
    }

    #[test]
    fn composites_images_with_object_fit_and_scaling_in_stage3_painter() {
        // 4x2 image: left half red, right half blue.
        let mut rgba = Vec::with_capacity(4 * 2 * 4);
        for _y in 0..2 {
            rgba.extend_from_slice(&[255, 0, 0, 255]);
            rgba.extend_from_slice(&[255, 0, 0, 255]);
            rgba.extend_from_slice(&[0, 0, 255, 255]);
            rgba.extend_from_slice(&[0, 0, 255, 255]);
        }
        let img = DecodedImage {
            width: 4,
            height: 2,
            rgba: Arc::from(rgba),
        };

        // Contain inside a 40x40 square at (10, 10) -> renders centered 40x20 strip at y=20..40.
        let cmd = PaintCommand {
            rect: LayoutRect {
                x: 10.0,
                y: 10.0,
                width: 40.0,
                height: 40.0,
            },
            fill: None,
            border: None,
            border_sides: None,
            text: None,
            image: Some(PaintImage {
                image: img,
                fit: ImageFit::Contain,
                scaling: ImageScaling::Nearest,
            }),
            svg: None,
        };
        let png = render_commands_to_png(&[cmd], 400, 300, RgbaColor::WHITE);
        let decoded = decode_image_rgba(&png, &ImageDecodeLimits::default()).expect("decode out");
        let px = |x: u32, y: u32| -> [u8; 4] {
            let off = ((y * decoded.width + x) as usize) * 4;
            [
                decoded.rgba[off],
                decoded.rgba[off + 1],
                decoded.rgba[off + 2],
                decoded.rgba[off + 3],
            ]
        };
        // Top letterbox strip (y=12) stays white.
        assert_eq!(px(20, 12), [255, 255, 255, 255]);
        // Left half of image band (x=15, y=30) is red.
        assert_eq!(px(15, 30), [255, 0, 0, 255]);
        // Right half of image band (x=45, y=30) is blue.
        assert_eq!(px(45, 30), [0, 0, 255, 255]);
        // Bottom letterbox strip (y=48) stays white.
        assert_eq!(px(20, 48), [255, 255, 255, 255]);
    }
}
