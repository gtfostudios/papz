//! Pure-Rust anti-aliased inline `<svg>` vector icon rasterizer (`#![forbid(unsafe_code)]`).
//! Supports SVG `<path>` (`M/m/L/l/H/h/V/v/C/c/S/s/Q/q/T/t/A/a/Z/z`), `<rect>`, `<circle>`,
//! `<ellipse>`, `<line>`, `<polyline>`, and `<polygon>` with uniform `viewBox` mapping and
//! SDF capsule stroke + even-odd polygon fill alpha-blended onto RGBA8 bands.

use papz_layout::LayoutRect;
use papz_style::RgbaColor;

#[derive(Debug, Clone)]
pub enum SvgShape {
    Path {
        d: String,
        stroke: Option<RgbaColor>,
        fill: Option<RgbaColor>,
    },
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        rx: f32,
        stroke: Option<RgbaColor>,
        fill: Option<RgbaColor>,
    },
    Circle {
        cx: f32,
        cy: f32,
        r: f32,
        stroke: Option<RgbaColor>,
        fill: Option<RgbaColor>,
    },
    Ellipse {
        cx: f32,
        cy: f32,
        rx: f32,
        ry: f32,
        stroke: Option<RgbaColor>,
        fill: Option<RgbaColor>,
    },
    Line {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        stroke: Option<RgbaColor>,
    },
    Polyline {
        points: Vec<(f32, f32)>,
        closed: bool,
        stroke: Option<RgbaColor>,
        fill: Option<RgbaColor>,
    },
}

#[derive(Debug, Clone)]
pub struct PaintSvg {
    pub view_box: (f32, f32, f32, f32),
    pub stroke: Option<RgbaColor>,
    pub fill: Option<RgbaColor>,
    pub stroke_width: f32,
    pub shapes: Vec<SvgShape>,
}

/// Rasterizes `svg` into the horizontal RGBA8 band `[band_y0, band_y1)`.
pub fn blit_svg_into_band(
    band_pixels: &mut [u8],
    fb_width: u32,
    band_y0: u32,
    band_y1: u32,
    rect: LayoutRect,
    svg: &PaintSvg,
) -> Option<(u32, u32, u32, u32)> {
    if rect.width <= 0.5 || rect.height <= 0.5 || svg.shapes.is_empty() {
        return None;
    }
    let (vx, vy, vw, vh) = svg.view_box;
    if vw <= 0.0 || vh <= 0.0 {
        return None;
    }
    let rx0 = (rect.x.floor().max(0.0) as u32).min(fb_width);
    let ry0 = (rect.y.floor().max(0.0) as u32).max(band_y0).min(band_y1);
    let rx1 = ((rect.x + rect.width).ceil().max(0.0) as u32).min(fb_width);
    let ry1 = ((rect.y + rect.height).ceil().max(0.0) as u32)
        .max(band_y0)
        .min(band_y1);
    if rx0 >= rx1 || ry0 >= ry1 {
        return None;
    }

    let scale = (rect.width / vw).min(rect.height / vh);
    let off_x = rect.x + (rect.width - vw * scale) * 0.5 - vx * scale;
    let off_y = rect.y + (rect.height - vh * scale) * 0.5 - vy * scale;
    let map_pt = |x: f32, y: f32| -> (f32, f32) { (x * scale + off_x, y * scale + off_y) };
    let half_w = (svg.stroke_width * scale * 0.5).max(0.65);

    for shape in &svg.shapes {
        match shape {
            SvgShape::Path { d, stroke, fill } => {
                let subpaths = flatten_svg_path(d);
                let fill_c = fill.or(svg.fill);
                let stroke_c = stroke.or(svg.stroke);
                for (pts, closed) in &subpaths {
                    let mapped: Vec<(f32, f32)> = pts.iter().map(|&(x, y)| map_pt(x, y)).collect();
                    if let Some(fc) = fill_c.filter(|c| c.a > 0) {
                        if mapped.len() >= 3 {
                            fill_polygon_band(
                                band_pixels,
                                fb_width,
                                band_y0,
                                band_y1,
                                &mapped,
                                fc,
                            );
                        }
                    }
                    if let Some(sc) = stroke_c.filter(|c| c.a > 0) {
                        stroke_polyline_band(
                            band_pixels,
                            fb_width,
                            band_y0,
                            band_y1,
                            &mapped,
                            *closed,
                            half_w,
                            sc,
                        );
                    }
                }
            }
            SvgShape::Rect {
                x,
                y,
                w,
                h,
                rx,
                stroke,
                fill,
            } => {
                let pts = build_rounded_rect_pts(*x, *y, *w, *h, *rx);
                let mapped: Vec<(f32, f32)> = pts.iter().map(|&(px, py)| map_pt(px, py)).collect();
                if let Some(fc) = fill.or(svg.fill).filter(|c| c.a > 0) {
                    fill_polygon_band(band_pixels, fb_width, band_y0, band_y1, &mapped, fc);
                }
                if let Some(sc) = stroke.or(svg.stroke).filter(|c| c.a > 0) {
                    stroke_polyline_band(
                        band_pixels,
                        fb_width,
                        band_y0,
                        band_y1,
                        &mapped,
                        true,
                        half_w,
                        sc,
                    );
                }
            }
            SvgShape::Circle {
                cx,
                cy,
                r,
                stroke,
                fill,
            } => {
                let pts = build_ellipse_pts(*cx, *cy, *r, *r);
                let mapped: Vec<(f32, f32)> = pts.iter().map(|&(px, py)| map_pt(px, py)).collect();
                if let Some(fc) = fill.or(svg.fill).filter(|c| c.a > 0) {
                    fill_polygon_band(band_pixels, fb_width, band_y0, band_y1, &mapped, fc);
                }
                if let Some(sc) = stroke.or(svg.stroke).filter(|c| c.a > 0) {
                    stroke_polyline_band(
                        band_pixels,
                        fb_width,
                        band_y0,
                        band_y1,
                        &mapped,
                        true,
                        half_w,
                        sc,
                    );
                }
            }
            SvgShape::Ellipse {
                cx,
                cy,
                rx,
                ry,
                stroke,
                fill,
            } => {
                let pts = build_ellipse_pts(*cx, *cy, *rx, *ry);
                let mapped: Vec<(f32, f32)> = pts.iter().map(|&(px, py)| map_pt(px, py)).collect();
                if let Some(fc) = fill.or(svg.fill).filter(|c| c.a > 0) {
                    fill_polygon_band(band_pixels, fb_width, band_y0, band_y1, &mapped, fc);
                }
                if let Some(sc) = stroke.or(svg.stroke).filter(|c| c.a > 0) {
                    stroke_polyline_band(
                        band_pixels,
                        fb_width,
                        band_y0,
                        band_y1,
                        &mapped,
                        true,
                        half_w,
                        sc,
                    );
                }
            }
            SvgShape::Line {
                x1,
                y1,
                x2,
                y2,
                stroke,
            } => {
                if let Some(sc) = stroke.or(svg.stroke).filter(|c| c.a > 0) {
                    let pts = [map_pt(*x1, *y1), map_pt(*x2, *y2)];
                    stroke_polyline_band(
                        band_pixels,
                        fb_width,
                        band_y0,
                        band_y1,
                        &pts,
                        false,
                        half_w,
                        sc,
                    );
                }
            }
            SvgShape::Polyline {
                points,
                closed,
                stroke,
                fill,
            } => {
                let mapped: Vec<(f32, f32)> =
                    points.iter().map(|&(px, py)| map_pt(px, py)).collect();
                if *closed {
                    if let Some(fc) = fill.or(svg.fill).filter(|c| c.a > 0) {
                        fill_polygon_band(band_pixels, fb_width, band_y0, band_y1, &mapped, fc);
                    }
                }
                if let Some(sc) = stroke.or(svg.stroke).filter(|c| c.a > 0) {
                    stroke_polyline_band(
                        band_pixels,
                        fb_width,
                        band_y0,
                        band_y1,
                        &mapped,
                        *closed,
                        half_w,
                        sc,
                    );
                }
            }
        }
    }

    Some((rx0, ry0, rx1, ry1))
}

#[inline]
fn blend_pixel(band_pixels: &mut [u8], stride: usize, band_y0: u32, x: u32, y: u32, c: RgbaColor, cov: f32) {
    let a = ((f32::from(c.a) * cov).round() as u32).min(255);
    if a == 0 {
        return;
    }
    let idx = ((y - band_y0) as usize) * stride + (x as usize) * 4;
    if idx + 3 >= band_pixels.len() {
        return;
    }
    let inv = 255 - a;
    band_pixels[idx] = ((u32::from(c.r) * a + u32::from(band_pixels[idx]) * inv + 127) / 255) as u8;
    band_pixels[idx + 1] =
        ((u32::from(c.g) * a + u32::from(band_pixels[idx + 1]) * inv + 127) / 255) as u8;
    band_pixels[idx + 2] =
        ((u32::from(c.b) * a + u32::from(band_pixels[idx + 2]) * inv + 127) / 255) as u8;
    band_pixels[idx + 3] = (a + (u32::from(band_pixels[idx + 3]) * inv + 127) / 255).min(255) as u8;
}

#[allow(clippy::too_many_arguments)]
fn stroke_polyline_band(
    band_pixels: &mut [u8],
    fb_width: u32,
    band_y0: u32,
    band_y1: u32,
    pts: &[(f32, f32)],
    closed: bool,
    half_w: f32,
    color: RgbaColor,
) {
    if pts.is_empty() {
        return;
    }
    let stride = (fb_width as usize) * 4;
    let pad = half_w + 1.0;

    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &(x, y) in pts {
        min_x = min_x.min(x);
        min_y = min_y.min(y);
        max_x = max_x.max(x);
        max_y = max_y.max(y);
    }
    let bx0 = ((min_x - pad).floor().max(0.0) as u32).min(fb_width);
    let by0 = ((min_y - pad).floor().max(0.0) as u32)
        .max(band_y0)
        .min(band_y1);
    let bx1 = ((max_x + pad).ceil().max(0.0) as u32).min(fb_width);
    let by1 = ((max_y + pad).ceil().max(0.0) as u32)
        .max(band_y0)
        .min(band_y1);
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }

    let seg_count = if pts.len() == 1 {
        1
    } else if closed {
        pts.len()
    } else {
        pts.len() - 1
    };

    // Per-pixel minimum distance to all segments prevents double-blending at vertices/joins!
    for py in by0..by1 {
        let cy = py as f32 + 0.5;
        for px in bx0..bx1 {
            let cx = px as f32 + 0.5;
            let mut min_d2 = f32::INFINITY;
            for i in 0..seg_count {
                let (ax, ay) = pts[i];
                let (bx, by) = if pts.len() == 1 {
                    (ax, ay)
                } else {
                    pts[(i + 1) % pts.len()]
                };
                let vx = bx - ax;
                let vy = by - ay;
                let wx = cx - ax;
                let wy = cy - ay;
                let len2 = vx * vx + vy * vy;
                let t = if len2 > 1e-6 {
                    ((wx * vx + wy * vy) / len2).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let dx = wx - t * vx;
                let dy = wy - t * vy;
                let d2 = dx * dx + dy * dy;
                if d2 < min_d2 {
                    min_d2 = d2;
                }
            }
            let dist = min_d2.sqrt();
            let cov = (half_w + 0.5 - dist).clamp(0.0, 1.0);
            if cov > 0.01 {
                blend_pixel(band_pixels, stride, band_y0, px, py, color, cov);
            }
        }
    }
}

fn fill_polygon_band(
    band_pixels: &mut [u8],
    fb_width: u32,
    band_y0: u32,
    band_y1: u32,
    pts: &[(f32, f32)],
    color: RgbaColor,
) {
    if pts.len() < 3 {
        return;
    }
    let stride = (fb_width as usize) * 4;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &(_, y) in pts {
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    let by0 = (min_y.floor().max(0.0) as u32).max(band_y0).min(band_y1);
    let by1 = (max_y.ceil().max(0.0) as u32).max(band_y0).min(band_y1);
    let mut xs = Vec::with_capacity(16);
    for py in by0..by1 {
        let cy = py as f32 + 0.5;
        xs.clear();
        for i in 0..pts.len() {
            let (x0, y0) = pts[i];
            let (x1, y1) = pts[(i + 1) % pts.len()];
            if (y0 <= cy && y1 > cy) || (y1 <= cy && y0 > cy) {
                let t = (cy - y0) / (y1 - y0);
                xs.push(x0 + t * (x1 - x0));
            }
        }
        xs.sort_by(|a, b| a.total_cmp(b));
        for pair in xs.as_chunks::<2>().0 {
            let x_start = (pair[0].floor().max(0.0) as u32).min(fb_width);
            let x_end = (pair[1].ceil().max(0.0) as u32).min(fb_width);
            for px in x_start..x_end {
                blend_pixel(band_pixels, stride, band_y0, px, py, color, 1.0);
            }
        }
    }
}

fn build_ellipse_pts(cx: f32, cy: f32, rx: f32, ry: f32) -> Vec<(f32, f32)> {
    let steps = 24usize;
    let mut out = Vec::with_capacity(steps);
    for i in 0..steps {
        let a = (i as f32) * std::f32::consts::TAU / (steps as f32);
        out.push((cx + rx * a.cos(), cy + ry * a.sin()));
    }
    out
}

fn build_rounded_rect_pts(x: f32, y: f32, w: f32, h: f32, rx: f32) -> Vec<(f32, f32)> {
    let r = rx.clamp(0.0, (w * 0.5).min(h * 0.5));
    if r <= 0.1 {
        return vec![(x, y), (x + w, y), (x + w, y + h), (x, y + h)];
    }
    let mut out = Vec::with_capacity(20);
    let corners = [
        (x + w - r, y + r, -std::f32::consts::FRAC_PI_2, 0.0),
        (x + w - r, y + h - r, 0.0, std::f32::consts::FRAC_PI_2),
        (x + r, y + h - r, std::f32::consts::FRAC_PI_2, std::f32::consts::PI),
        (x + r, y + r, std::f32::consts::PI, 1.5 * std::f32::consts::PI),
    ];
    for (cx, cy, a0, a1) in corners {
        for s in 0..=4 {
            let a = a0 + (a1 - a0) * (s as f32 / 4.0);
            out.push((cx + r * a.cos(), cy + r * a.sin()));
        }
    }
    out
}

/// Parses an SVG `points` attribute (`"12 2 15.09 8.26 ..."` or comma-separated).
#[must_use]
pub fn parse_svg_points(s: &str) -> Vec<(f32, f32)> {
    let nums = extract_svg_numbers(s);
    nums.as_chunks::<2>().0.iter().map(|c| (c[0], c[1])).collect()
}

fn extract_svg_numbers(s: &str) -> Vec<f32> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut seen_dot = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                i += 1;
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
                i += 1;
            } else if matches!(b, b'e' | b'E') && i > start {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
                    i += 1;
                }
            } else {
                break;
            }
        }
        if i > start {
            if let Ok(v) = s[start..i].parse::<f32>() {
                if v.is_finite() {
                    out.push(v);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Flattens an SVG `<path d="...">` string into `(points, closed)` polylines.
fn flatten_svg_path(d: &str) -> Vec<(Vec<(f32, f32)>, bool)> {
    let mut subpaths: Vec<(Vec<(f32, f32)>, bool)> = Vec::new();
    let mut cur_pts: Vec<(f32, f32)> = Vec::new();
    let mut cx = 0.0f32;
    let mut cy = 0.0f32;
    let mut sx = 0.0f32;
    let mut sy = 0.0f32;
    let mut last_ctrl: Option<(f32, f32)> = None;
    let mut last_cmd = b' ';

    let bytes = d.as_bytes();
    let mut i = 0usize;
    let skip_sep = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            *pos += 1;
        }
    };
    let read_num = |pos: &mut usize| -> Option<f32> {
        skip_sep(pos);
        if *pos >= bytes.len() {
            return None;
        }
        let start = *pos;
        if matches!(bytes[*pos], b'+' | b'-') {
            *pos += 1;
        }
        let mut seen_dot = false;
        let mut digits = false;
        while *pos < bytes.len() {
            let b = bytes[*pos];
            if b.is_ascii_digit() {
                digits = true;
                *pos += 1;
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
                *pos += 1;
            } else if matches!(b, b'e' | b'E') && digits {
                *pos += 1;
                if *pos < bytes.len() && matches!(bytes[*pos], b'+' | b'-') {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        if !digits {
            *pos = start;
            return None;
        }
        d[start..*pos].parse::<f32>().ok().filter(|v| v.is_finite())
    };
    let read_flag = |pos: &mut usize| -> Option<bool> {
        skip_sep(pos);
        if *pos >= bytes.len() {
            return None;
        }
        match bytes[*pos] {
            b'0' => {
                *pos += 1;
                Some(false)
            }
            b'1' => {
                *pos += 1;
                Some(true)
            }
            _ => None,
        }
    };

    let mut cmd = 0u8;
    while i < bytes.len() {
        skip_sep(&mut i);
        if i >= bytes.len() {
            break;
        }
        if bytes[i].is_ascii_alphabetic() {
            cmd = bytes[i];
            i += 1;
        } else if cmd == 0 {
            break;
        }

        match cmd {
            b'M' | b'm' => {
                let Some(x) = read_num(&mut i) else { break };
                let Some(y) = read_num(&mut i) else { break };
                if !cur_pts.is_empty() {
                    subpaths.push((std::mem::take(&mut cur_pts), false));
                }
                if cmd == b'm' {
                    cx += x;
                    cy += y;
                } else {
                    cx = x;
                    cy = y;
                }
                sx = cx;
                sy = cy;
                cur_pts.push((cx, cy));
                last_ctrl = None;
                last_cmd = cmd;
                // Subsequent coordinate pairs after M/m are implicit L/l per SVG spec.
                cmd = if cmd == b'm' { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let Some(x) = read_num(&mut i) else { break };
                let Some(y) = read_num(&mut i) else { break };
                if cmd == b'l' {
                    cx += x;
                    cy += y;
                } else {
                    cx = x;
                    cy = y;
                }
                cur_pts.push((cx, cy));
                last_ctrl = None;
                last_cmd = cmd;
            }
            b'H' | b'h' => {
                let Some(x) = read_num(&mut i) else { break };
                cx = if cmd == b'h' { cx + x } else { x };
                cur_pts.push((cx, cy));
                last_ctrl = None;
                last_cmd = cmd;
            }
            b'V' | b'v' => {
                let Some(y) = read_num(&mut i) else { break };
                cy = if cmd == b'v' { cy + y } else { y };
                cur_pts.push((cx, cy));
                last_ctrl = None;
                last_cmd = cmd;
            }
            b'C' | b'c' => {
                let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (ax1, ay1, ax2, ay2, ax, ay) = if cmd == b'c' {
                    (cx + x1, cy + y1, cx + x2, cy + y2, cx + x, cy + y)
                } else {
                    (x1, y1, x2, y2, x, y)
                };
                for s in 1..=8 {
                    let t = s as f32 / 8.0;
                    let mt = 1.0 - t;
                    let px = mt * mt * mt * cx
                        + 3.0 * mt * mt * t * ax1
                        + 3.0 * mt * t * t * ax2
                        + t * t * t * ax;
                    let py = mt * mt * mt * cy
                        + 3.0 * mt * mt * t * ay1
                        + 3.0 * mt * t * t * ay2
                        + t * t * t * ay;
                    cur_pts.push((px, py));
                }
                cx = ax;
                cy = ay;
                last_ctrl = Some((ax2, ay2));
                last_cmd = cmd;
            }
            b'S' | b's' => {
                let (Some(x2), Some(y2), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (ax1, ay1) = match (last_cmd, last_ctrl) {
                    (b'C' | b'c' | b'S' | b's', Some((lx, ly))) => (2.0 * cx - lx, 2.0 * cy - ly),
                    _ => (cx, cy),
                };
                let (ax2, ay2, ax, ay) = if cmd == b's' {
                    (cx + x2, cy + y2, cx + x, cy + y)
                } else {
                    (x2, y2, x, y)
                };
                for s in 1..=8 {
                    let t = s as f32 / 8.0;
                    let mt = 1.0 - t;
                    let px = mt * mt * mt * cx
                        + 3.0 * mt * mt * t * ax1
                        + 3.0 * mt * t * t * ax2
                        + t * t * t * ax;
                    let py = mt * mt * mt * cy
                        + 3.0 * mt * mt * t * ay1
                        + 3.0 * mt * t * t * ay2
                        + t * t * t * ay;
                    cur_pts.push((px, py));
                }
                cx = ax;
                cy = ay;
                last_ctrl = Some((ax2, ay2));
                last_cmd = cmd;
            }
            b'Q' | b'q' => {
                let (Some(x1), Some(y1), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (ax1, ay1, ax, ay) = if cmd == b'q' {
                    (cx + x1, cy + y1, cx + x, cy + y)
                } else {
                    (x1, y1, x, y)
                };
                for s in 1..=6 {
                    let t = s as f32 / 6.0;
                    let mt = 1.0 - t;
                    cur_pts.push((
                        mt * mt * cx + 2.0 * mt * t * ax1 + t * t * ax,
                        mt * mt * cy + 2.0 * mt * t * ay1 + t * t * ay,
                    ));
                }
                cx = ax;
                cy = ay;
                last_ctrl = Some((ax1, ay1));
                last_cmd = cmd;
            }
            b'T' | b't' => {
                let (Some(x), Some(y)) = (read_num(&mut i), read_num(&mut i)) else {
                    break;
                };
                let (ax1, ay1) = match (last_cmd, last_ctrl) {
                    (b'Q' | b'q' | b'T' | b't', Some((lx, ly))) => (2.0 * cx - lx, 2.0 * cy - ly),
                    _ => (cx, cy),
                };
                let (ax, ay) = if cmd == b't' { (cx + x, cy + y) } else { (x, y) };
                for s in 1..=6 {
                    let t = s as f32 / 6.0;
                    let mt = 1.0 - t;
                    cur_pts.push((
                        mt * mt * cx + 2.0 * mt * t * ax1 + t * t * ax,
                        mt * mt * cy + 2.0 * mt * t * ay1 + t * t * ay,
                    ));
                }
                cx = ax;
                cy = ay;
                last_ctrl = Some((ax1, ay1));
                last_cmd = cmd;
            }
            b'A' | b'a' => {
                let (Some(rx_raw), Some(ry_raw), Some(rot_deg), Some(large), Some(sweep), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_flag(&mut i),
                    read_flag(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (ax, ay) = if cmd == b'a' { (cx + x, cy + y) } else { (x, y) };
                append_svg_arc(&mut cur_pts, cx, cy, rx_raw, ry_raw, rot_deg, large, sweep, ax, ay);
                cx = ax;
                cy = ay;
                last_ctrl = None;
                last_cmd = cmd;
            }
            b'Z' | b'z' => {
                if !cur_pts.is_empty() {
                    subpaths.push((std::mem::take(&mut cur_pts), true));
                }
                cx = sx;
                cy = sy;
                last_ctrl = None;
                last_cmd = cmd;
                cmd = 0;
            }
            _ => {
                cmd = 0;
            }
        }
    }
    if !cur_pts.is_empty() {
        subpaths.push((cur_pts, false));
    }
    subpaths
}

#[allow(clippy::too_many_arguments)]
fn append_svg_arc(
    out: &mut Vec<(f32, f32)>,
    x1: f32,
    y1: f32,
    rx_in: f32,
    ry_in: f32,
    rot_deg: f32,
    large_arc: bool,
    sweep: bool,
    x2: f32,
    y2: f32,
) {
    let mut rx = rx_in.abs();
    let mut ry = ry_in.abs();
    if rx < 1e-4 || ry < 1e-4 || ((x1 - x2).abs() < 1e-4 && (y1 - y2).abs() < 1e-4) {
        out.push((x2, y2));
        return;
    }
    let phi = rot_deg.to_radians();
    let (sin_p, cos_p) = phi.sin_cos();
    let dx2 = (x1 - x2) * 0.5;
    let dy2 = (y1 - y2) * 0.5;
    let x1p = cos_p * dx2 + sin_p * dy2;
    let y1p = -sin_p * dx2 + cos_p * dy2;

    let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lambda > 1.0 {
        let s = lambda.sqrt();
        rx *= s;
        ry *= s;
    }

    let rx2 = rx * rx;
    let ry2 = ry * ry;
    let x1p2 = x1p * x1p;
    let y1p2 = y1p * y1p;
    let num = (rx2 * ry2 - rx2 * y1p2 - ry2 * x1p2).max(0.0);
    let den = (rx2 * y1p2 + ry2 * x1p2).max(1e-8);
    let sign = if large_arc == sweep { -1.0 } else { 1.0 };
    let coef = sign * (num / den).sqrt();
    let cxp = coef * (rx * y1p / ry);
    let cyp = coef * (-ry * x1p / rx);

    let cx = cos_p * cxp - sin_p * cyp + (x1 + x2) * 0.5;
    let cy = sin_p * cxp + cos_p * cyp + (y1 + y2) * 0.5;

    let angle = |ux: f32, uy: f32, vx: f32, vy: f32| -> f32 {
        let dot = ux * vx + uy * vy;
        let len = ((ux * ux + uy * uy) * (vx * vx + vy * vy)).sqrt().max(1e-8);
        let a = (dot / len).clamp(-1.0, 1.0).acos();
        if ux * vy - uy * vx < 0.0 {
            -a
        } else {
            a
        }
    };

    let ux = (x1p - cxp) / rx;
    let uy = (y1p - cyp) / ry;
    let vx = (-x1p - cxp) / rx;
    let vy = (-y1p - cyp) / ry;
    let theta1 = angle(1.0, 0.0, ux, uy);
    let mut dtheta = angle(ux, uy, vx, vy);
    if !sweep && dtheta > 0.0 {
        dtheta -= std::f32::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += std::f32::consts::TAU;
    }

    let steps = ((dtheta.abs() / (std::f32::consts::FRAC_PI_4 * 0.5)).ceil() as usize).clamp(4, 24);
    for s in 1..=steps {
        let a = theta1 + dtheta * (s as f32 / steps as f32);
        let (sa, ca) = a.sin_cos();
        let px = cos_p * (rx * ca) - sin_p * (ry * sa) + cx;
        let py = sin_p * (rx * ca) + cos_p * (ry * sa) + cy;
        out.push((px, py));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svg_rasterizer_paints_antialiased_strokes_and_fills() {
        let mut pixels = vec![0u8; 32 * 32 * 4];
        for px in pixels.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[9, 9, 11, 255]);
        }
        let svg = PaintSvg {
            view_box: (0.0, 0.0, 24.0, 24.0),
            stroke: Some(RgbaColor {
                r: 56,
                g: 189,
                b: 248,
                a: 255,
            }),
            fill: None,
            stroke_width: 2.0,
            shapes: vec![
                SvgShape::Rect {
                    x: 3.0,
                    y: 3.0,
                    w: 18.0,
                    h: 18.0,
                    rx: 2.0,
                    stroke: None,
                    fill: None,
                },
                SvgShape::Path {
                    d: "M12 3v18 M5 12h14".to_string(),
                    stroke: None,
                    fill: None,
                },
            ],
        };
        let bounds = blit_svg_into_band(
            &mut pixels,
            32,
            0,
            32,
            LayoutRect {
                x: 4.0,
                y: 4.0,
                width: 24.0,
                height: 24.0,
            },
            &svg,
        );
        assert!(bounds.is_some());
        let lit_pixels = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[2] > 100 && px[3] == 255)
            .count();
        assert!(lit_pixels > 40, "expected rasterized SVG stroke pixels, got {lit_pixels}");
    }
}
