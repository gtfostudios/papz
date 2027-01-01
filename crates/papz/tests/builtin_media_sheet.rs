//! Integration tests for `--browser builtin` local PNG/JPEG/WebP `<img>` decoding & Stage-3
//! compositing (both HTTP and `data:` URIs) and the `browser_contact_sheet` MCP tool.

#![forbid(unsafe_code)]
#![cfg(feature = "builtin")]

use base64::Engine as _;
use papz::config::ResolvedConfig;
use papz::context::BrowserContextManager;
use papz::engine::BrowserKind;
use papz::security::check_tool_policy;
use papz::tools::ToolRegistry;
use papz_builtin::{BuiltinBrowser, BuiltinConfig};
use papz_paint::{decode_image_rgba, decode_png_rgba, ImageDecodeLimits, TileFramebuffer};
use papz_style::RgbaColor;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn make_solid_png(w: u32, h: u32, r: u8, g: u8, b: u8) -> Vec<u8> {
    TileFramebuffer::new(w, h, RgbaColor { r, g, b, a: 255 }).encode_png()
}

/// Minimal valid 8x8 baseline JFIF JPEG filled with a solid RGB color (DC-only MCUs).
fn make_solid_jpeg_8x8(r: u8, g: u8, b: u8) -> Vec<u8> {
    let rf = f64::from(r);
    let gf = f64::from(g);
    let bf = f64::from(b);
    let y_val = (0.299 * rf + 0.587 * gf + 0.114 * bf).clamp(0.0, 255.0);
    let cb_val = (-0.168736 * rf - 0.331264 * gf + 0.5 * bf + 128.0).clamp(0.0, 255.0);
    let cr_val = (0.5 * rf - 0.418688 * gf - 0.081312 * bf + 128.0).clamp(0.0, 255.0);

    let dc_y = ((y_val - 128.0) * 8.0).round() as i32;
    let dc_cb = ((cb_val - 128.0) * 8.0).round() as i32;
    let dc_cr = ((cr_val - 128.0) * 8.0).round() as i32;

    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8]);
    out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
    out.extend_from_slice(&[1u8; 64]);
    out.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 8, 0, 8, 0, 8, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0,
    ]);
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 31, 0x00]);
    out.extend_from_slice(&[0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    out.extend_from_slice(&[0xFF, 0xC4, 0x00, 20, 0x10]);
    out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.push(0x00);
    out.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0,
    ]);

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
        emit_bits(&mut bit_buf, &mut bit_len, u32::from(cat), 4, &mut out);
        if cat > 0 {
            let encoded = if dc >= 0 {
                dc as u32
            } else {
                ((1i32 << cat) - 1 + dc) as u32
            };
            emit_bits(&mut bit_buf, &mut bit_len, encoded, cat, &mut out);
        }
        emit_bits(&mut bit_buf, &mut bit_len, 0, 1, &mut out);
    }
    if bit_len > 0 {
        let pad = 8 - bit_len;
        emit_bits(
            &mut bit_buf,
            &mut bit_len,
            (1u32 << pad) - 1,
            pad,
            &mut out,
        );
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Minimal valid lossless WebP (VP8L) 1x1 solid RGBA pixel (RFC 9649 / WebP Lossless spec).
fn make_solid_webp_1x1(r: u8, g: u8, b: u8, a: u8) -> Vec<u8> {
    // VP8L bitstream (LSB-first):
    //   14-bit (width - 1) = 0
    //   14-bit (height - 1) = 0
    //   1-bit alpha_is_used = 1
    //   3-bit version = 0
    //   1-bit transform_present = 0
    //   1-bit color_cache_present = 0
    //   1-bit use_meta_huffman = 0
    //   5 Huffman prefix code groups (G, R, B, A, Dist), each simple 1-symbol 8-bit code:
    //     For each symbol s:
    //       1-bit is_simple = 1
    //       1-bit num_symbols_minus_1 = 0 (1 symbol)
    //       1-bit is_first_8bits = 1
    //       8-bit symbol = s
    //   Pixel data: 0 bits (all 4 color channels have 1-symbol 0-bit codes!).
    let mut bits: Vec<u8> = Vec::new();
    let push_bits = |bits: &mut Vec<u8>, val: u32, count: u8| {
        for i in 0..count {
            bits.push(((val >> i) & 1) as u8);
        }
    };
    push_bits(&mut bits, 0, 14); // width - 1 = 0
    push_bits(&mut bits, 0, 14); // height - 1 = 0
    push_bits(&mut bits, 1, 1); // alpha_is_used = 1
    push_bits(&mut bits, 0, 3); // version = 0
    push_bits(&mut bits, 0, 1); // no transforms
    push_bits(&mut bits, 0, 1); // no color cache
    push_bits(&mut bits, 0, 1); // no meta prefix codes
    // 5 prefix code trees: Green, Red, Blue, Alpha, Distance
    for sym in [u32::from(g), u32::from(r), u32::from(b), u32::from(a), 0u32] {
        push_bits(&mut bits, 1, 1); // is_simple = 1
        push_bits(&mut bits, 0, 1); // 1 symbol
        push_bits(&mut bits, 1, 1); // 8-bit symbol
        push_bits(&mut bits, sym, 8);
    }

    let mut vp8l = vec![0x2Fu8]; // VP8L signature
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            byte |= bit << i;
        }
        vp8l.push(byte);
    }
    let vp8l_len = vp8l.len() as u32;
    let pad = vp8l.len() % 2;
    let riff_size = 4 + 8 + vp8l_len + (pad as u32);

    let mut out = Vec::with_capacity(8 + riff_size as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8L");
    out.extend_from_slice(&vp8l_len.to_le_bytes());
    out.extend_from_slice(&vp8l);
    if pad == 1 {
        out.push(0);
    }
    out
}

fn sample_rgba(png_bytes: &[u8], x: u32, y: u32) -> [u8; 4] {
    let (w, h, rgba) = decode_png_rgba(png_bytes).expect("decode screenshot png");
    assert!(x < w && y < h, "sample ({x},{y}) out of bounds ({w}x{h})");
    let off = ((y * w + x) as usize) * 4;
    [rgba[off], rgba[off + 1], rgba[off + 2], rgba[off + 3]]
}

#[tokio::test]
async fn builtin_renders_http_and_data_uri_png_jpeg_webp_images_into_screenshot() {
    let red_png = make_solid_png(32, 32, 225, 25, 35);
    let green_jpg = make_solid_jpeg_8x8(25, 195, 45);
    let blue_webp = make_solid_webp_1x1(30, 80, 235, 255);
    let purple_data_png = make_solid_png(16, 16, 160, 40, 210);
    let orange_data_webp = make_solid_webp_1x1(240, 140, 20, 255);

    // Sanity-check our synthetic WebP & JPEG fixtures decode cleanly before serving.
    assert!(decode_image_rgba(&blue_webp, &ImageDecodeLimits::default()).is_ok());
    assert!(decode_image_rgba(&green_jpg, &ImageDecodeLimits::default()).is_ok());

    let b64 = base64::engine::general_purpose::STANDARD;
    let data_png_uri = format!("data:image/png;base64,{}", b64.encode(&purple_data_png));
    let data_webp_uri = format!("data:image/webp;base64,{}", b64.encode(&orange_data_webp));

    let html = format!(
        r#"<!doctype html><html><head><style>
        body {{ margin: 0; padding: 0; background: #ffffff; }}
        img {{ display: block; margin: 4px; width: 48px; height: 48px; }}
        </style></head><body>
          <img id="http-png" src="/red.png" width="48" height="48">
          <img id="http-jpg" src="/green.jpg" width="48" height="48">
          <img id="http-webp" src="/blue.webp" width="48" height="48">
          <img id="data-png" src="{data_png_uri}" width="48" height="48" style="object-fit: contain;">
          <img id="data-webp" src="{data_webp_uri}" width="48" height="48" style="image-rendering: pixelated;">
        </body></html>"#
    );

    let img_fetches = Arc::new(AtomicUsize::new(0));
    let img_fetches_srv = Arc::clone(&img_fetches);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    let red_srv = red_png.clone();
    let green_srv = green_jpg.clone();
    let blue_srv = blue_webp.clone();
    let html_srv = html.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let red = red_srv.clone();
            let green = green_srv.clone();
            let blue = blue_srv.clone();
            let html = html_srv.clone();
            let fetches = Arc::clone(&img_fetches_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body): (&str, Vec<u8>) = match path {
                    "/red.png" => {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        ("image/png", red)
                    }
                    "/green.jpg" => {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        ("image/jpeg", green)
                    }
                    "/blue.webp" => {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        ("image/webp", blue)
                    }
                    _ => ("text/html; charset=utf-8", html.into_bytes()),
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });

    // 1. Navigate via BuiltinBrowser and capture PNG asynchronously.
    let browser = BuiltinBrowser::new(BuiltinConfig::default());
    let tab = browser.create_tab(400, 420);
    let url = format!("http://127.0.0.1:{port}/");
    let nav_err = browser
        .navigate(&tab, &url, Duration::from_secs(5))
        .await
        .expect("navigate");
    assert!(nav_err.is_none());

    // Zero RGBA image cache entries before Stage-3 screenshot is requested.
    assert_eq!(browser.image_cache_stats().0, 0);

    let shot_png = browser
        .capture_png_async(&tab, Duration::from_secs(5))
        .await
        .expect("capture_png_async");

    // 2. Verify all 5 decoded surfaces are cached and rendered at their exact Taffy rects.
    let (cached_count, cached_bytes) = browser.image_cache_stats();
    assert_eq!(cached_count, 5, "expected 5 decoded images cached");
    assert!(cached_bytes > 0);

    let center_px = |selector: &str| -> [u8; 4] {
        let (x, y, w, h) = browser
            .actionable_box(&tab, selector, false)
            .expect("layout box");
        let cx = (x + w * 0.5).round() as u32;
        let cy = (y + h * 0.5).round() as u32;
        sample_rgba(&shot_png, cx, cy)
    };

    let p_http_png = center_px("#http-png");
    assert_eq!(p_http_png, [225, 25, 35, 255], "HTTP PNG mismatch");

    let p_http_jpg = center_px("#http-jpg");
    assert!(
        p_http_jpg[0] < 60 && p_http_jpg[1] > 165 && p_http_jpg[2] < 80,
        "HTTP JPEG pixel mismatch: {p_http_jpg:?}"
    );

    let p_http_webp = center_px("#http-webp");
    assert_eq!(p_http_webp, [30, 80, 235, 255], "HTTP WebP mismatch");

    let p_data_png = center_px("#data-png");
    assert_eq!(p_data_png, [160, 40, 210, 255], "data: PNG mismatch");

    let p_data_webp = center_px("#data-webp");
    assert_eq!(p_data_webp, [240, 140, 20, 255], "data: WebP mismatch");

    // 3. Second capture hits decoded RGBA cache with zero extra HTTP image fetches.
    let fetches_after_first = img_fetches.load(Ordering::Relaxed);
    let _shot2 = browser
        .capture_png_async(&tab, Duration::from_secs(5))
        .await
        .expect("second capture");
    assert_eq!(
        img_fetches.load(Ordering::Relaxed),
        fetches_after_first,
        "second capture must reuse cached RGBA surfaces without re-fetching"
    );
}

#[tokio::test]
async fn mcp_browser_contact_sheet_modes_and_path_jail() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = ResolvedConfig {
        browser: BrowserKind::Builtin,
        output_dir: tmp.path().to_path_buf(),
        allow_unrestricted_file_access: false,
        ..ResolvedConfig::default()
    };

    // Verify tool is registered and allowed in read-only mode.
    let registry = ToolRegistry::for_config(&cfg);
    assert!(
        registry
            .list_schemas()
            .iter()
            .any(|s| s["name"] == "browser_contact_sheet"),
        "browser_contact_sheet must be registered in ToolRegistry"
    );
    let mut ro_cfg = cfg.clone();
    ro_cfg.read_only = true;
    assert!(check_tool_policy(&ro_cfg, "browser_contact_sheet").is_ok());

    let ctx = Arc::new(Mutex::new(BrowserContextManager::new(cfg.clone())));

    // 1. Mode A: local image paths (PNG + JPEG + WebP) -> labeled grid contact sheet.
    let img_a = tmp.path().join("alpha.png");
    let img_b = tmp.path().join("beta.jpg");
    let img_c = tmp.path().join("gamma.webp");
    std::fs::write(&img_a, make_solid_png(64, 48, 220, 40, 40)).expect("write png");
    std::fs::write(&img_b, make_solid_jpeg_8x8(40, 200, 60)).expect("write jpg");
    std::fs::write(&img_c, make_solid_webp_1x1(50, 90, 230, 255)).expect("write webp");

    let out_grid = tmp.path().join("grid_sheet.png");
    let grid_res = registry
        .dispatch(
            "browser_contact_sheet",
            json!({
                "images": [
                    format!("{}:Alpha:#34d399", img_a.display()),
                    { "path": img_b.to_string_lossy(), "label": "Beta JPEG" },
                    img_c.to_string_lossy()
                ],
                "layout": "row",
                "cellWidth": 120,
                "cellHeight": 90,
                "title": "Mixed Formats",
                "filename": out_grid.to_string_lossy()
            }),
            &ctx,
        )
        .await
        .expect("grid contact sheet");
    let grid_text = grid_res["content"][0]["text"].as_str().unwrap_or("");
    assert!(grid_text.contains("3 tiles"), "grid_text={grid_text}");
    let grid_bytes = std::fs::read(&out_grid).expect("read grid sheet");
    let (gw, gh, _) = decode_png_rgba(&grid_bytes).expect("decode grid sheet");
    assert!(gw > gh, "row strip should be wider than tall: {gw}x{gh}");

    // 2. Mode C: 3-up Baseline | Current | 8x8 SSIM strip.
    let base_p = tmp.path().join("base.png");
    let cur_p = tmp.path().join("curr.png");
    std::fs::write(&base_p, make_solid_png(96, 64, 240, 240, 240)).expect("write base");
    std::fs::write(&cur_p, make_solid_png(96, 64, 20, 40, 200)).expect("write cur");

    let out_diff = tmp.path().join("diff_strip.png");
    let diff_res = registry
        .dispatch(
            "browser_contact_sheet",
            json!({
                "diff": {
                    "baseline": base_p.to_string_lossy(),
                    "current": cur_p.to_string_lossy(),
                    "threshold": 0.99
                },
                "cellWidth": 160,
                "filename": out_diff.to_string_lossy()
            }),
            &ctx,
        )
        .await
        .expect("diff strip");
    let diff_text = diff_res["content"][0]["text"].as_str().unwrap_or("");
    assert!(diff_text.contains("SSIM:"), "diff_text={diff_text}");
    assert!(diff_text.contains("DIFF"), "expected DIFF status: {diff_text}");
    let diff_bytes = std::fs::read(&out_diff).expect("read diff strip");
    let (dw, dh, _) = decode_png_rgba(&diff_bytes).expect("decode diff strip");
    assert!(dw > dh * 2, "3-up strip should be wide: {dw}x{dh}");

    // 3. Mode B: multi-viewport / multi-URL live captures via `--browser builtin`.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let bg = if path == "/alt" { "#1d4ed8" } else { "#15803d" };
                let body = format!(
                    "<!doctype html><html><body style='margin:0;background:{bg};color:#fff'><h1 style='margin:12px'>Route {path}</h1></body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cap_res = registry
        .dispatch(
            "browser_contact_sheet",
            json!({
                "captures": [
                    { "url": format!("http://127.0.0.1:{port}/"), "width": 390, "height": 300, "label": "Home Mobile" },
                    { "url": format!("http://127.0.0.1:{port}/alt"), "width": 640, "height": 300, "label": "Alt Desktop" }
                ],
                "layout": "row",
                "cellWidth": 240
            }),
            &ctx,
        )
        .await
        .expect("live capture sheet");
    // Omitting filename includes inline base64 PNG image block in MCP response!
    assert_eq!(cap_res["content"][1]["type"], "image");
    assert_eq!(cap_res["content"][1]["mimeType"], "image/png");
    let inline_b64 = cap_res["content"][1]["data"].as_str().expect("b64");
    let inline_png = base64::engine::general_purpose::STANDARD
        .decode(inline_b64)
        .expect("decode b64");
    let (cw, ch, _) = decode_png_rgba(&inline_png).expect("decode inline sheet png");
    assert!(cw > ch, "2-up capture row should be wider than tall: {cw}x{ch}");

    // 4. Path jail blocks sensitive input paths and out-of-sandbox output paths.
    let bad_in = registry
        .dispatch(
            "browser_contact_sheet",
            json!({
                "images": ["/etc/passwd"]
            }),
            &ctx,
        )
        .await;
    assert!(bad_in.is_err(), "expected path jail to reject /etc/passwd");

    let bad_out = registry
        .dispatch(
            "browser_contact_sheet",
            json!({
                "images": [img_a.to_string_lossy()],
                "filename": "/etc/papz-escape-sheet.png"
            }),
            &ctx,
        )
        .await;
    assert!(
        bad_out.is_err(),
        "expected path jail to reject out-of-sandbox output path"
    );
}
