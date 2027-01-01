//! Media, PNG, TrueType `glyf`, and ISO 32000-1 PDF 1.7 structural conformance suite.
//! Verifies `papz-paint` PNG output via an independent strict `png` decoder, validates PDF 1.7
//! streams with `/usr/bin/qpdf --check` (when installed on Desktop), and tests font DoS defenses.

#![forbid(unsafe_code)]

use papz_layout::{probe_image_dimensions, LayoutRect};
use papz_paint::{render_selectable_pdf, PaintCommand, TileFramebuffer, TrueTypeFont};
use papz_style::RgbaColor;
use std::io::Cursor;
use std::process::Command;

#[test]
fn paint_png_output_decodes_cleanly_in_independent_strict_png_decoder() {
    let mut fb = TileFramebuffer::new(160, 96, RgbaColor::WHITE);
    fb.fill_rect(
        LayoutRect {
            x: 12.0,
            y: 10.0,
            width: 80.0,
            height: 40.0,
        },
        RgbaColor {
            r: 37,
            g: 99,
            b: 235,
            a: 255,
        },
    );
    fb.draw_text_line(16.0, 20.0, "PAPZ OK", RgbaColor::WHITE, 2);
    let png_bytes = fb.encode_png();

    // 1. Header probe matches exact dimensions.
    assert_eq!(probe_image_dimensions(&png_bytes), Some((160, 96)));

    // 2. Independent strict `png` crate decodes IHDR, IDAT, CRC32, and pixel rows cleanly.
    let decoder = png::Decoder::new(Cursor::new(&png_bytes));
    let mut reader = decoder.read_info().expect("valid PNG header/chunks");
    let mut decoded = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut decoded).expect("valid PNG frame");
    assert_eq!(info.width, 160);
    assert_eq!(info.height, 96);
    assert_eq!(info.color_type, png::ColorType::Rgba);
    assert_eq!(&decoded[..fb.pixels.len()], &fb.pixels[..]);
}

#[test]
fn pdf_1_7_winansi_stream_passes_qpdf_structural_check() {
    let cmds = vec![PaintCommand {
        rect: LayoutRect {
            x: 24.0,
            y: 24.0,
            width: 420.0,
            height: 60.0,
        },
        fill: Some(RgbaColor {
            r: 245,
            g: 247,
            b: 250,
            a: 255,
        }),
        border: Some((1.0, RgbaColor::BLACK)),
        border_sides: None,
        text: Some((
            "Café — €99 © 2026 (papz\\pdf)".to_string(),
            RgbaColor::BLACK,
            16.0,
        )),
        image: None,
        svg: None,
    }];
    let pdf = render_selectable_pdf("Compliance Report — €99", &cmds, 612.0, 792.0);
    let pdf_str = String::from_utf8_lossy(&pdf);
    assert!(pdf_str.starts_with("%PDF-1.7\n"));
    assert!(pdf_str.contains("/Encoding /WinAnsiEncoding"));
    // Verify WinAnsi octal escapes (`é` = 0xE9 = \351, `€` = 0x80 = \200, `©` = 0xA9 = \251).
    assert!(pdf_str.contains("\\351"));
    assert!(pdf_str.contains("\\200"));
    assert!(pdf_str.contains("\\251"));

    // Run `/usr/bin/qpdf --check` when available on Desktop to assert ISO 32000-1 validity.
    if Command::new("qpdf").arg("--version").output().is_ok() {
        let dir = tempfile::tempdir().expect("tmp");
        let path = dir.path().join("compliance.pdf");
        std::fs::write(&path, &pdf).expect("write pdf");
        let out = Command::new("qpdf")
            .arg("--check")
            .arg(&path)
            .output()
            .expect("run qpdf --check");
        assert!(
            out.status.success(),
            "qpdf --check rejected generated PDF:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn ttf_parser_rejects_malformed_and_truncated_sfnt_tables_without_panic() {
    // Valid SFNT signature (`0x00010000`) with bogus huge table count & offsets.
    let mut crafted = vec![0u8; 128];
    crafted[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    crafted[4..6].copy_from_slice(&0xFFFFu16.to_be_bytes());
    assert!(TrueTypeFont::from_bytes(crafted).is_none());

    // Empty / tiny buffers.
    assert!(TrueTypeFont::from_bytes(Vec::new()).is_none());
    assert!(TrueTypeFont::from_bytes(b"OTTO\x00\x01".to_vec()).is_none());
}
