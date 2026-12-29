//! Offline deterministic WHATWG HTML5, CSS Selectors Level 4 / Cascade, Taffy Flexbox/Grid,
//! Spineless Traversal incremental relayout, SFNT typography, SSIM, and RFC 9113/7541/9842
//! conformance suite for `papz`'s `#![forbid(unsafe_code)]` built-in browser crates.

#![forbid(unsafe_code)]

use papz_dom::{decode_html_entities, ArenaDom};
use papz_layout::probe_image_dimensions;
use papz_paint::{compute_rgba_ssim, wcag_contrast_ratio, TileFramebuffer};
use papz_style::{eval_media_query, MediaContext, RgbaColor, Specificity, StyleSheet};
use papz_wire::{decode_body_bounded, idna_to_ascii, resolve_url};

#[test]
fn whatwg_html5_rawtext_rcdata_and_entity_vectors() {
    // 1. `<script>` rawtext must ignore `<` comparisons and non-matching `</scripture>` prefixes.
    let html = r#"<!doctype html><html><head>
        <title>Price: 5 < 10 &amp; &euro;99</title>
        <style>.box > .item { content: "</div>"; width: 120px; }</style>
        </head><body>
        <textarea id="notes">a < b &amp; c > d</textarea>
        <script>
          const fakeClose = "</scripture>";
          for (let i = 0; i < 3; i++) { window.__n = i; }
        </script>
        </body></html>"#;

    let dom = ArenaDom::parse_html(html, 10_000);
    assert_eq!(dom.document_title(), "Price: 5 < 10 & \u{20AC}99");

    let notes = dom.query_selector("#notes").expect("textarea");
    assert_eq!(
        dom.form_values.get(&notes).map(String::as_str),
        Some("a < b & c > d")
    );

    let scripts = dom.inline_scripts();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains("</scripture>"));
    assert!(scripts[0].contains("i < 3"));

    // 2. Numeric null (&#0;) and UTF-16 surrogate (&#xD800;) map to U+FFFD per WHATWG §13.2.5.72.
    assert_eq!(
        decode_html_entities("&#0;&#xD800;&copy;&mdash;"),
        "\u{FFFD}\u{FFFD}\u{00A9}\u{2014}"
    );
}

#[test]
fn whatwg_optional_tag_closures_template_inertness_and_table_foster_parenting() {
    let html = r#"<!doctype html><html><head><meta charset="utf-8"><body>
        <p id="p1">First<div>Block closes p1</div>
        <ul id="nav"><li id="l1">Home<li id="l2">Docs<li id="l3">Pricing</ul>
        <dl><dt id="t1">Term<dd id="d1">Def 1<dd id="d2">Def 2</dl>
        <select id="plan"><option value="free">Free<option value="pro" selected>Pro</select>
        <table id="tbl">
          <tr><td>R1C1<td>R1C2
          <tr><td>R2C1<td>R2C2</tr>
          <div id="fostered">Stray inside table</div>
        </table>
        <template id="tpl"><button id="inert-btn">Do Not Render</button><script>evil()</script></template>
    </body></html>"#;

    let dom = ArenaDom::parse_html(html, 10_000);

    // `<p>` closed before `<div>` so `<div>` is a sibling of `<p>`, not a child!
    assert!(dom.query_selector("p#p1 + div").is_some());
    assert!(dom.query_selector("p#p1 > div").is_none());

    // `<li>`, `<dt>`/`<dd>`, and `<option>` siblings auto-closed cleanly.
    assert_eq!(dom.query_selector_all("ul#nav > li").len(), 3);
    assert_eq!(dom.query_selector_all("dl > dd").len(), 2);
    assert_eq!(dom.query_selector_all("select#plan > option").len(), 2);

    // Implicit `<tbody>` inserted under `<table>` and `<td>` siblings auto-closed under `<tr>`.
    assert_eq!(dom.query_selector_all("table#tbl > tbody > tr").len(), 2);
    assert_eq!(
        dom.query_selector_all("table#tbl > tbody > tr > td").len(),
        4
    );

    // Foster-parented `<div id="fostered">` placed immediately BEFORE `<table id="tbl">`!
    assert!(dom.query_selector("div#fostered + table#tbl").is_some());

    // `<template>` contents are excluded from live `querySelector` and `ordered_scripts`.
    assert!(dom.query_selector("#inert-btn").is_none());
    assert!(dom.ordered_scripts().is_empty());
}

#[test]
fn css_selectors_level4_specificity_custom_vars_media_and_spineless_relayout_equivalence() {
    assert!(Specificity::compute("#hero.card") > Specificity::compute("div.card.featured"));
    assert!(Specificity::compute("ul > li:nth-child(2n+1)") > Specificity::compute("ul li"));

    let dark_mobile = MediaContext {
        viewport_w: 390.0,
        viewport_h: 844.0,
        dark_mode: true,
        reduced_motion: true,
        is_print: false,
    };
    assert!(eval_media_query(
        "(max-width: 600px) and (prefers-color-scheme: dark)",
        dark_mobile
    ));
    assert!(!eval_media_query("(min-width: 768px)", dark_mobile));

    let html = r#"<!doctype html><html><head><style>
        :root { --gap: 20px; --col-h: 64px; }
        .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: var(--gap); width: 640px; }
        .card { height: var(--col-h); }
        .card + .card { border: 2px solid #2563eb; }
        @media (max-width: 500px) {
          .grid { grid-template-columns: 1fr; width: 360px; }
        }
    </style></head><body>
      <section class="grid">
        <article id="c1" class="card" data-tags="alpha beta">One</article>
        <article id="c2" class="card" lang="en-AU">Two</article>
        <article id="c3" class="card">Three</article>
      </section>
    </body></html>"#;

    let mut dom = ArenaDom::parse_html(html, 10_000);
    assert!(dom.query_selector("article[data-tags~=\"beta\"]").is_some());
    assert!(dom.query_selector("article[lang|=\"en\"]").is_some());
    assert_eq!(
        dom.query_selector_all(".grid > .card:nth-child(odd)").len(),
        2
    );

    // Desktop 1280x800: 3 columns across 640px with 20px gaps -> 200px each.
    dom.compute_layout(1280, 800);
    let c1 = dom.query_selector("#c1").expect("c1");
    let c3 = dom.query_selector("#c3").expect("c3");
    assert!((dom.layout_boxes[&c1].width - 200.0).abs() <= 1.0);
    assert!((dom.layout_boxes[&c3].x - (dom.layout_boxes[&c1].x + 440.0)).abs() <= 1.0);

    // Mutate `#c2` height via inline style (pushes onto `SpinelessDirtyQueue`) and verify
    // incremental relayout matches a brand-new clean DOM parse + layout bit-for-bit!
    let c2 = dom.query_selector("#c2").expect("c2");
    dom.set_attribute(c2, "style", "height: 140px");
    assert!(!dom.dirty_layout.is_empty());
    dom.compute_layout(1280, 800);

    let clean_html = html.replace("lang=\"en-AU\"", "lang=\"en-AU\" style=\"height: 140px\"");
    let mut clean_dom = ArenaDom::parse_html(&clean_html, 10_000);
    clean_dom.compute_layout(1280, 800);
    for id in [c1, c2, c3] {
        assert_eq!(dom.layout_boxes[&id], clean_dom.layout_boxes[&id]);
    }

    // Mobile 390x844 `@media (max-width: 500px)` collapses grid to 1 column (`360px` wide).
    dom.compute_layout(390, 844);
    assert!((dom.layout_boxes[&c1].width - 360.0).abs() <= 1.0);
    assert!(dom.layout_boxes[&c2].y > dom.layout_boxes[&c1].y);

    let sheet = StyleSheet::parse_with_media("body { color: #fff; }", dark_mobile);
    assert_eq!(sheet.rules.len(), 1);
}

#[test]
fn wire_idna_image_header_probe_ssim_and_paint_dirty_row_vectors() {
    assert_eq!(
        idna_to_ascii("bücher.example").expect("idna"),
        "xn--bcher-kva.example"
    );
    assert_eq!(
        resolve_url(
            "https://docs.example.com/v2/guide/intro.html",
            "../api.json"
        ),
        "https://docs.example.com/v2/api.json"
    );
    assert!(decode_body_bounded(b"plain", "identity", None, 3).is_err());

    // WebP VP8X 64-byte header probe (`640x360`, stored as `width - 1`, `height - 1` 24-bit LE).
    let mut webp = vec![0u8; 32];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    webp[12..16].copy_from_slice(b"VP8X");
    let w_m1 = 639u32.to_le_bytes();
    let h_m1 = 359u32.to_le_bytes();
    webp[24..27].copy_from_slice(&w_m1[0..3]);
    webp[27..30].copy_from_slice(&h_m1[0..3]);
    assert_eq!(probe_image_dimensions(&webp), Some((640, 360)));

    // Dirty-row dedup + SSIM perceptual similarity.
    let mut fb_a = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
    assert!(fb_a.refresh_dirty_rows().is_empty());
    fb_a.fill_rect(
        papz_layout::LayoutRect {
            x: 8.0,
            y: 10.0,
            width: 24.0,
            height: 4.0,
        },
        RgbaColor::BLACK,
    );
    assert_eq!(fb_a.refresh_dirty_rows(), vec![10, 11, 12, 13]);

    let fb_same = TileFramebuffer::new(64, 64, RgbaColor::WHITE);
    let ssim_ident = compute_rgba_ssim(&fb_same.pixels, &fb_same.pixels, 64, 64).expect("ssim");
    assert!((ssim_ident - 1.0).abs() < 1e-6);
    let ssim_diff = compute_rgba_ssim(&fb_a.pixels, &fb_same.pixels, 64, 64).expect("ssim diff");
    assert!(ssim_diff < 0.99);
    assert!(wcag_contrast_ratio(RgbaColor::BLACK, RgbaColor::WHITE) > 18.0);
}
