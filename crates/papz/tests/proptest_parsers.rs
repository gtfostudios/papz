//! Property-based (`proptest`) parser hardening & R2Z2/Metamong self-differential layout suite.
//! Verifies no-panic, bounded-allocation, round-trip, and incremental-relayout invariants across
//! `papz-dom`, `papz-style`, `papz-layout`, `papz-paint`, `papz-wire`, and `papz-math`.

#![forbid(unsafe_code)]

use papz_dom::{decode_html_entities, ArenaDom};
use papz_layout::probe_image_dimensions;
use papz_math::{lz4_compress_block, lz4_decompress_block};
use papz_paint::TrueTypeFont;
use papz_style::{parse_css_length, MediaContext, StyleSheet};
use papz_wire::hpack;
use papz_wire::security_headers::CspPolicySet;
use papz_wire::{idna_to_ascii, resolve_url, CookieJar, ParsedUrl};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn html5_parser_and_aria_never_panic_on_arbitrary_markup(input in "\\PC{0,256}") {
        let mut dom = ArenaDom::parse_html(&input, 2_000);
        dom.compute_layout(800, 600);
        let _ = dom.build_aria_snapshot_yaml_with_policy(None, None, false, true);
        let _ = decode_html_entities(&input);
    }

    #[test]
    fn css_parser_and_nested_calc_never_panic_or_overflow_stack(
        css in "[a-zA-Z0-9#.:()\\[\\]{};,+*/% -]{0,256}",
        depth in 1usize..40
    ) {
        let _ = StyleSheet::parse_with_media(&css, MediaContext::default());
        let nested = format!("{}10px{}", "calc(".repeat(depth), ")".repeat(depth));
        let _ = parse_css_length(&nested, 1280.0, 900.0, 16.0);
    }

    #[test]
    fn url_cookie_csp_and_idna_never_panic(raw in "\\PC{0,160}") {
        let _ = ParsedUrl::parse_http(&raw);
        let _ = resolve_url("https://example.com/a/b/c.html", &raw);
        let _ = idna_to_ascii(&raw);
        let jar = CookieJar::new();
        let base = ParsedUrl::parse_http("https://app.example.com/path").expect("base");
        jar.ingest_set_cookie(&base, &raw);
        let _ = CspPolicySet::from_headers(&[("Content-Security-Policy".into(), raw)]);
    }

    #[test]
    fn image_header_probe_and_ttf_parser_never_panic_on_random_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        let _ = probe_image_dimensions(&bytes);
        let _ = TrueTypeFont::from_bytes(bytes);
    }

    #[test]
    fn lz4_and_hpack_roundtrip_exact(
        payload in prop::collection::vec(any::<u8>(), 0..4096),
        hdr_name in "[a-z0-9-]{1,24}",
        hdr_val in "[a-zA-Z0-9 _.,;:/=-]{0,64}",
    ) {
        let comp = lz4_compress_block(&payload);
        let decomp = lz4_decompress_block(&comp, payload.len()).expect("lz4 decompress");
        prop_assert_eq!(decomp, payload);

        let mut block = Vec::new();
        let mut dec = hpack::Decoder::new(4096);
        let pairs = [(hdr_name.as_str(), hdr_val.as_str())];
        hpack::encode_request_headers(&mut block, &pairs);
        let decoded = dec.decode_block(&block).expect("hpack decode");
        // Connection-specific headers are intentionally stripped by `encode_request_headers`.
        if !matches!(
            hdr_name.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            prop_assert_eq!(decoded.len(), 1);
            prop_assert_eq!(decoded[0].0.as_slice(), hdr_name.as_bytes());
            prop_assert_eq!(decoded[0].1.as_slice(), hdr_val.as_bytes());
        }
    }

    /// R2Z2 / Metamong self-differential layout check: incremental SpinelessDirtyQueue relayout
    /// after style mutation MUST match clean from-scratch parse + layout bit-for-bit.
    #[test]
    fn r2z2_incremental_relayout_matches_clean_parse(
        cols in 1u8..=4,
        gap in 0u16..=32,
        mutated_h in 20u16..=200,
    ) {
        let base_html = format!(
            r#"<!doctype html><html><head><style>
                .g {{ display: grid; grid-template-columns: repeat({cols}, 1fr); gap: {gap}px; width: 640px; }}
                .c {{ height: 48px; }}
            </style></head><body>
              <div class="g"><div id="a" class="c">A</div><div id="b" class="c">B</div><div id="c" class="c">C</div></div>
            </body></html>"#
        );
        let mut inc_dom = ArenaDom::parse_html(&base_html, 4_000);
        inc_dom.compute_layout(1280, 800);
        let b_id = inc_dom.query_selector("#b").expect("b");
        inc_dom.set_attribute(b_id, "style", &format!("height: {mutated_h}px"));
        inc_dom.compute_layout(1280, 800);

        let clean_html = base_html.replace(
            r#"id="b" class="c""#,
            &format!(r#"id="b" class="c" style="height: {mutated_h}px""#),
        );
        let mut clean_dom = ArenaDom::parse_html(&clean_html, 4_000);
        clean_dom.compute_layout(1280, 800);

        for sel in ["#a", "#b", "#c"] {
            let i1 = inc_dom.query_selector(sel).expect("inc node");
            let i2 = clean_dom.query_selector(sel).expect("clean node");
            prop_assert_eq!(inc_dom.layout_boxes.get(&i1), clean_dom.layout_boxes.get(&i2));
        }
    }
}
