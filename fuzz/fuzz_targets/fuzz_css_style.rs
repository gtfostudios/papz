#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_style::{eval_media_query, parse_css_color, parse_css_length, MediaContext, StyleSheet};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let ctx = MediaContext::default();
        let _ = StyleSheet::parse_with_media(s, ctx);
        let _ = eval_media_query(s, ctx);
        let _ = parse_css_length(s, 1280.0, 900.0, 16.0);
        let _ = parse_css_color(s);
    }
});
