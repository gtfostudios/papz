#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_dom::{decode_html_entities, ArenaDom};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let mut dom = ArenaDom::parse_html(s, 4_000);
        dom.compute_layout(800, 600);
        let _ = dom.build_aria_snapshot_yaml_with_policy(None, None, false, true);
        let _ = decode_html_entities(s);
    }
});
