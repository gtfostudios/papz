#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_wire::hpack;
use papz_wire::security_headers::{CspPolicySet, ReferrerPolicy};
use papz_wire::{CookieJar, ParsedUrl};

fuzz_target!(|data: &[u8]| {
    let mut dec = hpack::Decoder::new(4096);
    let _ = dec.decode_block(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let jar = CookieJar::new();
        let base = ParsedUrl::parse_http("https://app.example.com/path").expect("base");
        jar.ingest_set_cookie(&base, s);
        let _ = CspPolicySet::from_headers(&[("Content-Security-Policy".into(), s.to_string())]);
        let _ = ReferrerPolicy::parse(s);
    }
});
