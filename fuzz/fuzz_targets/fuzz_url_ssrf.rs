#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_net::{is_blocked_internal_host, is_private_or_reserved_ip};
use papz_wire::{idna_to_ascii, resolve_url, ParsedUrl};
use std::net::IpAddr;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = ParsedUrl::parse_http(s);
        let _ = resolve_url("https://example.com/a/b/c", s);
        let _ = idna_to_ascii(s);
        let _ = is_blocked_internal_host(s);
        if let Ok(ip) = s.parse::<IpAddr>() {
            let _ = is_private_or_reserved_ip(ip);
        }
    }
});
