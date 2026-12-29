#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_wire::{decode_body_bounded, sniff_mime_type};

fuzz_target!(|data: &[u8]| {
    let _ = sniff_mime_type(data, "", false);
    let _ = sniff_mime_type(data, "application/octet-stream", true);
    let _ = decode_body_bounded(data, "gzip", None, 64 * 1024);
    let _ = decode_body_bounded(data, "br", None, 64 * 1024);
    let _ = decode_body_bounded(data, "zstd", None, 64 * 1024);
});
