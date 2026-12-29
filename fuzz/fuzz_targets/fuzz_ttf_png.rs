#![no_main]
use libfuzzer_sys::fuzz_target;
use papz_layout::probe_image_dimensions;
use papz_paint::TrueTypeFont;

fuzz_target!(|data: &[u8]| {
    let _ = probe_image_dimensions(data);
    let _ = TrueTypeFont::from_bytes(data.to_vec());
});
