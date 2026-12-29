//! Runtime-dispatched CPU SIMD leaf kernels for `papz` (`AVX2`, `SSSE3`/`SSE2`, `aarch64` `NEON`
//! + `ARMv8.2 DotProd`, and portable SWAR fallback).
//!
//! All 9 upper `papz-*` crates enforce `#![forbid(unsafe_code)]`; hardware intrinsics are
//! strictly quarantined inside this audited zero-dependency leaf crate behind safe slice APIs.

/// Scans `bytes[start..]` for the next `<` (`0x3C`) byte, returning `bytes.len()` if none exists.
#[inline]
#[must_use]
pub fn scan_next_lt(bytes: &[u8], start: usize) -> usize {
    scan_byte(bytes, b'<', start)
}

/// Scans `bytes[start..]` for `needle`, returning `bytes.len()` when absent.
#[inline]
#[must_use]
pub fn scan_byte(bytes: &[u8], needle: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime check verified `avx2` support; bounds checked via slice lengths.
            return unsafe { x86_impl::scan_byte_avx2(bytes, needle, start) };
        }
        // SAFETY: `sse2` is baseline on all `x86_64` targets.
        unsafe { x86_impl::scan_byte_sse2(bytes, needle, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64-unknown-linux-gnu` / Apple Silicon.
        return unsafe { arm_impl::scan_byte_neon(bytes, needle, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_byte_swar(bytes, needle, start)
    }
}

/// Portable 64-bit SWAR single-byte scanner (`0` unsafe).
#[inline]
#[must_use]
pub fn scan_byte_swar(bytes: &[u8], needle: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let broadcast = u64::from(needle) * LO_MAGIC;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk) ^ broadcast;
        let has_zero = (word.wrapping_sub(LO_MAGIC)) & (!word) & HI_MAGIC;
        if has_zero != 0 {
            return i + (has_zero.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] == needle {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Fills an RGBA8 byte slice (`len` multiple of 4) with `rgba`.
#[inline]
pub fn fill_rgba_slice(dst: &mut [u8], rgba: [u8; 4]) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `avx2` verified at runtime; pointer writes stay within `dst`.
            unsafe { x86_impl::fill_rgba_avx2(dst, rgba) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::fill_rgba_sse2(dst, rgba) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::fill_rgba_neon(dst, rgba) };
        return;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        fill_rgba_scalar(dst, rgba);
    }
}

#[inline]
pub fn fill_rgba_scalar(dst: &mut [u8], rgba: [u8; 4]) {
    for px in dst.as_chunks_mut::<4>().0 {
        *px = rgba;
    }
}

/// Applies PNG Filter Type 1 (`Sub`, `bpp = 4`) from `src_row` into `dst_filtered`
/// (`dst_filtered.len() == src_row.len()`).
#[inline]
pub fn png_filter_sub_rgba(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n == 0 {
        return;
    }
    if n <= 4 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `avx2` checked at runtime; `n > 4` and slices bounded to `n`.
            unsafe { x86_impl::png_sub_avx2(&src_row[..n], &mut dst_filtered[..n]) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::png_sub_sse2(&src_row[..n], &mut dst_filtered[..n]) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::png_sub_neon(&src_row[..n], &mut dst_filtered[..n]) };
        return;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        png_filter_sub_rgba_scalar(&src_row[..n], &mut dst_filtered[..n]);
    }
}

#[inline]
pub fn png_filter_sub_rgba_scalar(src_row: &[u8], dst_filtered: &mut [u8]) {
    let n = src_row.len().min(dst_filtered.len());
    if n <= 4 {
        dst_filtered[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    dst_filtered[..4].copy_from_slice(&src_row[..4]);
    for i in 4..n {
        dst_filtered[i] = src_row[i].wrapping_sub(src_row[i - 4]);
    }
}

/// Blends an 8-bit coverage mask row (`mask_row.len() == pixels`) over `dst_rgba` (`pixels * 4` bytes)
/// using straight-alpha `SRC_OVER` compositing.
#[inline]
pub fn blend_alpha_mask_rgba(dst_rgba: &mut [u8], mask_row: &[u8], color: [u8; 4]) {
    let count = mask_row.len().min(dst_rgba.len() / 4);
    let ca = u32::from(color[3]);
    if count == 0 || ca == 0 {
        return;
    }
    let cr = u32::from(color[0]);
    let cg = u32::from(color[1]);
    let cb = u32::from(color[2]);
    let dst_px = dst_rgba.as_chunks_mut::<4>().0;
    for i in 0..count {
        let m = u32::from(mask_row[i]);
        if m == 0 {
            continue;
        }
        let px = &mut dst_px[i];
        if m == 255 && ca == 255 {
            *px = color;
            continue;
        }
        let sa = (m * ca + 127) / 255;
        let inv = 255 - sa;
        px[0] = ((cr * sa + u32::from(px[0]) * inv + 127) / 255) as u8;
        px[1] = ((cg * sa + u32::from(px[1]) * inv + 127) / 255) as u8;
        px[2] = ((cb * sa + u32::from(px[2]) * inv + 127) / 255) as u8;
        px[3] = (sa + (u32::from(px[3]) * inv + 127) / 255).min(255) as u8;
    }
}

/// Accumulates single-pass integer BT.601 luma moments `(sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_rgb_diff)`
/// across a full `8x8` RGBA8 block starting at bit-offset `0` of `a` and `b` with row pitch `stride_bytes`.
///
/// Luma formula: `Y = (77 * R + 150 * G + 29 * B + 128) >> 8` (`0..=255`).
#[inline]
#[must_use]
pub fn ssim_8x8_luma_moments(
    a: &[u8],
    b: &[u8],
    stride_bytes: usize,
) -> (u32, u32, u32, u32, u32, u8) {
    debug_assert!(stride_bytes >= 32);
    let min_needed = 7 * stride_bytes + 32;
    if a.len() < min_needed || b.len() < min_needed {
        return (0, 0, 0, 0, 0, 0);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: `avx2` detected; `a` and `b` verified `>= 7 * stride_bytes + 32`.
            return unsafe { x86_impl::ssim_8x8_avx2(a, b, stride_bytes) };
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: `ssse3` detected (supported on Celeron J4105+); slice bounds verified.
            return unsafe { x86_impl::ssim_8x8_ssse3(a, b, stride_bytes) };
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            // SAFETY: `dotprod` (`UDOT`) verified at runtime (Cortex-A76 / Pi 5); bounds verified.
            return unsafe { arm_impl::ssim_8x8_neon_dotprod(a, b, stride_bytes) };
        }
        // SAFETY: `neon` is baseline on `aarch64`; bounds verified.
        return unsafe { arm_impl::ssim_8x8_neon(a, b, stride_bytes) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    ssim_8x8_luma_moments_scalar(a, b, stride_bytes)
}

/// Bit-exact scalar reference for `ssim_8x8_luma_moments`.
#[must_use]
pub fn ssim_8x8_luma_moments_scalar(
    a: &[u8],
    b: &[u8],
    stride_bytes: usize,
) -> (u32, u32, u32, u32, u32, u8) {
    let mut sum_a = 0u32;
    let mut sum_b = 0u32;
    let mut sum_a2 = 0u32;
    let mut sum_b2 = 0u32;
    let mut sum_ab = 0u32;
    let mut max_diff = 0u8;

    for row in 0..8 {
        let off = row * stride_bytes;
        let ra = &a[off..off + 32];
        let rb = &b[off..off + 32];
        for px in 0..8 {
            let idx = px * 4;
            let ya = (77 * u32::from(ra[idx])
                + 150 * u32::from(ra[idx + 1])
                + 29 * u32::from(ra[idx + 2])
                + 128)
                >> 8;
            let yb = (77 * u32::from(rb[idx])
                + 150 * u32::from(rb[idx + 1])
                + 29 * u32::from(rb[idx + 2])
                + 128)
                >> 8;
            sum_a += ya;
            sum_b += yb;
            sum_a2 += ya * ya;
            sum_b2 += yb * yb;
            sum_ab += ya * yb;
            let dr = ra[idx].abs_diff(rb[idx]);
            let dg = ra[idx + 1].abs_diff(rb[idx + 1]);
            let db = ra[idx + 2].abs_diff(rb[idx + 2]);
            max_diff = max_diff.max(dr).max(dg).max(db);
        }
    }
    (sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_diff)
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    #[target_feature(enable = "avx2")]
    // SAFETY: Caller verified `avx2` runtime CPUID support.
    pub(super) unsafe fn scan_byte_avx2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len`, unaligned load is valid for any byte alignment.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_cmpeq_epi8(chunk, v_needle);
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { scan_byte_sse2(bytes, needle, i) }
    }

    #[target_feature(enable = "sse2")]
    // SAFETY: `sse2` is baseline on all `x86_64` CPUs.
    pub(super) unsafe fn scan_byte_sse2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: `i + 16 <= len`, unaligned 128-bit load is valid.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_cmpeq_epi8(chunk, v_needle);
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    #[target_feature(enable = "avx2")]
    // SAFETY: Caller verified `avx2` runtime CPUID support.
    pub(super) unsafe fn fill_rgba_avx2(dst: &mut [u8], rgba: [u8; 4]) {
        let word = i32::from_ne_bytes(rgba);
        let v = _mm256_set1_epi32(word);
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len`, exclusive mutable slice access.
            unsafe { _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), v) };
            i += 32;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    #[target_feature(enable = "sse2")]
    // SAFETY: `sse2` is baseline on all `x86_64` CPUs.
    pub(super) unsafe fn fill_rgba_sse2(dst: &mut [u8], rgba: [u8; 4]) {
        let word = i32::from_ne_bytes(rgba);
        let v = _mm_set1_epi32(word);
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: `i + 16 <= len`, exclusive mutable slice access.
            unsafe { _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), v) };
            i += 16;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    #[target_feature(enable = "avx2")]
    // SAFETY: Caller verified `avx2` runtime CPUID support and `src.len() == dst.len() > 4`.
    pub(super) unsafe fn png_sub_avx2(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 32 <= len {
            // SAFETY: `i >= 4` and `i + 32 <= len`; unaligned 256-bit reads/writes within slice.
            unsafe {
                let cur = _mm256_loadu_si256(s_ptr.add(i).cast::<__m256i>());
                let prev = _mm256_loadu_si256(s_ptr.add(i - 4).cast::<__m256i>());
                _mm256_storeu_si256(d_ptr.add(i).cast::<__m256i>(), _mm256_sub_epi8(cur, prev));
            }
            i += 32;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    #[target_feature(enable = "sse2")]
    // SAFETY: `sse2` is baseline on `x86_64` and `src.len() == dst.len() > 4`.
    pub(super) unsafe fn png_sub_sse2(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 16 <= len {
            // SAFETY: `i >= 4` and `i + 16 <= len`; unaligned 128-bit reads/writes within slice.
            unsafe {
                let cur = _mm_loadu_si128(s_ptr.add(i).cast::<__m128i>());
                let prev = _mm_loadu_si128(s_ptr.add(i - 4).cast::<__m128i>());
                _mm_storeu_si128(d_ptr.add(i).cast::<__m128i>(), _mm_sub_epi8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    #[target_feature(enable = "avx2")]
    // SAFETY: Caller verified `avx2` support and `a.len(), b.len() >= 7 * stride_bytes + 32`.
    pub(super) unsafe fn ssim_8x8_avx2(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        // Split Green weight 150 = 51 + 99 so `77 + 51 = 128` (`128 * 255 = 32640 <= i16::MAX`),
        // guaranteeing `_mm256_maddubs_epi16` never saturates on any `0..=255` RGB pixel.
        let w1 = _mm256_setr_epi8(
            77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29,
            0, 77, 51, 29, 0, 77, 51, 29, 0,
        );
        let w2 = _mm256_setr_epi8(
            0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0,
            0, 0, 99, 0, 0,
        );
        let ones16 = _mm256_set1_epi16(1);
        let bias128 = _mm256_set1_epi32(128);
        let rgb_mask = _mm256_set1_epi32(0x00FF_FFFF_u32 as i32);

        let mut acc_a = _mm256_setzero_si256();
        let mut acc_b = _mm256_setzero_si256();
        let mut acc_a2 = _mm256_setzero_si256();
        let mut acc_b2 = _mm256_setzero_si256();
        let mut acc_ab = _mm256_setzero_si256();
        let mut v_max_diff = _mm256_setzero_si256();

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller verified `a.len()` and `b.len() >= 7 * stride_bytes + 32`.
            let va = unsafe { _mm256_loadu_si256(pa.add(off).cast::<__m256i>()) };
            // SAFETY: Same bounds invariant as `va`.
            let vb = unsafe { _mm256_loadu_si256(pb.add(off).cast::<__m256i>()) };

            let diff = _mm256_and_si256(
                _mm256_or_si256(_mm256_subs_epu8(va, vb), _mm256_subs_epu8(vb, va)),
                rgb_mask,
            );
            v_max_diff = _mm256_max_epu8(v_max_diff, diff);

            let ya = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                _mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(va, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(va, w2), ones16),
                ),
                bias128,
            ));
            let yb = _mm256_srli_epi32::<8>(_mm256_add_epi32(
                _mm256_add_epi32(
                    _mm256_madd_epi16(_mm256_maddubs_epi16(vb, w1), ones16),
                    _mm256_madd_epi16(_mm256_maddubs_epi16(vb, w2), ones16),
                ),
                bias128,
            ));

            acc_a = _mm256_add_epi32(acc_a, ya);
            acc_b = _mm256_add_epi32(acc_b, yb);
            acc_a2 = _mm256_add_epi32(acc_a2, _mm256_mullo_epi32(ya, ya));
            acc_b2 = _mm256_add_epi32(acc_b2, _mm256_mullo_epi32(yb, yb));
            acc_ab = _mm256_add_epi32(acc_ab, _mm256_mullo_epi32(ya, yb));
        }

        let mut diff_bytes = [0u8; 32];
        // SAFETY: `diff_bytes` is a local 32-byte array.
        unsafe { _mm256_storeu_si256(diff_bytes.as_mut_ptr().cast::<__m256i>(), v_max_diff) };
        let max_d = diff_bytes.into_iter().max().unwrap_or(0);

        (
            // SAFETY: `avx2` enabled in enclosing function.
            unsafe { hsum256_epu32(acc_a) },
            // SAFETY: `avx2` enabled.
            unsafe { hsum256_epu32(acc_b) },
            // SAFETY: `avx2` enabled.
            unsafe { hsum256_epu32(acc_a2) },
            // SAFETY: `avx2` enabled.
            unsafe { hsum256_epu32(acc_b2) },
            // SAFETY: `avx2` enabled.
            unsafe { hsum256_epu32(acc_ab) },
            max_d,
        )
    }

    #[target_feature(enable = "avx2")]
    // SAFETY: Caller verified `avx2` support.
    unsafe fn hsum256_epu32(v: __m256i) -> u32 {
        let mut lanes = [0u32; 8];
        // SAFETY: `lanes` is 32 bytes (`8 * 4`).
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), v) };
        lanes.into_iter().sum()
    }

    #[target_feature(enable = "ssse3")]
    // SAFETY: Caller verified `ssse3` support and `a.len(), b.len() >= 7 * stride_bytes + 32`.
    pub(super) unsafe fn ssim_8x8_ssse3(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w1 = _mm_setr_epi8(77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0, 77, 51, 29, 0);
        let w2 = _mm_setr_epi8(0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0, 0, 99, 0, 0);
        let ones16 = _mm_set1_epi16(1);
        let bias128 = _mm_set1_epi32(128);
        let rgb_mask = _mm_set1_epi32(0x00FF_FFFF_u32 as i32);

        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut sum_a2 = 0u32;
        let mut sum_b2 = 0u32;
        let mut sum_ab = 0u32;
        let mut v_max_diff = _mm_setzero_si128();

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            for half in [0usize, 16usize] {
                let off = row * stride_bytes + half;
                // SAFETY: Caller verified `a.len()` and `b.len() >= 7 * stride_bytes + 32`.
                let va = unsafe { _mm_loadu_si128(pa.add(off).cast::<__m128i>()) };
                // SAFETY: Same bounds invariant as `va`.
                let vb = unsafe { _mm_loadu_si128(pb.add(off).cast::<__m128i>()) };

                let diff = _mm_and_si128(
                    _mm_or_si128(_mm_subs_epu8(va, vb), _mm_subs_epu8(vb, va)),
                    rgb_mask,
                );
                v_max_diff = _mm_max_epu8(v_max_diff, diff);

                let ya = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(_mm_maddubs_epi16(va, w1), ones16),
                        _mm_madd_epi16(_mm_maddubs_epi16(va, w2), ones16),
                    ),
                    bias128,
                ));
                let yb = _mm_srli_epi32::<8>(_mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(_mm_maddubs_epi16(vb, w1), ones16),
                        _mm_madd_epi16(_mm_maddubs_epi16(vb, w2), ones16),
                    ),
                    bias128,
                ));

                let mut la = [0u32; 4];
                let mut lb = [0u32; 4];
                // SAFETY: `la` and `lb` are 16-byte stack arrays.
                unsafe {
                    _mm_storeu_si128(la.as_mut_ptr().cast::<__m128i>(), ya);
                    _mm_storeu_si128(lb.as_mut_ptr().cast::<__m128i>(), yb);
                }
                for k in 0..4 {
                    sum_a += la[k];
                    sum_b += lb[k];
                    sum_a2 += la[k] * la[k];
                    sum_b2 += lb[k] * lb[k];
                    sum_ab += la[k] * lb[k];
                }
            }
        }

        let mut diff_bytes = [0u8; 16];
        // SAFETY: `diff_bytes` is 16 bytes.
        unsafe { _mm_storeu_si128(diff_bytes.as_mut_ptr().cast::<__m128i>(), v_max_diff) };
        let max_d = diff_bytes.into_iter().max().unwrap_or(0);
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_d)
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    #[target_feature(enable = "neon")]
    // SAFETY: `neon` is baseline on `aarch64`.
    pub(super) unsafe fn scan_byte_neon(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = vdupq_n_u8(needle);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: `i + 16 <= len`, unaligned NEON load is valid.
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vceqq_u8(chunk, v_needle);
            // Narrow 16x8 mask to 8x8 nibbles -> 64-bit word (`4` bits per byte lane).
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            if mask != 0 {
                return i + (mask.trailing_zeros() >> 2) as usize;
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    #[target_feature(enable = "neon")]
    // SAFETY: `neon` is baseline on `aarch64`.
    pub(super) unsafe fn fill_rgba_neon(dst: &mut [u8], rgba: [u8; 4]) {
        let word = u32::from_ne_bytes(rgba);
        let v = vreinterpretq_u8_u32(vdupq_n_u32(word));
        let ptr = dst.as_mut_ptr();
        let len = dst.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: `i + 16 <= len`, exclusive mutable slice access.
            unsafe { vst1q_u8(ptr.add(i), v) };
            i += 16;
        }
        super::fill_rgba_scalar(&mut dst[i..], rgba);
    }

    #[target_feature(enable = "neon")]
    // SAFETY: `neon` is baseline on `aarch64` and `src.len() == dst.len() > 4`.
    pub(super) unsafe fn png_sub_neon(src: &[u8], dst: &mut [u8]) {
        dst[..4].copy_from_slice(&src[..4]);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        let len = src.len();
        let mut i = 4usize;
        while i + 16 <= len {
            // SAFETY: `i >= 4` and `i + 16 <= len`.
            unsafe {
                let cur = vld1q_u8(s_ptr.add(i));
                let prev = vld1q_u8(s_ptr.add(i - 4));
                vst1q_u8(d_ptr.add(i), vsubq_u8(cur, prev));
            }
            i += 16;
        }
        while i < len {
            dst[i] = src[i].wrapping_sub(src[i - 4]);
            i += 1;
        }
    }

    #[target_feature(enable = "neon,dotprod")]
    // SAFETY: Caller verified `dotprod` (`UDOT`) via HWCAP and `a, b >= 7 * stride_bytes + 32`.
    pub(super) unsafe fn ssim_8x8_neon_dotprod(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w_r = vdup_n_u8(77);
        let w_g = vdup_n_u8(150);
        let w_b = vdup_n_u8(29);
        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut acc_a2 = vdup_n_u32(0);
        let mut acc_b2 = vdup_n_u32(0);
        let mut acc_ab = vdup_n_u32(0);
        let mut max_rgb = vdup_n_u8(0);

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller verified `a.len()` and `b.len() >= 7 * stride_bytes + 32`.
            let ca = unsafe { vld4_u8(pa.add(off)) };
            // SAFETY: Same bounds invariant as `ca`.
            let cb = unsafe { vld4_u8(pb.add(off)) };

            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.0, cb.0));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.1, cb.1));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.2, cb.2));

            let ya16 = vmlal_u8(vmlal_u8(vmull_u8(ca.0, w_r), ca.1, w_g), ca.2, w_b);
            let yb16 = vmlal_u8(vmlal_u8(vmull_u8(cb.0, w_r), cb.1, w_g), cb.2, w_b);
            let ya = vrshrn_n_u16::<8>(ya16);
            let yb = vrshrn_n_u16::<8>(yb16);

            sum_a += u32::from(vaddlv_u8(ya));
            sum_b += u32::from(vaddlv_u8(yb));
            acc_a2 = vdot_u32(acc_a2, ya, ya);
            acc_b2 = vdot_u32(acc_b2, yb, yb);
            acc_ab = vdot_u32(acc_ab, ya, yb);
        }

        let sum_a2 = vget_lane_u32::<0>(acc_a2) + vget_lane_u32::<1>(acc_a2);
        let sum_b2 = vget_lane_u32::<0>(acc_b2) + vget_lane_u32::<1>(acc_b2);
        let sum_ab = vget_lane_u32::<0>(acc_ab) + vget_lane_u32::<1>(acc_ab);
        let max_d = vmaxv_u8(max_rgb);
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, max_d)
    }

    #[target_feature(enable = "neon")]
    // SAFETY: `neon` is baseline on `aarch64` and `a, b >= 7 * stride_bytes + 32`.
    pub(super) unsafe fn ssim_8x8_neon(
        a: &[u8],
        b: &[u8],
        stride_bytes: usize,
    ) -> (u32, u32, u32, u32, u32, u8) {
        let w_r = vdup_n_u8(77);
        let w_g = vdup_n_u8(150);
        let w_b = vdup_n_u8(29);
        let mut sum_a = 0u32;
        let mut sum_b = 0u32;
        let mut sum_a2 = 0u32;
        let mut sum_b2 = 0u32;
        let mut sum_ab = 0u32;
        let mut max_rgb = vdup_n_u8(0);

        let pa = a.as_ptr();
        let pb = b.as_ptr();
        for row in 0..8 {
            let off = row * stride_bytes;
            // SAFETY: Caller verified `a.len()` and `b.len() >= 7 * stride_bytes + 32`.
            let ca = unsafe { vld4_u8(pa.add(off)) };
            // SAFETY: Same bounds invariant as `ca`.
            let cb = unsafe { vld4_u8(pb.add(off)) };

            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.0, cb.0));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.1, cb.1));
            max_rgb = vmax_u8(max_rgb, vabd_u8(ca.2, cb.2));

            let ya = vrshrn_n_u16::<8>(vmlal_u8(
                vmlal_u8(vmull_u8(ca.0, w_r), ca.1, w_g),
                ca.2,
                w_b,
            ));
            let yb = vrshrn_n_u16::<8>(vmlal_u8(
                vmlal_u8(vmull_u8(cb.0, w_r), cb.1, w_g),
                cb.2,
                w_b,
            ));

            sum_a += u32::from(vaddlv_u8(ya));
            sum_b += u32::from(vaddlv_u8(yb));
            sum_a2 += vaddlvq_u16(vmull_u8(ya, ya));
            sum_b2 += vaddlvq_u16(vmull_u8(yb, yb));
            sum_ab += vaddlvq_u16(vmull_u8(ya, yb));
        }
        (sum_a, sum_b, sum_a2, sum_b2, sum_ab, vmaxv_u8(max_rgb))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_byte_scanner_matches_swar_across_alignments() {
        let mut buf = vec![b'x'; 211];
        for &pos in &[0usize, 1, 7, 15, 16, 31, 32, 63, 64, 129, 210] {
            buf.fill(b'x');
            buf[pos] = b'<';
            for start in 0..=pos {
                assert_eq!(scan_next_lt(&buf, start), pos);
                assert_eq!(scan_byte_swar(&buf, b'<', start), pos);
            }
            assert_eq!(scan_next_lt(&buf, pos + 1), buf.len());
        }
    }

    #[test]
    fn simd_png_sub_and_rgba_fill_match_scalar() {
        let mut row = vec![0u8; 140];
        fill_rgba_slice(&mut row, [12, 99, 201, 255]);
        for px in row.as_chunks::<4>().0 {
            assert_eq!(*px, [12, 99, 201, 255]);
        }

        for (i, b) in row.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xFF) as u8;
        }
        let mut out_simd = vec![0u8; row.len()];
        let mut out_scalar = vec![0u8; row.len()];
        png_filter_sub_rgba(&row, &mut out_simd);
        png_filter_sub_rgba_scalar(&row, &mut out_scalar);
        assert_eq!(out_simd, out_scalar);
    }

    #[test]
    fn simd_ssim_8x8_moments_are_bit_exact_with_scalar() {
        let stride = 40;
        let mut a = vec![0u8; 8 * stride];
        let mut b = vec![0u8; 8 * stride];
        for i in 0..a.len() {
            a[i] = ((i * 73 + 19) & 0xFF) as u8;
            b[i] = ((i * 71 + 41) & 0xFF) as u8;
        }
        // Set different alpha channel values to verify RGB-only max_diff masking.
        for px in (3..a.len()).step_by(4) {
            a[px] = 255;
            b[px] = 0;
        }
        let simd = ssim_8x8_luma_moments(&a, &b, stride);
        let scalar = ssim_8x8_luma_moments_scalar(&a, &b, stride);
        assert_eq!(simd, scalar);
    }
}
