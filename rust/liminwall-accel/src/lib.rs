//! Liminwall zero-dependency Rust SIMD accelerator (`liminwall-accel`).
//!
//! Exposes a strict, bounds-checked C ABI (`include/liminwall_accel.h`) consumed by
//! Go's opt-in `//go:build rustaccel` bindings while keeping default `CGO_ENABLED=0`
//! builds 100% pure Go.

pub mod guard;
pub mod intercept;
pub mod webfetch;

use std::{ptr, slice};

#[no_mangle]
pub extern "C" fn liminwall_accel_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn liminwall_accel_has_avx2() -> u8 {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::is_x86_feature_detected!("avx2") {
            return 1;
        }
    }
    0
}

/// # Safety
///
/// `data` must be null or point to `len` readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn liminwall_guard_is_blocked(data: *const u8, len: usize) -> u8 {
    if len == 0 || data.is_null() {
        return 0;
    }
    // SAFETY: Caller passes valid pointer + byte length for the duration of the call.
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    if guard::is_blocked(bytes) { 1 } else { 0 }
}

/// # Safety
///
/// `src` must be null or point to `len` readable bytes, `dst` must be null or point to
/// `len` writable bytes, and the two buffers must not overlap.
#[no_mangle]
pub unsafe extern "C" fn liminwall_ascii_fold_upper(src: *const u8, len: usize, dst: *mut u8) -> u8 {
    if len == 0 {
        return 1;
    }
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let s = unsafe { slice::from_raw_parts(src, len) };
    let d = unsafe { slice::from_raw_parts_mut(dst, len) };
    if intercept::ascii_fold_upper(s, d) { 1 } else { 0 }
}

/// # Safety
///
/// Non-null pointers must be valid for the duration of the call: `hay` for `hay_len` bytes,
/// `offsets` and `lens` for `count` values each, and `needles_buf` for every
/// `offsets[i] + lens[i]` bytes.
#[no_mangle]
pub unsafe extern "C" fn liminwall_contains_any_literal(
    hay: *const u8,
    hay_len: usize,
    needles_buf: *const u8,
    offsets: *const u32,
    lens: *const u32,
    count: usize,
) -> u8 {
    if count == 0 {
        return 0;
    }
    if hay.is_null() || needles_buf.is_null() || offsets.is_null() || lens.is_null() {
        // Fail closed on invalid pointers so caller never skips a deny rule.
        return 1;
    }
    let h = unsafe { slice::from_raw_parts(hay, hay_len) };
    let offs = unsafe { slice::from_raw_parts(offsets, count) };
    let lns = unsafe { slice::from_raw_parts(lens, count) };
    let mut max_end = 0usize;
    for i in 0..count {
        match (offs[i] as usize).checked_add(lns[i] as usize) {
            Some(e) => {
                if e > max_end {
                    max_end = e;
                }
            }
            None => return 1,
        }
    }
    let buf = unsafe { slice::from_raw_parts(needles_buf, max_end) };
    if intercept::contains_any_packed(h, buf, offs, lns) { 1 } else { 0 }
}

/// # Safety
///
/// Non-null pointers must be valid for the duration of the call: `hay` for `hay_len` bytes,
/// `trans` for `num_states * stride` values, `char_class` for 256 bytes, `accept_head` for
/// `num_states` values, `accept_next` and `accept_pat` for `accept_len` values each,
/// `patterns` for `num_patterns` descriptors, and `out_words` for `num_words` writable
/// values that overlap none of the inputs.
#[no_mangle]
pub unsafe extern "C" fn liminwall_intercept_eval_ac(
    hay: *const u8,
    hay_len: usize,
    is_ascii: u8,
    trans: *const u16,
    num_states: usize,
    stride: usize,
    char_class: *const u8,
    accept_head: *const i32,
    accept_next: *const i32,
    accept_len: usize,
    accept_pat: *const i32,
    patterns: *const intercept::ACPatternDesc,
    num_patterns: usize,
    out_words: *mut u64,
    num_words: usize,
) {
    if hay_len == 0 || num_states == 0 || stride == 0 || num_patterns == 0 || num_words == 0 {
        return;
    }
    if out_words.is_null() {
        return;
    }
    let words = unsafe { slice::from_raw_parts_mut(out_words, num_words) };
    if hay.is_null() || trans.is_null() || char_class.is_null() || accept_head.is_null() || patterns.is_null() {
        // Fail closed: mark all rule words set if ABI pointers are null.
        for w in words.iter_mut() {
            *w = u64::MAX;
        }
        return;
    }
    let trans_len = match num_states.checked_mul(stride) {
        Some(v) => v,
        None => {
            for w in words.iter_mut() {
                *w = u64::MAX;
            }
            return;
        }
    };
    let h = unsafe { slice::from_raw_parts(hay, hay_len) };
    let tr = unsafe { slice::from_raw_parts(trans, trans_len) };
    let cc_slice = unsafe { slice::from_raw_parts(char_class, 256) };
    let mut cc = [0u8; 256];
    cc.copy_from_slice(cc_slice);
    let ah = unsafe { slice::from_raw_parts(accept_head, num_states) };
    let (an, ap) = if accept_len == 0 || accept_next.is_null() || accept_pat.is_null() {
        (&[][..], &[][..])
    } else {
        unsafe {
            (
                slice::from_raw_parts(accept_next, accept_len),
                slice::from_raw_parts(accept_pat, accept_len),
            )
        }
    };
    let pats = unsafe { slice::from_raw_parts(patterns, num_patterns) };
    intercept::eval_ac_batch(h, is_ascii != 0, tr, stride, &cc, ah, an, ap, pats, words);
}

/// # Safety
///
/// Non-null pointers must be valid for the duration of the call: `src` for `src_len`
/// readable bytes, and `out_starts` and `out_lens` for `max_matches` writable values each,
/// without overlapping.
#[no_mangle]
pub unsafe extern "C" fn liminwall_webfetch_scan_endpoints(
    src: *const u8,
    src_len: usize,
    max_matches: usize,
    out_starts: *mut u32,
    out_lens: *mut u32,
) -> usize {
    if src_len == 0 || max_matches == 0 || src.is_null() || out_starts.is_null() || out_lens.is_null() {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts(src, src_len) };
    let mut matches = Vec::with_capacity(max_matches.min(64));
    webfetch::scan_endpoints(bytes, max_matches, &mut matches);
    let starts = unsafe { slice::from_raw_parts_mut(out_starts, max_matches) };
    let lens = unsafe { slice::from_raw_parts_mut(out_lens, max_matches) };
    let n = matches.len().min(max_matches);
    for i in 0..n {
        starts[i] = matches[i].0;
        lens[i] = matches[i].1;
    }
    n
}

/// # Safety
///
/// `src` must be null or point to `src_len` readable bytes, and each `out_*` pointer must
/// be null or valid for writes. Release each returned buffer exactly once with
/// [`liminwall_accel_free`], passing the length returned with it.
#[no_mangle]
pub unsafe extern "C" fn liminwall_webfetch_parse_fast(
    src: *const u8,
    src_len: usize,
    extract_recon: u8,
    out_md_ptr: *mut *mut u8,
    out_md_len: *mut usize,
    out_recon_ptr: *mut *mut u8,
    out_recon_len: *mut usize,
) -> u8 {
    if out_md_ptr.is_null() || out_md_len.is_null() || out_recon_ptr.is_null() || out_recon_len.is_null() {
        return 0;
    }
    let bytes = if src_len == 0 || src.is_null() {
        &[]
    } else {
        unsafe { slice::from_raw_parts(src, src_len) }
    };
    let (md, recon) = match webfetch::try_parse_html_streaming(bytes, extract_recon != 0) {
        Some(pair) => pair,
        None => return 0,
    };
    let mut md_box = md.into_boxed_slice();
    let mut recon_box = recon.into_boxed_slice();
    unsafe {
        *out_md_len = md_box.len();
        *out_md_ptr = md_box.as_mut_ptr();
        *out_recon_len = recon_box.len();
        *out_recon_ptr = recon_box.as_mut_ptr();
    }
    std::mem::forget(md_box);
    std::mem::forget(recon_box);
    1
}

/// # Safety
///
/// `ptr` and `len` must be a buffer and length returned by
/// [`liminwall_webfetch_parse_fast`] that has not been freed yet. A null `ptr` or a zero
/// `len` is a no-op.
#[no_mangle]
pub unsafe extern "C" fn liminwall_accel_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let _ = Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len));
    }
}
