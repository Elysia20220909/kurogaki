//! AVX2/SSE2 vectorized ASCII case-folding and multi-literal substring prefilter
//! for `internal/containment/intercept`.

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn ascii_fold_upper_avx2(src: &[u8], dst: &mut [u8]) -> bool {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let len = src.len();
    let sptr = src.as_ptr();
    let dptr = dst.as_mut_ptr();
    let mut i = 0usize;

    // Signed byte trick: for unsigned x in 0..127:
    //   'a' <= x <= 'z'  <=>  x > ('a' - 1) && x < ('z' + 1)
    let v_lo = _mm256_set1_epi8((b'a' - 1) as i8);
    let v_hi = _mm256_set1_epi8((b'z' + 1) as i8);
    let v_diff = _mm256_set1_epi8(0x20);

    while i + 32 <= len {
        let v = _mm256_loadu_si256(sptr.add(i) as *const __m256i);
        // Any non-ASCII byte has high bit set -> movemask != 0.
        if _mm256_movemask_epi8(v) != 0 {
            return false;
        }
        let ge_a = _mm256_cmpgt_epi8(v, v_lo);
        let le_z = _mm256_cmpgt_epi8(v_hi, v);
        let is_lower = _mm256_and_si256(ge_a, le_z);
        let folded = _mm256_sub_epi8(v, _mm256_and_si256(is_lower, v_diff));
        _mm256_storeu_si256(dptr.add(i) as *mut __m256i, folded);
        i += 32;
    }

    while i < len {
        let mut c = src[i];
        if c >= 0x80 {
            return false;
        }
        if c.is_ascii_lowercase() {
            c -= 0x20;
        }
        dst[i] = c;
        i += 1;
    }
    true
}

/// Folds pure ASCII `src` into uppercase inside `dst` (must have `dst.len() >= src.len()`).
/// Returns `true` if `src` was pure ASCII, or `false` if any byte `>= 0x80` was encountered
/// (so caller falls back to full Unicode simple case-folding).
#[inline]
pub fn ascii_fold_upper(src: &[u8], dst: &mut [u8]) -> bool {
    if dst.len() < src.len() {
        return false;
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if src.len() >= 32 && std::is_x86_feature_detected!("avx2") {
            return unsafe { ascii_fold_upper_avx2(src, dst) };
        }
    }
    for (i, &b) in src.iter().enumerate() {
        if b >= 0x80 {
            return false;
        }
        dst[i] = if b.is_ascii_lowercase() { b - 0x20 } else { b };
    }
    true
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn contains_literal_avx2(hay: &[u8], needle: &[u8]) -> bool {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let nlen = needle.len();
    if nlen == 0 {
        return true;
    }
    if nlen > hay.len() {
        return false;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let v_first = _mm256_set1_epi8(first as i8);
    let v_last = _mm256_set1_epi8(last as i8);

    let hptr = hay.as_ptr();
    let max_start = hay.len() - nlen;
    let mut i = 0usize;

    while i + 32 <= max_start + 1 {
        let vf = _mm256_loadu_si256(hptr.add(i) as *const __m256i);
        let vl = _mm256_loadu_si256(hptr.add(i + nlen - 1) as *const __m256i);
        let eq = _mm256_and_si256(
            _mm256_cmpeq_epi8(vf, v_first),
            _mm256_cmpeq_epi8(vl, v_last),
        );
        let mut mask = _mm256_movemask_epi8(eq) as u32;
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let pos = i + bit;
            if nlen <= 2 || hay[pos + 1..pos + nlen - 1] == needle[1..nlen - 1] {
                return true;
            }
            mask &= mask - 1;
        }
        i += 32;
    }

    while i <= max_start {
        if hay[i] == first
            && hay[i + nlen - 1] == last
            && (nlen <= 2 || hay[i + 1..i + nlen - 1] == needle[1..nlen - 1])
        {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
pub fn contains_literal(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if hay.len() >= 32 + needle.len() && std::is_x86_feature_detected!("avx2") {
            return unsafe { contains_literal_avx2(hay, needle) };
        }
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

pub fn contains_any_packed(hay: &[u8], buf: &[u8], offsets: &[u32], lens: &[u32]) -> bool {
    let count = offsets.len().min(lens.len());
    for i in 0..count {
        let off = offsets[i] as usize;
        let len = lens[i] as usize;
        if off.checked_add(len).is_none_or(|end| end > buf.len()) {
            // Fail closed (report possible match) on malformed descriptor
            return true;
        }
        if contains_literal(hay, &buf[off..off + len]) {
            return true;
        }
    }
    false
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ACPatternDesc {
    pub rule_bit: u64,
    pub follow_lo: u64,
    pub follow_hi: u64,
    pub rule_word: u32,
    pub lit_len: u32,
    pub flags: u32,
    pub reserved: u32,
}

const AC_FLAG_WORD_LEFT: u32 = 1 << 0;
const AC_FLAG_WORD_RIGHT: u32 = 1 << 1;
const AC_FLAG_HAS_FOLLOW: u32 = 1 << 2;
const AC_FLAG_FOLLOW_EOF: u32 = 1 << 3;

#[inline(always)]
fn is_ascii_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

// The arguments are the flattened automaton tables, one per pointer the C ABI passes.
#[allow(clippy::too_many_arguments)]
pub fn eval_ac_batch(
    hay: &[u8],
    is_ascii: bool,
    trans: &[u16],
    stride: usize,
    char_class: &[u8; 256],
    accept_head: &[i32],
    accept_next: &[i32],
    accept_pat: &[i32],
    patterns: &[ACPatternDesc],
    out_words: &mut [u64],
) {
    let n = hay.len();
    if n == 0 || patterns.is_empty() || stride == 0 {
        return;
    }
    let mut st: usize = 0;
    for (i, &b) in hay.iter().enumerate() {
        let cls = char_class[b as usize] as usize;
        st = trans.get(st * stride + cls).copied().unwrap_or(0) as usize;
        let mut ah = accept_head.get(st).copied().unwrap_or(-1);
        while ah >= 0 {
            let idx = ah as usize;
            if idx >= accept_pat.len() || idx >= accept_next.len() {
                break;
            }
            let pat_idx = accept_pat[idx] as usize;
            ah = accept_next[idx];
            if pat_idx >= patterns.len() {
                continue;
            }
            let p = patterns[pat_idx];
            let rw = p.rule_word as usize;
            if rw >= out_words.len() || (out_words[rw] & p.rule_bit) != 0 {
                continue;
            }
            if !is_ascii || p.flags == 0 {
                out_words[rw] |= p.rule_bit;
                continue;
            }
            let lit_len = p.lit_len as usize;
            if i + 1 < lit_len {
                continue;
            }
            let abs = i + 1 - lit_len;
            if (p.flags & AC_FLAG_WORD_LEFT) != 0 && abs > 0 && is_ascii_word_byte(hay[abs - 1]) {
                continue;
            }
            let end = i + 1;
            if (p.flags & AC_FLAG_WORD_RIGHT) != 0 && end < n && is_ascii_word_byte(hay[end]) {
                continue;
            }
            if (p.flags & AC_FLAG_HAS_FOLLOW) != 0 {
                if end == n {
                    if (p.flags & AC_FLAG_FOLLOW_EOF) == 0 {
                        continue;
                    }
                } else {
                    let nxt = hay[end];
                    if nxt >= 0x80 {
                        continue;
                    }
                    let mask = if nxt < 64 { p.follow_lo } else { p.follow_hi };
                    if ((mask >> (nxt & 63)) & 1) == 0 {
                        continue;
                    }
                }
            }
            out_words[rw] |= p.rule_bit;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_fold_and_search() {
        let src = b"def handler(request): return {'status': 'ok'} # curl-like dropna";
        let mut dst = vec![0u8; src.len()];
        assert!(ascii_fold_upper(src, &mut dst));
        assert_eq!(&dst, b"DEF HANDLER(REQUEST): RETURN {'STATUS': 'OK'} # CURL-LIKE DROPNA");
        assert!(contains_literal(&dst, b"CURL-LIKE"));
        assert!(!contains_literal(&dst, b"TABLE"));

        let non_ascii = "straße".as_bytes();
        let mut dst2 = vec![0u8; non_ascii.len()];
        assert!(!ascii_fold_upper(non_ascii, &mut dst2));
    }
}
