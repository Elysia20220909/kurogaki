//go:build caccel && !rustaccel

package webfetch

/*
#cgo CFLAGS: -O3
#include <stddef.h>
#include <stdint.h>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

static uint8_t kg_rel_path_ok[256];
static int kg_rel_path_init = 0;

static void kg_init_rel_path(void) {
    if (kg_rel_path_init) return;
    for (int i = 0; i < 256; i++) kg_rel_path_ok[i] = 0;
    for (int c = 'A'; c <= 'Z'; c++) kg_rel_path_ok[c] = 1;
    for (int c = 'a'; c <= 'z'; c++) kg_rel_path_ok[c] = 1;
    for (int c = '0'; c <= '9'; c++) kg_rel_path_ok[c] = 1;
    const char *extra = "._~$&'()*+,;=:@%/?#[]-";
    for (const char *p = extra; *p; p++) kg_rel_path_ok[(unsigned char)*p] = 1;
    kg_rel_path_init = 1;
}

static inline int kg_is_quote(uint8_t c) {
    return c == '"' || c == '\'' || c == '`';
}

static inline int kg_is_re_space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static int kg_wf_avx2_cached = -1;
static inline int kg_wf_has_avx2(void) {
    if (kg_wf_avx2_cached < 0) {
        kg_wf_avx2_cached = __builtin_cpu_supports("avx2") ? 1 : 0;
    }
    return kg_wf_avx2_cached;
}

__attribute__((target("avx2")))
static size_t kg_find_next_quote_avx2(const uint8_t *src, size_t n, size_t start) {
    __m256i v_dq = _mm256_set1_epi8('"');
    __m256i v_sq = _mm256_set1_epi8('\'');
    __m256i v_bt = _mm256_set1_epi8('`');
    size_t i = start;
    while (i + 32 <= n) {
        __m256i v = _mm256_loadu_si256((const __m256i *)(src + i));
        __m256i hit = _mm256_or_si256(
            _mm256_cmpeq_epi8(v, v_dq),
            _mm256_or_si256(_mm256_cmpeq_epi8(v, v_sq), _mm256_cmpeq_epi8(v, v_bt))
        );
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(hit);
        if (mask != 0) {
            return i + (size_t)__builtin_ctz(mask);
        }
        i += 32;
    }
    while (i < n) {
        if (kg_is_quote(src[i])) return i;
        i++;
    }
    return n;
}
#endif

static inline size_t kg_find_next_quote(const uint8_t *src, size_t n, size_t start) {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (n - start >= 32 && kg_wf_has_avx2()) {
        return kg_find_next_quote_avx2(src, n, start);
    }
#endif
    for (size_t i = start; i < n; i++) {
        if (kg_is_quote(src[i])) return i;
    }
    return n;
}

static size_t kg_c_scan_endpoints(
    const uint8_t *src, size_t n,
    size_t max_matches,
    uint32_t *out_starts, uint32_t *out_lens
) {
    kg_init_rel_path();
    if (max_matches == 0 || n < 4) return 0;
    size_t found = 0;
    size_t i = 0;
    while (i + 3 < n && found < max_matches) {
        size_t qpos = kg_find_next_quote(src, n, i);
        if (qpos + 3 >= n) break;
        size_t p = qpos + 1;
        if (src[p] == 'h' && p + 7 < n &&
            src[p + 1] == 't' && src[p + 2] == 't' && src[p + 3] == 'p') {
            size_t k = p + 4;
            if (k < n && src[k] == 's') k++;
            if (k + 3 < n && src[k] == ':' && src[k + 1] == '/' && src[k + 2] == '/') {
                k += 3;
                size_t body_start = k;
                while (k < n && !kg_is_quote(src[k]) && !kg_is_re_space(src[k])) {
                    k++;
                }
                if (k > body_start && k < n && kg_is_quote(src[k])) {
                    out_starts[found] = (uint32_t)p;
                    out_lens[found] = (uint32_t)(k - p);
                    found++;
                    i = k + 1;
                    continue;
                }
            }
        }
        if (src[p] == '/') {
            size_t k = p + 1;
            while (k < n && kg_rel_path_ok[src[k]]) {
                k++;
            }
            if (k < n && kg_is_quote(src[k]) && k - (p + 1) >= 2) {
                out_starts[found] = (uint32_t)p;
                out_lens[found] = (uint32_t)(k - p);
                found++;
                i = k + 1;
                continue;
            }
            size_t bk = k;
            int matched = 0;
            while (bk > p + 3) {
                bk--;
                if (src[bk] == '\'') {
                    out_starts[found] = (uint32_t)p;
                    out_lens[found] = (uint32_t)(bk - p);
                    found++;
                    i = bk + 1;
                    matched = 1;
                    break;
                }
            }
            if (matched) continue;
        }
        i = qpos + 1;
    }
    return found;
}
*/
import "C"
import "unsafe"

func scanEndpointsDispatch(src []byte, maxMatches int, starts, lens []uint32) int {
	limit := maxMatches
	if len(starts) < limit {
		limit = len(starts)
	}
	if len(lens) < limit {
		limit = len(lens)
	}
	if limit <= 0 || len(src) < 4 {
		return 0
	}
	if len(src) < 64 {
		return scanEndpointsGo(src, limit, starts, lens)
	}
	return int(C.kg_c_scan_endpoints(
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		C.size_t(limit),
		(*C.uint32_t)(unsafe.Pointer(&starts[0])),
		(*C.uint32_t)(unsafe.Pointer(&lens[0])),
	))
}

func parseHTMLAndReconDispatch(raw []byte, withRecon bool) (string, string) {
	if md, recon, ok := parseHTMLAndReconStreamingGo(raw, withRecon); ok {
		return md, recon
	}
	return parseHTMLAndReconDOM(raw, withRecon)
}
