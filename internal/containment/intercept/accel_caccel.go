//go:build caccel && !rustaccel

package intercept

/*
#cgo CFLAGS: -O3
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <immintrin.h>
#endif

#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
__attribute__((target("avx2")))
static int kg_c_fold_ascii_avx2(const uint8_t *src, size_t len, uint8_t *dst) {
	const __m256i v_lo = _mm256_set1_epi8((int8_t)('a' - 1));
	const __m256i v_hi = _mm256_set1_epi8((int8_t)('z' + 1));
	const __m256i v_diff = _mm256_set1_epi8(0x20);
	size_t i = 0;
	while (i + 32 <= len) {
		__m256i v = _mm256_loadu_si256((const __m256i *)(src + i));
		if (_mm256_movemask_epi8(v) != 0) return 0;
		__m256i mask = _mm256_and_si256(_mm256_cmpgt_epi8(v, v_lo), _mm256_cmpgt_epi8(v_hi, v));
		__m256i out = _mm256_sub_epi8(v, _mm256_and_si256(mask, v_diff));
		_mm256_storeu_si256((__m256i *)(dst + i), out);
		i += 32;
	}
	for (; i < len; i++) {
		uint8_t c = src[i];
		if (c >= 0x80) return 0;
		if (c >= 'a' && c <= 'z') c -= 0x20;
		dst[i] = c;
	}
	return 1;
}

__attribute__((target("avx2")))
static int kg_c_contains_avx2(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
	if (nlen == 0) return 1;
	if (nlen > hlen) return 0;
	const uint8_t first = needle[0];
	const uint8_t last = needle[nlen - 1];
	const __m256i vf = _mm256_set1_epi8((int8_t)first);
	const __m256i vl = _mm256_set1_epi8((int8_t)last);
	const size_t max_start = hlen - nlen;
	size_t i = 0;
	while (i + 32 <= max_start + 1) {
		__m256i a = _mm256_loadu_si256((const __m256i *)(hay + i));
		__m256i b = _mm256_loadu_si256((const __m256i *)(hay + i + nlen - 1));
		uint32_t mask = (uint32_t)_mm256_movemask_epi8(
			_mm256_and_si256(_mm256_cmpeq_epi8(a, vf), _mm256_cmpeq_epi8(b, vl)));
		while (mask != 0) {
			unsigned bit = (unsigned)__builtin_ctz(mask);
			size_t pos = i + bit;
			if (nlen <= 2 || memcmp(hay + pos + 1, needle + 1, nlen - 2) == 0) return 1;
			mask &= mask - 1;
		}
		i += 32;
	}
	for (; i <= max_start; i++) {
		if (hay[i] == first && hay[i + nlen - 1] == last &&
			(nlen <= 2 || memcmp(hay + i + 1, needle + 1, nlen - 2) == 0)) {
			return 1;
		}
	}
	return 0;
}
#endif

#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
static int kg_ic_avx2_cached = -1;
static inline int kg_ic_has_avx2(void) {
	if (kg_ic_avx2_cached < 0) {
		kg_ic_avx2_cached = __builtin_cpu_supports("avx2") ? 1 : 0;
	}
	return kg_ic_avx2_cached;
}
#endif

static int kg_c_fold_ascii(const uint8_t *src, size_t len, uint8_t *dst) {
	if (len == 0) return 1;
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
	if (len >= 32 && kg_ic_has_avx2()) {
		return kg_c_fold_ascii_avx2(src, len, dst);
	}
#endif
	for (size_t i = 0; i < len; i++) {
		uint8_t c = src[i];
		if (c >= 0x80) return 0;
		if (c >= 'a' && c <= 'z') c -= 0x20;
		dst[i] = c;
	}
	return 1;
}

static int kg_c_contains_any_group(
	const uint8_t *hay, size_t hlen,
	const uint8_t *nbuf, const uint32_t *offs, const uint32_t *lens, size_t count
) {
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
	int avx2 = kg_ic_has_avx2();
#endif
	for (size_t g = 0; g < count; g++) {
		size_t nlen = (size_t)lens[g];
		if (nlen == 0) return 1;
		if (nlen > hlen) continue;
		const uint8_t *needle = nbuf + offs[g];
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
		if (avx2 && hlen >= 32 + nlen) {
			if (kg_c_contains_avx2(hay, hlen, needle, nlen)) return 1;
			continue;
		}
#endif
		const uint8_t first = needle[0];
		const size_t max_start = hlen - nlen;
		for (size_t i = 0; i <= max_start; i++) {
			if (hay[i] == first && memcmp(hay + i, needle, nlen) == 0) return 1;
		}
	}
	return 0;
}

typedef struct {
	uint64_t rule_bit;
	uint64_t follow_lo;
	uint64_t follow_hi;
	uint32_t rule_word;
	uint32_t lit_len;
	uint32_t flags;
	uint32_t reserved;
} kg_ac_pattern_t;

static inline int kg_is_ascii_word(uint8_t c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static void kg_c_eval_ac(
	const uint8_t *hay, size_t hay_len,
	uint8_t is_ascii,
	const uint16_t *trans, size_t num_states, size_t stride,
	const uint8_t *char_class,
	const int32_t *accept_head,
	const int32_t *accept_next, size_t accept_len,
	const int32_t *accept_pat,
	const kg_ac_pattern_t *patterns, size_t num_patterns,
	uint64_t *out_words, size_t num_words
) {
	(void)num_states;
	uint32_t st = 0;
	for (size_t i = 0; i < hay_len; i++) {
		st = trans[(size_t)st * stride + char_class[hay[i]]];
		int32_t ah = accept_head[st];
		while (ah >= 0) {
			size_t idx = (size_t)ah;
			if (idx >= accept_len) break;
			int32_t p_idx = accept_pat[idx];
			ah = accept_next[idx];
			if (p_idx < 0 || (size_t)p_idx >= num_patterns) continue;
			const kg_ac_pattern_t *p = &patterns[p_idx];
			uint32_t rw = p->rule_word;
			if (rw >= num_words || (out_words[rw] & p->rule_bit) != 0) continue;
			if (!is_ascii || p->flags == 0) {
				out_words[rw] |= p->rule_bit;
				continue;
			}
			size_t lit_len = (size_t)p->lit_len;
			if (i + 1 < lit_len) continue;
			size_t abs_pos = i + 1 - lit_len;
			if ((p->flags & 1u) != 0 && abs_pos > 0 && kg_is_ascii_word(hay[abs_pos - 1])) continue;
			size_t end = i + 1;
			if ((p->flags & 2u) != 0 && end < hay_len && kg_is_ascii_word(hay[end])) continue;
			if ((p->flags & 4u) != 0) {
				if (end == hay_len) {
					if ((p->flags & 8u) == 0) continue;
				} else {
					uint8_t nxt = hay[end];
					if (nxt >= 0x80) continue;
					uint64_t mask = (nxt < 64) ? p->follow_lo : p->follow_hi;
					if (((mask >> (nxt & 63)) & 1ull) == 0) continue;
				}
			}
			out_words[rw] |= p->rule_bit;
		}
	}
}
*/
import "C"
import (
	"strings"
	"unsafe"
)

func foldASCIIUpperDispatch(s string, dst []byte) bool {
	if len(s) == 0 {
		return true
	}
	if len(s) < 64 {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 0x80 {
				return false
			}
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			dst[i] = c
		}
		return true
	}
	return C.kg_c_fold_ascii(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))),
		C.size_t(len(s)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
	) != 0
}

func containsAnyLiteralDispatch(hay string, grp *packedLiteralGroup) bool {
	if grp.hasEmpty {
		return true
	}
	if len(grp.offs) == 0 {
		return false
	}
	if len(hay) < 256 || len(grp.buf) == 0 {
		for _, lit := range grp.lits {
			if strings.Contains(hay, lit) {
				return true
			}
		}
		return false
	}
	return C.kg_c_contains_any_group(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(hay))),
		C.size_t(len(hay)),
		(*C.uint8_t)(unsafe.Pointer(&grp.buf[0])),
		(*C.uint32_t)(unsafe.Pointer(&grp.offs[0])),
		(*C.uint32_t)(unsafe.Pointer(&grp.lens[0])),
		C.size_t(len(grp.offs)),
	) != 0
}

func evalACBatchDispatch(hay string, isASCII bool, pf *rulesetPrefilter, outWords []uint64) {
	if len(hay) < 256 || !pf.validAC || len(pf.patterns) == 0 {
		evalACPureGo(hay, isASCII, pf, outWords)
		return
	}
	copy(outWords, pf.uncondWords)
	var asciiFlag C.uint8_t
	if isASCII {
		asciiFlag = 1
	}
	var nextPtr, patPtr *C.int32_t
	if len(pf.acceptNext) > 0 {
		nextPtr = (*C.int32_t)(unsafe.Pointer(&pf.acceptNext[0]))
		patPtr = (*C.int32_t)(unsafe.Pointer(&pf.acceptPat[0]))
	}
	C.kg_c_eval_ac(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(hay))),
		C.size_t(len(hay)),
		asciiFlag,
		(*C.uint16_t)(unsafe.Pointer(&pf.trans[0])),
		C.size_t(len(pf.acceptHead)),
		C.size_t(pf.stride),
		(*C.uint8_t)(unsafe.Pointer(&pf.charClass[0])),
		(*C.int32_t)(unsafe.Pointer(&pf.acceptHead[0])),
		nextPtr,
		C.size_t(len(pf.acceptNext)),
		patPtr,
		(*C.kg_ac_pattern_t)(unsafe.Pointer(&pf.patterns[0])),
		C.size_t(len(pf.patterns)),
		(*C.uint64_t)(unsafe.Pointer(&outWords[0])),
		C.size_t(len(outWords)),
	)
}
