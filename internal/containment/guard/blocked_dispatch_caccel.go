//go:build caccel && !rustaccel

package guard

/*
#cgo CFLAGS: -O3
#include <stddef.h>
#include <stdint.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
#include <immintrin.h>
#endif

static inline int kg_is_word(uint8_t c) {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static inline int kg_eq_lower(const uint8_t *p, const char *lit, size_t n) {
	for (size_t i = 0; i < n; i++) {
		if ((uint8_t)(p[i] | 0x20) != (uint8_t)lit[i]) return 0;
	}
	return 1;
}

static inline size_t kg_utf8_len_go(const uint8_t *b, size_t len, size_t pos) {
	uint8_t c0 = b[pos];
	if (c0 < 0x80) return 1;
	if (c0 >= 0xC2 && c0 <= 0xDF) {
		return (pos + 1 < len && (b[pos + 1] & 0xC0) == 0x80) ? 2 : 1;
	}
	if (c0 >= 0xE0 && c0 <= 0xEF) {
		if (pos + 2 < len && (b[pos + 1] & 0xC0) == 0x80 && (b[pos + 2] & 0xC0) == 0x80) {
			uint8_t c1 = b[pos + 1];
			if ((c0 == 0xE0 && c1 < 0xA0) || (c0 == 0xED && c1 >= 0xA0)) return 1;
			return 3;
		}
		return 1;
	}
	if (c0 >= 0xF0 && c0 <= 0xF4) {
		if (pos + 3 < len && (b[pos + 1] & 0xC0) == 0x80 && (b[pos + 2] & 0xC0) == 0x80 && (b[pos + 3] & 0xC0) == 0x80) {
			uint8_t c1 = b[pos + 1];
			if ((c0 == 0xF0 && c1 < 0x90) || (c0 == 0xF4 && c1 >= 0x90)) return 1;
			return 4;
		}
		return 1;
	}
	return 1;
}

static inline int kg_verify_end(const uint8_t *b, size_t len, size_t end) {
	size_t start = end - 2;
	if (start > 0 && kg_is_word(b[start - 1])) return 0;
	uint8_t c0 = b[start], c1 = b[start + 1], c2 = b[end];
	size_t match_end = 0;
	switch (c2 | 0x20) {
	case 'f':
		if ((c0 | 0x20) != 'w' || (c1 | 0x20) != 'a') return 0;
		match_end = start + 3;
		break;
	case 'r':
		if ((c0 | 0x20) != 'f' || (c1 | 0x20) != 'o' || start + 9 > len || !kg_eq_lower(b + start + 3, "bidden", 6)) return 0;
		match_end = start + 9;
		break;
	case 'o':
		if ((c0 | 0x20) != 'b' || (c1 | 0x20) != 'l' || start + 7 > len || (b[start + 3] | 0x20) != 'c') return 0;
		if ((b[start + 4] | 0x20) == 'k' && (b[start + 5] | 0x20) == 'e' && (b[start + 6] | 0x20) == 'd') {
			match_end = start + 7;
		} else if (start + 9 <= len && b[start + 4] == 0xE2 && b[start + 5] == 0x84 && b[start + 6] == 0xAA && (b[start + 7] | 0x20) == 'e' && (b[start + 8] | 0x20) == 'd') {
			match_end = start + 9;
		} else {
			return 0;
		}
		break;
	case 'p':
		if ((c0 | 0x20) != 'c' || (c1 | 0x20) != 'a' || start + 7 > len || !kg_eq_lower(b + start + 3, "tcha", 4)) return 0;
		match_end = start + 7;
		break;
	case 'n':
		if ((c0 | 0x20) != 'd' || (c1 | 0x20) != 'e' || start + 6 > len || !kg_eq_lower(b + start + 3, "ied", 3)) return 0;
		match_end = start + 6;
		break;
	case 't':
		if ((c0 | 0x20) != 'r' || (c1 | 0x20) != 'a' || start + 9 > len || (b[start + 3] | 0x20) != 'e') return 0;
		if (kg_eq_lower(b + start + 4, "limit", 5) && (start + 9 == len || !kg_is_word(b[start + 9]))) return 1;
		if (start + 4 < len && b[start + 4] != '\n') {
			size_t rlen = kg_utf8_len_go(b, len, start + 4);
			size_t lim = start + 4 + rlen;
			if (lim + 5 <= len && kg_eq_lower(b + lim, "limit", 5) && (lim + 5 == len || !kg_is_word(b[lim + 5]))) return 1;
		}
		return 0;
	default:
		if (c0 == '4' && ((c1 == '0' && c2 == '3') || (c1 == '2' && c2 == '9'))) {
			match_end = start + 3;
		} else {
			return 0;
		}
		break;
	}
	return match_end == len || !kg_is_word(b[match_end]);
}

#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
__attribute__((target("avx2")))
static int kg_c_guard_avx2(const uint8_t *b, size_t len) {
	const __m256i v_bit5 = _mm256_set1_epi8(0x20);
	const __m256i v_0 = _mm256_set1_epi8('0');
	const __m256i v_2 = _mm256_set1_epi8('2');
	const __m256i v_3 = _mm256_set1_epi8('3');
	const __m256i v_9 = _mm256_set1_epi8('9');
	const __m256i v_a = _mm256_set1_epi8('a');
	const __m256i v_e = _mm256_set1_epi8('e');
	const __m256i v_f = _mm256_set1_epi8('f');
	const __m256i v_l = _mm256_set1_epi8('l');
	const __m256i v_n = _mm256_set1_epi8('n');
	const __m256i v_o = _mm256_set1_epi8('o');
	const __m256i v_p = _mm256_set1_epi8('p');
	const __m256i v_r = _mm256_set1_epi8('r');
	const __m256i v_t = _mm256_set1_epi8('t');

	size_t end = 2;
	while (end + 32 <= len) {
		__m256i cur = _mm256_loadu_si256((const __m256i *)(b + end));
		__m256i prev = _mm256_loadu_si256((const __m256i *)(b + end - 1));
		__m256i cur_l = _mm256_or_si256(cur, v_bit5);
		__m256i prev_l = _mm256_or_si256(prev, v_bit5);

		__m256i m_03 = _mm256_and_si256(_mm256_cmpeq_epi8(prev, v_0), _mm256_cmpeq_epi8(cur, v_3));
		__m256i m_29 = _mm256_and_si256(_mm256_cmpeq_epi8(prev, v_2), _mm256_cmpeq_epi8(cur, v_9));
		__m256i cur_ftp = _mm256_or_si256(_mm256_cmpeq_epi8(cur_l, v_f),
			_mm256_or_si256(_mm256_cmpeq_epi8(cur_l, v_t), _mm256_cmpeq_epi8(cur_l, v_p)));
		__m256i m_a = _mm256_and_si256(_mm256_cmpeq_epi8(prev_l, v_a), cur_ftp);
		__m256i m_or = _mm256_and_si256(_mm256_cmpeq_epi8(prev_l, v_o), _mm256_cmpeq_epi8(cur_l, v_r));
		__m256i m_lo = _mm256_and_si256(_mm256_cmpeq_epi8(prev_l, v_l), _mm256_cmpeq_epi8(cur_l, v_o));
		__m256i m_en = _mm256_and_si256(_mm256_cmpeq_epi8(prev_l, v_e), _mm256_cmpeq_epi8(cur_l, v_n));

		__m256i hit = _mm256_or_si256(
			_mm256_or_si256(_mm256_or_si256(m_03, m_29), m_a),
			_mm256_or_si256(_mm256_or_si256(m_or, m_lo), m_en));

		uint32_t mask = (uint32_t)_mm256_movemask_epi8(hit);
		while (mask != 0) {
			unsigned bit = (unsigned)__builtin_ctz(mask);
			if (kg_verify_end(b, len, end + bit)) return 1;
			mask &= mask - 1;
		}
		end += 32;
	}
	for (; end < len; end++) {
		if (kg_verify_end(b, len, end)) return 1;
	}
	return 0;
}
#endif

#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
static int kg_guard_avx2_cached = -1;
static inline int kg_guard_has_avx2(void) {
	if (kg_guard_avx2_cached < 0) {
		kg_guard_avx2_cached = __builtin_cpu_supports("avx2") ? 1 : 0;
	}
	return kg_guard_avx2_cached;
}
#endif

static int kg_c_guard_is_blocked(const uint8_t *b, size_t len) {
	if (len < 3 || b == NULL) return 0;
#if (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
	if (len >= 34 && kg_guard_has_avx2()) {
		return kg_c_guard_avx2(b, len);
	}
#endif
	for (size_t end = 2; end < len; end++) {
		if (kg_verify_end(b, len, end)) return 1;
	}
	return 0;
}
*/
import "C"
import "unsafe"

func isBlockedDispatch(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	// Short inputs avoid cgo crossing overhead completely.
	if len(b) < 64 {
		return isBlockedGo(b)
	}
	return C.kg_c_guard_is_blocked((*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))) != 0
}
