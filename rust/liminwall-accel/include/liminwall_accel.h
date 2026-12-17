#ifndef LIMINWALL_ACCEL_H
#define LIMINWALL_ACCEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint32_t liminwall_accel_version(void);
uint8_t  liminwall_accel_has_avx2(void);

/* Exact single-pass AVX2/SSE2 matcher equivalent to guard.reBlocked. */
uint8_t  liminwall_guard_is_blocked(const uint8_t *data, size_t len);

/* AVX2 ASCII uppercase fold: returns 1 if input is pure ASCII (folded into dst),
 * or 0 if any non-ASCII byte (>= 0x80) is present (caller falls back to Unicode fold). */
uint8_t  liminwall_ascii_fold_upper(const uint8_t *src, size_t len, uint8_t *dst);

/* AVX2 multi-literal check: returns 1 if hay contains any of the count packed needles. */
uint8_t  liminwall_contains_any_literal(
    const uint8_t *hay, size_t hay_len,
    const uint8_t *needles_buf,
    const uint32_t *offsets,
    const uint32_t *lens,
    size_t count
);

typedef struct {
    uint64_t rule_bit;
    uint64_t follow_lo;
    uint64_t follow_hi;
    uint32_t rule_word;
    uint32_t lit_len;
    uint32_t flags;
    uint32_t reserved;
} LiminwallACPattern;

/* Single-pass multi-rule AC + boundary/follow evaluator across all rules' group-0 literals. */
void     liminwall_intercept_eval_ac(
    const uint8_t *hay, size_t hay_len,
    uint8_t is_ascii,
    const uint16_t *trans, size_t num_states, size_t stride,
    const uint8_t *char_class,
    const int32_t *accept_head,
    const int32_t *accept_next, size_t accept_len,
    const int32_t *accept_pat,
    const LiminwallACPattern *patterns, size_t num_patterns,
    uint64_t *out_words, size_t num_words
);

/* AVX2 inline JS endpoint scanner equivalent to webfetch.reEndpoint.FindAllSubmatch(..., max_matches). */
size_t   liminwall_webfetch_scan_endpoints(
    const uint8_t *src, size_t src_len,
    size_t max_matches,
    uint32_t *out_starts,
    uint32_t *out_lens
);

/* Zero-DOM single-pass HTML -> Markdown + Recon extractor (allocates output buffers freed via liminwall_accel_free). */
uint8_t  liminwall_webfetch_parse_fast(
    const uint8_t *src, size_t src_len,
    uint8_t extract_recon,
    uint8_t **out_md_ptr, size_t *out_md_len,
    uint8_t **out_recon_ptr, size_t *out_recon_len
);

void     liminwall_accel_free(uint8_t *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LIMINWALL_ACCEL_H */
