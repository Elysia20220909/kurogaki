package guard

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/norma/hook"
)

// TestBlockedPrefilterLettersFoldOnlyToASCII verifies that none of the ASCII letters
// checked by mayMatchBlocked share a unicode.SimpleFold orbit with any non-ASCII rune.
func TestBlockedPrefilterLettersFoldOnlyToASCII(t *testing.T) {
	for _, r := range "wafobrlctepdni" {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f >= 128 {
				t.Fatalf("letter %q folds to non-ASCII rune U+%04X", r, f)
			}
		}
	}
}

func TestIsBlockedResultMatchesReBlocked(t *testing.T) {
	cases := []string{
		"", "a", "40", "403", "HTTP/1.1 403 Forbidden", "HTTP/1.1 429 Too Many Requests",
		"WAF triggered", "Access Denied", "request blocked by firewall",
		"rate limit exceeded", "rate-limit", "rate_limit", "ratelimit",
		"CAPTCHA required", "FORBIDDEN", "DeNiEd",
		"x403y", "x429y", "waffle", "before", "blog", "ratio", "capsule", "student",
		"normal output without any trigger\n" + strings.Repeat("ok 200 status line\n", 100),
		strings.Repeat("x", 65536) + " 403",
		strings.Repeat("x", 65536) + " 429",
		strings.Repeat("x", 65536) + " rate\nlimit",
		strings.Repeat("x", 65536) + " rateXlimit",
		"fo" + "r" + "bidden",
		"bl" + "o" + "cked",
		"bloc\u212aed",
		"BLOC\u212aED",
		strings.Repeat("x", 128) + " bloc\u212aed",
		"４０３", "ｆｏｒｂｉｄｄｅｎ", "ｗａｆ",
	}
	for _, c := range cases {
		b := []byte(c)
		if got, want := isBlockedResult(b), reBlocked.Match(b); got != want {
			t.Fatalf("isBlockedResult(%q) = %v, want %v", c, got, want)
		}
	}
}

func TestMayMatchBlockedSkipsCleanOutput(t *testing.T) {
	clean := bytes.Repeat([]byte("200 OK host=10.0.0.5 latency=12ms items=42\n"), 1500)
	if mayMatchBlocked(clean) {
		t.Fatal("mayMatchBlocked returned true on clean 64KB output")
	}
	allocs := testing.AllocsPerRun(50, func() {
		_ = isBlockedResult(clean)
	})
	if allocs != 0 {
		t.Fatalf("isBlockedResult allocs = %.0f, want 0", allocs)
	}
}

func FuzzBlockedPrefilterMatchesReBlocked(f *testing.F) {
	for _, seed := range []string{
		"",
		"HTTP/1.1 403 Forbidden",
		"HTTP/1.1 429 Too Many Requests",
		"blocked by waf",
		"rate-limit exceeded",
		"rate limit",
		"ratelimit",
		"captcha",
		"access denied",
		"normal nmap output 80/tcp open http",
		"forbid blo rat cap den 40 42 wa",
		"FORBIDDEN\x00DENIED\xff429",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, want := isBlockedResult(data), reBlocked.Match(data); got != want {
			t.Fatalf("mismatch for %q: isBlockedResult=%v reBlocked=%v", data, got, want)
		}
	})
}

func BenchmarkPostToolUseBlocked64K(b *testing.B) {
	clean := bytes.Repeat([]byte("200 OK host=10.0.0.5 latency=12ms items=42\n"), 64*1024/43)
	hit := append(append([]byte(nil), clean...), []byte("\nHTTP/1.1 429 Too Many Requests\n")...)
	small := []byte("200 OK host=10.0.0.5 latency=12ms\n")

	for _, sc := range []struct {
		name string
		data []byte
	}{
		{"smallClean", small},
		{"clean64K", clean},
		{"hitTail64K", hit},
	} {
		b.Run(sc.name+"/current", func(b *testing.B) {
			g := New()
			ev := hook.Event{ToolName: "Bash", Result: sc.data}
			b.SetBytes(int64(len(sc.data)))
			b.ReportAllocs()
			for b.Loop() {
				_ = g.postToolUse(context.Background(), ev)
			}
		})
		b.Run(sc.name+"/reference", func(b *testing.B) {
			b.SetBytes(int64(len(sc.data)))
			b.ReportAllocs()
			for b.Loop() {
				_ = reBlocked.Match(sc.data)
			}
		})
	}
}
