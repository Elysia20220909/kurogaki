package webfetch

import (
	"bytes"
	"strings"
	"testing"
)

func scanEndpointsRef(src []byte, maxMatches int) [][]byte {
	raw := reEndpoint.FindAllSubmatch(src, maxMatches)
	out := make([][]byte, len(raw))
	for i, m := range raw {
		out[i] = m[1]
	}
	return out
}

func scanEndpointsViaDispatch(src []byte, maxMatches int) [][]byte {
	starts := make([]uint32, maxMatches)
	lens := make([]uint32, maxMatches)
	n := scanEndpointsDispatch(src, maxMatches, starts, lens)
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		out[i] = src[starts[i] : starts[i]+lens[i]]
	}
	return out
}

func assertEndpointsEqual(t *testing.T, label string, src []byte, maxMatches int) {
	t.Helper()
	got := scanEndpointsViaDispatch(src, maxMatches)
	want := scanEndpointsRef(src, maxMatches)
	if len(got) != len(want) {
		t.Fatalf("%s: count mismatch got=%d want=%d\n got=%q\nwant=%q\n src=%q", label, len(got), len(want), got, want, src)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("%s: item[%d] mismatch got=%q want=%q\n src=%q", label, i, got[i], want[i], src)
		}
	}
}

func TestScanEndpointsMatchesRegex(t *testing.T) {
	pad := strings.Repeat("var x = 1 + 2; // padding to exceed SIMD threshold 64 bytes\n", 3)
	cases := []string{
		"",
		`fetch("/api/v1/items")`,
		`fetch('/api/v1/items?a=1&b=2#frag')`,
		"fetch(`https://example.com/a/b?c=d`)",
		`var a="http://a"; var b='https://b'; var c="/xy"`,
		`var bad = "http://" + "https://" + "/a" + "http://a b" + "/a b"`,
		// Single quote inside relative path character class + greedy backtracking edge cases:
		`'/ab'c'`,
		`'/ab'c`,
		`'/ab''`,
		`"/ab'" `,
		`'/a'"`,
		`'/a'`,
		`'/a'b'`,
		`'/a'http://x.com'`,
		`'http://a'b'`,
		`'http://a'/api/v1'`,
		`"http://a\x0bb"`,
		`"http://a\tb" "http://a\fb" "http://a\rb" "http://a\nb"`,
		"\"http://a\u00a0b\"",
		"\"http://a\xffb\"",
		// Mixed opening/closing quotes allowed by reEndpoint:
		`"/api/ok'` + "`/api/ok2\"",
		// More than 40 matches to check maxMatches truncation:
		strings.Repeat(`"/api/v1/item" `, 55),
	}
	for _, tc := range cases {
		raw := []byte(tc)
		assertEndpointsEqual(t, "raw:"+tc, raw, 40)
		// Also test with > 128 byte prefix so C11/Rust AVX2 SIMD loops always execute.
		padded := append([]byte(pad), raw...)
		assertEndpointsEqual(t, "padded:"+tc, padded, 40)
	}
}

func FuzzScanEndpointsMatchesRegex(f *testing.F) {
	for _, seed := range []string{
		`fetch("/api/v1/items")`,
		`'/ab'c'`,
		`'/ab'c`,
		`'/ab''`,
		`"/ab'"`,
		`'/a'http://x.com'`,
		`'http://a'/api/v1'`,
		`"http://a\x0bb"`,
		strings.Repeat("a", 80) + `fetch("https://example.com/x")`,
	} {
		f.Add([]byte(seed))
	}
	pad := []byte(strings.Repeat("x", 96))
	f.Fuzz(func(t *testing.T, data []byte) {
		assertEndpointsEqual(t, "fuzz-raw", data, 40)
		padded := make([]byte, len(pad)+len(data))
		copy(padded, pad)
		copy(padded[len(pad):], data)
		assertEndpointsEqual(t, "fuzz-padded", padded, 40)
	})
}

func BenchmarkScanEndpoints64KScript(b *testing.B) {
	// Simulate a 64 KiB inline JS bundle with sparse API endpoints.
	chunk := strings.Repeat("function compute(a,b){return a*b+42;} // benign JS code block\n", 16)
	script := []byte(strings.Repeat(chunk+`fetch("/api/v1/orders?page=1");`+"\n", 60))
	var starts, lens [40]uint32
	b.Run("dispatch", func(b *testing.B) {
		b.SetBytes(int64(len(script)))
		b.ReportAllocs()
		for b.Loop() {
			if scanEndpointsDispatch(script, 40, starts[:], lens[:]) == 0 {
				b.Fatal("expected matches")
			}
		}
	})
	b.Run("regexp", func(b *testing.B) {
		b.SetBytes(int64(len(script)))
		b.ReportAllocs()
		for b.Loop() {
			if len(reEndpoint.FindAllSubmatch(script, 40)) == 0 {
				b.Fatal("expected matches")
			}
		}
	})
}
