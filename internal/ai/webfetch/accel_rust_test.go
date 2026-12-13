//go:build rustaccel

package webfetch

import (
	"testing"
)

func TestRustStreamingMatchesGoOnBenchPages(t *testing.T) {
	for _, tc := range []struct {
		name, src string
	}{
		{"norma_page", page},
		{"rows2M", rowsPage},
		{"article2M", articlePage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parsePage(t, tc.src)
			wantMD := htmlToMarkdown(doc)
			wantRecon := extractRecon(doc)
			gotMD, gotRecon := parseHTMLAndReconRust([]byte(tc.src), true)
			if gotMD != wantMD {
				t.Fatalf("Rust streaming Markdown differs (got len=%d want len=%d)\n got: %.300q\nwant: %.300q", len(gotMD), len(wantMD), gotMD, wantMD)
			}
			if gotRecon != wantRecon {
				t.Fatalf("Rust streaming Recon differs (got len=%d want len=%d)\n got: %.300q\nwant: %.300q", len(gotRecon), len(wantRecon), gotRecon, wantRecon)
			}
		})
	}
}

func BenchmarkParseMarkdownReconRustStreaming(b *testing.B) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{{"rows2M", []byte(rowsPage)}, {"article2M", []byte(articlePage)}} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.raw)))
			b.ReportAllocs()
			for b.Loop() {
				md, recon := parseHTMLAndReconRust(tc.raw, true)
				if len(md) == 0 || len(recon) == 0 {
					b.Fatal("unexpected empty rust output")
				}
			}
		})
	}
}
