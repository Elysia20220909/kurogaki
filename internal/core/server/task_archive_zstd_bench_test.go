package server

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/klauspost/compress/zstd"
)

// buildRealisticArchivePayload constructs a representative task archive directory:
//   - JSONL transcript (~4 MiB of semi-structured tool outputs & messages)
//   - fetched web pages / HTML + Markdown (~2 MiB)
//   - compressed/high-entropy binary blob (~1 MiB, e.g. PNG/pcap/screenshot)
//
// Total ~7 MiB uncompressed.
func buildRealisticArchivePayload(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()

	// 1. Transcript JSONL (~4 MiB)
	var tr bytes.Buffer
	for i := 0; i < 4000; i++ {
		rec := map[string]any{
			"seq":       i,
			"ts":        fmt.Sprintf("2026-12-05T12:%02d:%02dZ", (i/60)%60, i%60),
			"kind":      "tool_result",
			"tool":      []string{"Bash", "WebFetch", "Read", "Grep"}[i%4],
			"host":      fmt.Sprintf("app-%02d.internal.example.test", i%37),
			"status":    []int{200, 302, 404, 500}[i%4],
			"summary":   fmt.Sprintf("Scanned endpoint /api/v%d/items/%d?page=%d&filter=active", (i%3)+1, i*17, i%20),
			"raw_chunk": fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: nginx/1.24.%d\r\nX-Request-Id: req-%08x-%04x\r\nContent-Type: application/json\r\n\r\n{\"id\":%d,\"items\":[\"alpha-%d\",\"beta-%d\",\"gamma-%d\"],\"meta\":{\"total\":%d,\"next\":\"/api?c=%x\"}}", i%10, i*2654435761, i, i, i%97, i%53, i%29, i*3, i*4099),
		}
		line, _ := json.Marshal(rec)
		tr.Write(line)
		tr.WriteByte('\n')
	}
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	mustWrite("transcripts/exp73-worker-1.jsonl", tr.Bytes())

	// 2. Fetched HTML & Markdown pages (~2 MiB)
	var html bytes.Buffer
	for p := 0; p < 20; p++ {
		html.Reset()
		html.WriteString("<!doctype html><html><head><title>Portal ")
		html.WriteString(fmt.Sprintf("%d", p))
		html.WriteString("</title></head><body><main><h1>Service Catalog</h1><table>")
		for r := 0; r < 600; r++ {
			fmt.Fprintf(&html, "<tr data-id=\"%d\"><td>svc-%02d-%03d.example.test</td><td>/v2/admin/export?tenant=%d&token=%06x</td><td>active</td></tr>\n",
				p*1000+r, p, r, (p+r)%19, (p*7919+r*104729)&0xffffff)
		}
		html.WriteString("</table></main></body></html>\n")
		mustWrite(fmt.Sprintf("files/tasks/42/pages/page-%02d.html", p), html.Bytes())
	}

	// 3. High-entropy binary artifact (~1 MiB, deterministic PRNG)
	rng := rand.New(rand.NewPCG(42, 1337))
	bin := make([]byte, 1024*1024)
	for i := 0; i < len(bin); i += 8 {
		v := rng.Uint64()
		for j := 0; j < 8; j++ {
			bin[i+j] = byte(v >> (j * 8))
		}
	}
	mustWrite("files/tasks/42/uploads/capture.bin", bin)
	mustWrite("manifest.json", []byte(strings.Repeat(`{"format_version":1,"task_id":42,"note":"archive"}`, 10)))
	return dir
}

func packTarBytes(tb testing.TB, payloadDir string) []byte {
	tb.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	err := filepath.Walk(payloadDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(payloadDir, path)
		if err != nil || rel == "." {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			_ = f.Close()
			return copyErr
		}
		return nil
	})
	if err != nil {
		tb.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func TestMeasureArchiveZstdLevels(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping zstd level measurement in -short")
	}
	payloadDir := buildRealisticArchivePayload(t)
	tarBytes := packTarBytes(t, payloadDir)
	t.Logf("raw tar size: %d bytes (%.2f MiB)", len(tarBytes), float64(len(tarBytes))/(1024*1024))

	levels := []int{1, 3, 6, 10}
	const runs = 5
	for _, lvl := range levels {
		encLevel := zstd.EncoderLevelFromZstd(lvl)
		var compDurs, decompDurs []time.Duration
		var compSize int
		for i := 0; i < runs+1; i++ { // 1 warmup + 5 measured
			var dst bytes.Buffer
			t0 := time.Now()
			w, err := zstd.NewWriter(&dst, zstd.WithEncoderLevel(encLevel), zstd.WithEncoderCRC(true))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(tarBytes); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			cDur := time.Since(t0)
			compSize = dst.Len()

			t1 := time.Now()
			r, err := zstd.NewReader(bytes.NewReader(dst.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			out, err := io.ReadAll(r)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			dDur := time.Since(t1)
			if !bytes.Equal(out, tarBytes) {
				t.Fatalf("level %d roundtrip mismatch", lvl)
			}
			if i > 0 {
				compDurs = append(compDurs, cDur)
				decompDurs = append(decompDurs, dDur)
			}
		}
		sortDurs := func(ds []time.Duration) (med, maxD time.Duration) {
			cp := append([]time.Duration(nil), ds...)
			for a := 0; a < len(cp); a++ {
				for b := a + 1; b < len(cp); b++ {
					if cp[b] < cp[a] {
						cp[a], cp[b] = cp[b], cp[a]
					}
				}
			}
			return cp[len(cp)/2], cp[len(cp)-1]
		}
		cMed, cMax := sortDurs(compDurs)
		dMed, dMax := sortDurs(decompDurs)
		ratio := float64(compSize) * 100 / float64(len(tarBytes))
		t.Logf("level=%2d (%-15s): comp_med=%8v comp_max=%8v decomp_med=%7v decomp_max=%7v size=%9d B (%.2f%%)",
			lvl, encLevel.String(), cMed.Round(time.Microsecond), cMax.Round(time.Microsecond),
			dMed.Round(time.Microsecond), dMax.Round(time.Microsecond), compSize, ratio)
	}
}

func TestArchiveExtractReadsLegacyLevel10Packages(t *testing.T) {
	dataDir := t.TempDir()
	payloadDir := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(filepath.Join(payloadDir, "files"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	wantContent := []byte("legacy level-10 archive payload content\n")
	if err := os.WriteFile(filepath.Join(payloadDir, "files", "note.txt"), wantContent, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 99, ExplorationID: 101}

	// Verify both a legacy zstd level-10 archive and current writeTaskArchivePackage extract cleanly.
	for _, tc := range []struct {
		name  string
		level zstd.EncoderLevel
	}{
		{"legacy_level_10", zstd.EncoderLevelFromZstd(10)},
		{"level_3_default", zstd.EncoderLevelFromZstd(3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tarBytes := packTarBytes(t, payloadDir)
			var compressed bytes.Buffer
			w, err := zstd.NewWriter(&compressed, zstd.WithEncoderLevel(tc.level), zstd.WithEncoderCRC(true))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(tarBytes); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(dataDir, tc.name+".tar.zst")
			if err := os.WriteFile(archivePath, compressed.Bytes(), archiveFileMode); err != nil {
				t.Fatal(err)
			}
			// Extract via the production extractor (with matching SHA-256).
			rawSum := sha256.Sum256(compressed.Bytes())
			sum := hex.EncodeToString(rawSum[:])
			outDir := filepath.Join(dataDir, "extract-"+tc.name)
			if err := extractTaskArchivePackage(archivePath, sum, outDir); err != nil {
				t.Fatalf("extractTaskArchivePackage(%s): %v", tc.name, err)
			}
			got, err := os.ReadFile(filepath.Join(outDir, "files", "note.txt"))
			if err != nil || !bytes.Equal(got, wantContent) {
				t.Fatalf("extracted content = %q err=%v, want %q", got, err, wantContent)
			}
		})
	}

	// Also verify current production writeTaskArchivePackage -> extractTaskArchivePackage round-trip.
	prodPath := filepath.Join(dataDir, "prod.tar.zst")
	orig, comp, sum, err := writeTaskArchivePackage(prodPath, payloadDir, snap)
	if err != nil {
		t.Fatal(err)
	}
	if orig == 0 || comp == 0 || sum == "" {
		t.Fatalf("unexpected metrics orig=%d comp=%d sum=%q", orig, comp, sum)
	}
	outDir := filepath.Join(dataDir, "extract-prod")
	if err := extractTaskArchivePackage(prodPath, sum, outDir); err != nil {
		t.Fatalf("extract production archive: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(outDir, "files", "note.txt"))
	if err != nil || !bytes.Equal(got, wantContent) {
		t.Fatalf("prod extracted content = %q err=%v", got, err)
	}
}

func BenchmarkTaskArchiveZstdLevels(b *testing.B) {
	payloadDir := buildRealisticArchivePayload(b)
	tarBytes := packTarBytes(b, payloadDir)
	for _, lvl := range []int{1, 3, 6, 10} {
		encLevel := zstd.EncoderLevelFromZstd(lvl)
		b.Run(fmt.Sprintf("compress_level_%d", lvl), func(b *testing.B) {
			b.SetBytes(int64(len(tarBytes)))
			b.ReportAllocs()
			var dst bytes.Buffer
			dst.Grow(len(tarBytes))
			for b.Loop() {
				dst.Reset()
				w, err := zstd.NewWriter(&dst, zstd.WithEncoderLevel(encLevel), zstd.WithEncoderCRC(true))
				if err != nil {
					b.Fatal(err)
				}
				if _, err := w.Write(tarBytes); err != nil {
					b.Fatal(err)
				}
				if err := w.Close(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(dst.Len()), "out_bytes")
		})
	}
}
