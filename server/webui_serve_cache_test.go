package server

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const webUIImmutable = "public, max-age=31536000, immutable"

func webUIGet(p string, header ...string) webUIRequest {
	q := webUIRequest{Method: http.MethodGet, Path: p}
	for i := 0; i+1 < len(header); i += 2 {
		switch header[i] {
		case "Accept-Encoding":
			q.AcceptEncoding = header[i+1]
		case "Range":
			q.Range = header[i+1]
		}
	}
	return q
}

// Hashed build output under _next/static never changes under the same name, so
// the browser keeps it for a year without asking again.
func TestWebUIHashedAssetsAreImmutable(t *testing.T) {
	h := newWebUIHandler(webUIFixture())
	for _, p := range []string{
		"/_next/static/chunks/app-3f9a1c.js",
		"/_next/static/chunks/tiny-0b1c2d.js",
		"/_next/static/css/main-77aa01.css",
		"/_next/static/media/geist-9c8d.woff2",
		"/_next/static/b1d-xyz/_buildManifest.js",
	} {
		for _, ae := range []string{"", "gzip"} {
			res, hdr := serveWebUI(t, h, webUIGet(p, "Accept-Encoding", ae).build())
			if res.Code != http.StatusOK {
				t.Fatalf("%s: 状態 %d", p, res.Code)
			}
			if got := hdr.Get("Cache-Control"); got != webUIImmutable {
				t.Errorf("%s (Accept-Encoding=%q): Cache-Control=%q、want %q", p, ae, got, webUIImmutable)
			}
		}
	}
}

// Pages, RSC payloads and unhashed files keep their names across releases, so
// the browser must ask again every time; the ETag turns that into a 304.
func TestWebUIPagesRevalidateWithETag(t *testing.T) {
	h := newWebUIHandler(webUIFixture())
	for _, p := range []string{"/", "/dashboard/", "/dashboard", "/dashboard/index.txt", "/login/index.txt", "/favicon.ico", "/robots", "/nope/deep"} {
		for _, ae := range []string{"", "gzip"} {
			res, hdr := serveWebUI(t, h, webUIGet(p, "Accept-Encoding", ae).build())
			if res.Code != http.StatusOK {
				t.Fatalf("%s: 状態 %d", p, res.Code)
			}
			if got := hdr.Get("Cache-Control"); got != "no-cache" {
				t.Errorf("%s (Accept-Encoding=%q): Cache-Control=%q、want no-cache", p, ae, got)
			}
			etag := hdr.Get("ETag")
			if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) || len(etag) < 10 {
				t.Fatalf("%s (Accept-Encoding=%q): 強い ETag がありません: %q", p, ae, etag)
			}
			req := webUIGet(p, "Accept-Encoding", ae).build()
			req.Header.Set("If-None-Match", etag)
			res2, _ := serveWebUI(t, h, req)
			if res2.Code != http.StatusNotModified || len(res2.Body) != 0 {
				t.Errorf("%s (Accept-Encoding=%q): If-None-Match に 304 と空の本文を返しません: 状態 %d、%d バイト", p, ae, res2.Code, len(res2.Body))
			}
		}
	}
}

// A chunk name a newer release no longer has falls back to index.html. That
// reply must not be kept for a year under the chunk's URL.
func TestWebUIMissingAssetFallbackIsNotImmutable(t *testing.T) {
	h := newWebUIHandler(webUIFixture())
	res, hdr := serveWebUI(t, h, webUIGet("/_next/static/chunks/gone-123.js", "Accept-Encoding", "gzip").build())
	if res.Code != http.StatusOK || !strings.HasPrefix(res.ContentType, "text/html") {
		t.Fatalf("index.html への切り替えになっていません: 状態 %d、型 %q", res.Code, res.ContentType)
	}
	if got := hdr.Get("Cache-Control"); got != "no-cache" {
		t.Errorf("Cache-Control=%q、want no-cache", got)
	}
}

func TestWebUIGzipsTextAssets(t *testing.T) {
	root := webUIFixture()
	h := newWebUIHandler(root)
	for p, name := range map[string]string{
		"/":                                  "index.html",
		"/dashboard/":                        "dashboard/index.html",
		"/dashboard/index.txt":               "dashboard/index.txt",
		"/_next/static/chunks/app-3f9a1c.js": "_next/static/chunks/app-3f9a1c.js",
		"/_next/static/css/main-77aa01.css":  "_next/static/css/main-77aa01.css",
		"/assets/nested/data.json":           "assets/nested/data.json",
	} {
		for _, ae := range []string{"gzip", "gzip, deflate, br", "br;q=1.0, gzip;q=0.8", "*", "GZip"} {
			req := webUIGet(p, "Accept-Encoding", ae).build()
			res, hdr := serveWebUI(t, h, req)
			if got := hdr.Get("Content-Encoding"); got != "gzip" {
				t.Errorf("%s (Accept-Encoding=%q): Content-Encoding=%q、want gzip", p, ae, got)
				continue
			}
			if !bytes.Equal(res.Body, root[name].Data) {
				t.Errorf("%s: 展開した本文が元のファイルと違います", p)
			}
			if !strings.Contains(hdr.Get("Vary"), "Accept-Encoding") {
				t.Errorf("%s: Vary に Accept-Encoding がありません: %q", p, hdr.Get("Vary"))
			}
			_, plain := serveWebUI(t, h, webUIGet(p).build())
			if hdr.Get("ETag") == "" || hdr.Get("ETag") == plain.Get("ETag") {
				t.Errorf("%s: gzip と元の表現の ETag が同じか空です: %q / %q", p, hdr.Get("ETag"), plain.Get("ETag"))
			}
		}
	}
}

func TestWebUIGzipOnlyWhenItHelps(t *testing.T) {
	h := newWebUIHandler(webUIFixture())
	cases := []struct {
		name string
		q    webUIRequest
	}{
		{"小さいファイル", webUIGet("/_next/static/chunks/tiny-0b1c2d.js", "Accept-Encoding", "gzip")},
		{"圧縮済みのフォント", webUIGet("/_next/static/media/geist-9c8d.woff2", "Accept-Encoding", "gzip")},
		{"アイコン", webUIGet("/favicon.ico", "Accept-Encoding", "gzip")},
		{"拡張子のないファイル", webUIGet("/robots", "Accept-Encoding", "gzip")},
		{"Accept-Encoding なし", webUIGet("/_next/static/chunks/app-3f9a1c.js")},
		{"gzip;q=0", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "gzip;q=0")},
		{"*;q=0", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "*;q=0")},
		{"gzip を断り * を許す", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "gzip;q=0, *")},
		{"br だけ", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "br")},
		{"identity", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "identity")},
		{"gzip の綴りの一部", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "xgzip, gzipx")},
		{"範囲の要求", webUIGet("/_next/static/chunks/app-3f9a1c.js", "Accept-Encoding", "gzip", "Range", "bytes=0-99")},
	}
	for _, c := range cases {
		_, hdr := serveWebUI(t, h, c.q.build())
		if got := hdr.Get("Content-Encoding"); got != "" {
			t.Errorf("%s: Content-Encoding=%q、want なし", c.name, got)
		}
	}
	// The identity reply of a file that has a gzip form must still say Vary, or
	// a shared cache could hand the identity bytes to a gzip client and back.
	_, hdr := serveWebUI(t, h, webUIGet("/_next/static/chunks/app-3f9a1c.js").build())
	if !strings.Contains(hdr.Get("Vary"), "Accept-Encoding") {
		t.Errorf("元の表現の応答に Vary: Accept-Encoding がありません: %q", hdr.Get("Vary"))
	}
}

// countingFS counts the bytes read from each file, to check that the handler
// keeps what it read instead of reading (and compressing) it on every request.
type countingFS struct {
	fs.FS
	mu    sync.Mutex
	reads map[string]int
}

func (c *countingFS) Open(name string) (fs.File, error) {
	f, err := c.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return &countingFile{File: f, fs: c, name: name}, nil
}

func (c *countingFS) add(name string, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads[name] += n
}

type countingFile struct {
	fs.File
	fs   *countingFS
	name string
}

func (f *countingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	f.fs.add(f.name, n)
	return n, err
}

func (f *countingFile) Seek(offset int64, whence int) (int64, error) {
	s, ok := f.File.(io.Seeker)
	if !ok {
		return 0, fmt.Errorf("seek できません: %s", f.name)
	}
	return s.Seek(offset, whence)
}

func (f *countingFile) ReadAt(p []byte, off int64) (int, error) {
	ra, ok := f.File.(io.ReaderAt)
	if !ok {
		return 0, fmt.Errorf("ReadAt できません: %s", f.name)
	}
	n, err := ra.ReadAt(p, off)
	f.fs.add(f.name, n)
	return n, err
}

// TestWebUIReadsEachFileOnce is the performance regression test: however many
// requests come in, each file's bytes are read from the file system at most
// once, so the gzip form is also made at most once. Unknown paths add no work
// beyond the shared index.html.
func TestWebUIReadsEachFileOnce(t *testing.T) {
	root := webUIFixture()
	cfs := &countingFS{FS: root, reads: map[string]int{}}
	h := newWebUIHandler(cfs)
	paths := []string{
		"/", "/dashboard/", "/dashboard/index.txt", "/login",
		"/_next/static/chunks/app-3f9a1c.js", "/_next/static/css/main-77aa01.css",
		"/_next/static/media/geist-9c8d.woff2", "/favicon.ico", "/robots",
	}
	for i := 0; i < 50; i++ {
		for _, p := range paths {
			for _, ae := range []string{"", "gzip"} {
				q := webUIGet(p, "Accept-Encoding", ae)
				if i%5 == 0 {
					q.Method = http.MethodHead
				}
				serveWebUI(t, h, q.build())
			}
		}
		serveWebUI(t, h, webUIGet(fmt.Sprintf("/unknown/%d", i), "Accept-Encoding", "gzip").build())
	}
	for name, n := range cfs.reads {
		if size := len(root[name].Data); n > size {
			t.Errorf("%s を %d バイト読みました（ファイルは %d バイト）。要求ごとに読み直しています", name, n, size)
		}
	}
}
