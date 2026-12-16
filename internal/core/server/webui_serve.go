package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Files under _next/static carry a content hash in their path (chunks, CSS,
	// fonts, and the per-build manifest directory), so a name never points at
	// different bytes and the browser can keep them for a year.
	webUIImmutableCache = "public, max-age=31536000, immutable"
	// Pages, RSC payloads (index.txt) and unhashed files keep their names across
	// releases; the browser asks again every time and gets a 304 via the ETag.
	webUIRevalidateCache = "no-cache"
	// Below this size gzip saves too little to be worth the extra header bytes.
	webUIGzipMinSize = 1024
)

// webUIGzipExts lists the text formats the static export produces. Fonts,
// images and other binary files are already compressed or gain nothing.
var webUIGzipExts = map[string]bool{
	".html": true, ".js": true, ".mjs": true, ".css": true, ".txt": true,
	".json": true, ".svg": true, ".map": true, ".xml": true, ".webmanifest": true,
}

// webUIHandler serves the statically-exported frontend in root. It lives outside
// the embedui build tag so the default build (and CI) compiles and tests it;
// webui_embed.go only hands it the embedded files. Serves the exported per-route
// index.html files and falls back to index.html so client-side routing still
// resolves unknown paths.
//
// root is the build output and never changes while the process runs, so each
// file is read, hashed and (when worthwhile) gzipped once, then served from
// memory. Only files root really has are kept, so the memory is bounded by the
// build output, whatever paths clients ask for. Nothing here depends on the
// requester: the bytes are public build output with no secrets or reflected
// input, which is also why compressing them does not open a BREACH-style oracle
// (API responses never pass through this handler).
type webUIHandler struct {
	root fs.FS

	mu     sync.Mutex
	assets map[string]*webUIAsset
}

type webUIAsset struct {
	once   sync.Once
	err    error
	ctype  string
	plain  []byte
	etag   string
	gz     []byte // nil when the file is not worth compressing
	gzETag string
}

func newWebUIHandler(root fs.FS) http.Handler {
	return &webUIHandler{root: root, assets: map[string]*webUIAsset{}}
}

func (h *webUIHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The two checks http.ServeFileFS made before serving any file.
	if containsDotDot(r.URL.Path) {
		http.Error(w, "invalid URL path", http.StatusBadRequest)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/index.html") {
		localRedirect(w, r, "./")
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if p == "" || p == "." {
		p = "index.html"
	}
	// 1) exact file (assets: _next/*, favicon.ico, ...)
	// 2) route dir → <p>/index.html (trailingSlash export)
	// 3) <p>.html
	// 4) SPA 兜底 → index.html（交给客户端路由）
	name := "index.html"
	if fs.ValidPath(p) && !strings.ContainsRune(p, '\\') {
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if isRegularFile(h.root, cand) {
				name = cand
				break
			}
		}
	}
	h.serve(w, r, name)
}

func (h *webUIHandler) serve(w http.ResponseWriter, r *http.Request, name string) {
	a := h.asset(name)
	if a.err != nil {
		msg, code := webUIError(a.err)
		http.Error(w, msg, code)
		return
	}
	hdr := w.Header()
	// Keyed on the file actually served: a missing chunk that falls back to
	// index.html gets the HTML's policy, not the chunk URL's.
	if strings.HasPrefix(name, "_next/static/") {
		hdr.Set("Cache-Control", webUIImmutableCache)
	} else {
		hdr.Set("Cache-Control", webUIRevalidateCache)
	}
	hdr.Set("Content-Type", a.ctype)
	body, etag := a.plain, a.etag
	if a.gz != nil {
		hdr.Add("Vary", "Accept-Encoding")
		// A range addresses the identity bytes the client may already hold.
		if r.Header.Get("Range") == "" && acceptsGzip(r.Header.Values("Accept-Encoding")) {
			body, etag = a.gz, a.gzETag
			hdr.Set("Content-Encoding", "gzip")
		}
	}
	hdr.Set("ETag", etag)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}

// asset returns the cached form of name, loading it on first use. Callers pass
// only names that exist in root (or the index.html fallback).
func (h *webUIHandler) asset(name string) *webUIAsset {
	h.mu.Lock()
	a := h.assets[name]
	if a == nil {
		a = &webUIAsset{}
		h.assets[name] = a
	}
	h.mu.Unlock()
	a.once.Do(func() { a.load(h.root, name) })
	return a
}

func (a *webUIAsset) load(root fs.FS, name string) {
	data, err := fs.ReadFile(root, name)
	if err != nil {
		a.err = err
		return
	}
	a.plain = data
	sum := sha256.Sum256(data)
	tag := hex.EncodeToString(sum[:16])
	a.etag = `"` + tag + `"`
	// Same rule http.ServeContent applies: the extension, else sniff the bytes.
	// Set explicitly so the gzip form is not sniffed as a binary blob.
	a.ctype = mime.TypeByExtension(path.Ext(name))
	if a.ctype == "" {
		a.ctype = http.DetectContentType(data[:min(len(data), 512)])
	}
	if len(data) < webUIGzipMinSize || !webUIGzipExts[strings.ToLower(path.Ext(name))] {
		return
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression) // the level is valid
	if _, err := zw.Write(data); err != nil {
		return
	}
	if err := zw.Close(); err != nil || buf.Len() >= len(data) {
		return
	}
	a.gz = buf.Bytes()
	a.gzETag = `"` + tag + `-gz"`
}

// acceptsGzip reports whether the Accept-Encoding values allow a gzip reply
// (RFC 9110 §12.5.3): an explicit gzip entry decides, else `*`; q=0 refuses.
func acceptsGzip(values []string) bool {
	gzipQ, anyQ := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			q := 1.0
			for _, param := range strings.Split(params, ";") {
				k, val, ok := strings.Cut(param, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					parsed, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
					if err != nil {
						parsed = 0
					}
					q = parsed
				}
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip":
				gzipQ = q
			case "*":
				anyQ = q
			}
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return anyQ > 0
}

// isRegularFile reports whether name exists in fsys and is not a directory.
func isRegularFile(fsys fs.FS, name string) bool {
	if !fs.ValidPath(name) || strings.ContainsRune(name, '\\') {
		return false
	}
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	st, statErr := f.Stat()
	_ = f.Close()
	return statErr == nil && !st.IsDir()
}

// webUIError maps a read error the way http.ServeFileFS does.
func webUIError(err error) (string, int) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "404 page not found", http.StatusNotFound
	case errors.Is(err, fs.ErrPermission):
		return "403 Forbidden", http.StatusForbidden
	default:
		return "500 Internal Server Error", http.StatusInternalServerError
	}
}

// containsDotDot is net/http's check for a ".." path element (either slash).
func containsDotDot(v string) bool {
	if !strings.Contains(v, "..") {
		return false
	}
	for _, ent := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
		if ent == ".." {
			return true
		}
	}
	return false
}

// localRedirect is net/http's relative redirect for ".../index.html" → "./".
func localRedirect(w http.ResponseWriter, r *http.Request, newPath string) {
	if q := r.URL.RawQuery; q != "" {
		newPath += "?" + q
	}
	w.Header().Set("Location", newPath)
	w.WriteHeader(http.StatusMovedPermanently)
}
