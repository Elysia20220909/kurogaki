package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"testing/quick"
)

// legacyWebUIHandler is the embedded-frontend handler exactly as it was before
// caching and compression were added. The differential tests below compare the
// current handler with it: whatever the request, the decoded body, the status,
// the redirect target and the content type must stay the same.
func legacyWebUIHandler(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		for _, cand := range []string{p, p + "/index.html", p + ".html"} {
			if legacyServeFileIfExists(w, r, root, cand) {
				return
			}
		}
		http.ServeFileFS(w, r, root, "index.html")
	})
}

func legacyServeFileIfExists(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	st, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil || st.IsDir() {
		return false
	}
	http.ServeFileFS(w, r, fsys, name)
	return true
}

// webUIFixture mimics the shape of `next build` static export output: per-route
// index.html and index.txt, hashed assets under _next/static, small and binary
// files, and a file without an extension (its type is sniffed).
func webUIFixture() fstest.MapFS {
	html := func(title string) []byte {
		return []byte("<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" +
			strings.Repeat("<div class=\"row\">"+title+" の行です</div>", 120) + "</body></html>")
	}
	js := []byte(strings.Repeat("(self.webpackChunk=self.webpackChunk||[]).push([[1],{42:function(e,t,n){n.d(t,{a:function(){return r}})}}]);\n", 80))
	return fstest.MapFS{
		"index.html":                         {Data: html("top")},
		"404.html":                           {Data: html("not found")},
		"login/index.html":                   {Data: html("login")},
		"login/index.txt":                    {Data: []byte(strings.Repeat("1:I[\"chunk\",[],\"default\"]\n", 90))},
		"dashboard/index.html":               {Data: html("dashboard")},
		"dashboard/index.txt":                {Data: []byte(strings.Repeat("2:{\"page\":\"dashboard\"}\n", 90))},
		"_next/static/chunks/app-3f9a1c.js":  {Data: js},
		"_next/static/chunks/tiny-0b1c2d.js": {Data: []byte("console.log(1)")},
		"_next/static/css/main-77aa01.css":   {Data: []byte(strings.Repeat(".row{display:flex;gap:4px;padding:2px 8px}\n", 60))},
		"_next/static/media/geist-9c8d.woff2": {Data: append([]byte("wOF2"),
			bytes.Repeat([]byte{0x00, 0x91, 0x3c, 0xfe, 0x10}, 600)...)},
		"_next/static/b1d-xyz/_buildManifest.js": {Data: []byte("self.__BUILD_MANIFEST={};" + strings.Repeat(" ", 2000))},
		"favicon.ico":                            {Data: append([]byte{0, 0, 1, 0}, bytes.Repeat([]byte{0x7f, 0x01}, 1500)...)},
		"robots":                                 {Data: []byte(strings.Repeat("User-agent: *\nDisallow:\n", 80))},
		"assets/nested/data.json":                {Data: []byte("{\"items\":[" + strings.Repeat("{\"id\":1,\"name\":\"x\"},", 100) + "{}]}")},
		// Text formats the gzip list covers but Go's built-in MIME table may not
		// know: their type is sniffed, and must be sniffed from the plain bytes.
		"_next/static/chunks/app-3f9a1c.js.map": {Data: []byte("{\"version\":3,\"mappings\":\"" + strings.Repeat("AAAA,CAAC;", 200) + "\"}")},
		"site.webmanifest":                      {Data: []byte("{\"name\":\"Liminwall\",\"icons\":[" + strings.Repeat("{\"src\":\"/i.png\"},", 80) + "{}]}")},
	}
}

type webUIResult struct {
	Code         int
	Location     string
	ContentType  string
	ContentRange string
	Body         []byte
}

// serveWebUI runs one request and returns the response with the body decoded,
// so a gzip response compares equal to the identity response it encodes.
func serveWebUI(t *testing.T, h http.Handler, req *http.Request) (webUIResult, http.Header) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.Bytes()
	if rec.Header().Get("Content-Encoding") == "gzip" && len(body) > 0 {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("gzip の応答を読めません: %v", err)
		}
		body, err = io.ReadAll(zr)
		if err != nil {
			t.Fatalf("gzip の応答を展開できません: %v", err)
		}
	}
	// A multi-range reply picks a random boundary per response; compare it as a
	// fixed word so only the parts themselves are compared.
	ctype := rec.Header().Get("Content-Type")
	if _, boundary, ok := strings.Cut(ctype, "boundary="); ok && strings.HasPrefix(ctype, "multipart/byteranges") {
		ctype = strings.Replace(ctype, boundary, "BOUNDARY", 1)
		body = bytes.ReplaceAll(body, []byte(boundary), []byte("BOUNDARY"))
	}
	return webUIResult{
		Code:         rec.Code,
		Location:     rec.Header().Get("Location"),
		ContentType:  ctype,
		ContentRange: rec.Header().Get("Content-Range"),
		Body:         body,
	}, rec.Header()
}

type webUIRequest struct {
	Method         string
	Path           string
	RawQuery       string
	AcceptEncoding string
	Range          string
}

func (q webUIRequest) build() *http.Request {
	req := httptest.NewRequest(q.Method, "/", nil)
	req.URL.Path = q.Path
	req.URL.RawQuery = q.RawQuery
	req.RequestURI = ""
	if q.AcceptEncoding != "" {
		req.Header.Set("Accept-Encoding", q.AcceptEncoding)
	}
	if q.Range != "" {
		req.Header.Set("Range", q.Range)
	}
	return req
}

var (
	webUISegments = []string{
		"", ".", "..", "index.html", "index", "index.txt", "login", "dashboard", "_next", "static",
		"chunks", "app-3f9a1c.js", "tiny-0b1c2d.js", "css", "main-77aa01.css", "media",
		"geist-9c8d.woff2", "favicon.ico", "robots", "assets", "nested", "data.json", "404",
		"nope", "b1d-xyz", "_buildManifest.js", "app-3f9a1c.js.map", "site.webmanifest", "a b", "..\\x", "%2e%2e",
	}
	webUIAcceptEncodings = []string{"", "gzip", "gzip, deflate, br", "br", "gzip;q=0", "identity", "*", "GZIP", "deflate, gzip;q=0.5"}
	webUIRanges          = []string{"", "", "", "bytes=0-9", "bytes=10-", "bytes=-5", "bytes=0-1,4-6", "bytes=999999-"}
	webUIQueries         = []string{"", "", "_rsc=abc", "x=1&y=2"}
)

// Generate builds request paths out of the fixture's own names so most of them
// hit real files, directories, fallbacks, redirects and `..` rejections.
func (webUIRequest) Generate(r *rand.Rand, _ int) reflect.Value {
	n := r.Intn(5)
	segs := make([]string, n)
	for i := range segs {
		segs[i] = webUISegments[r.Intn(len(webUISegments))]
	}
	p := "/" + strings.Join(segs, "/")
	if r.Intn(4) == 0 {
		p += "/"
	}
	if r.Intn(8) == 0 {
		p = "/" + p
	}
	method := http.MethodGet
	if r.Intn(5) == 0 {
		method = http.MethodHead
	}
	return reflect.ValueOf(webUIRequest{
		Method:         method,
		Path:           p,
		RawQuery:       webUIQueries[r.Intn(len(webUIQueries))],
		AcceptEncoding: webUIAcceptEncodings[r.Intn(len(webUIAcceptEncodings))],
		Range:          webUIRanges[r.Intn(len(webUIRanges))],
	})
}

func checkWebUIMatchesLegacy(t *testing.T, cur, old http.Handler, q webUIRequest) bool {
	t.Helper()
	got, _ := serveWebUI(t, cur, q.build())
	want, _ := serveWebUI(t, old, q.build())
	if !reflect.DeepEqual(got, want) {
		t.Errorf("旧実装と応答が違います: %+v\n  今: code=%d loc=%q type=%q range=%q body=%d バイト\n  旧: code=%d loc=%q type=%q range=%q body=%d バイト",
			q, got.Code, got.Location, got.ContentType, got.ContentRange, len(got.Body),
			want.Code, want.Location, want.ContentType, want.ContentRange, len(want.Body))
		return false
	}
	return true
}

// TestWebUIHandlerMatchesLegacy is the differential test: random requests over
// the fixture get the same status, redirect, type and (decoded) body from the
// current handler as from the legacy one. Both handlers live for the whole run,
// so a cache that served one request's bytes to another would show up here.
func TestWebUIHandlerMatchesLegacy(t *testing.T) {
	root := webUIFixture()
	cur, old := newWebUIHandler(root), legacyWebUIHandler(root)
	prop := func(q webUIRequest) bool { return checkWebUIMatchesLegacy(t, cur, old, q) }
	if err := quick.Check(prop, &quick.Config{MaxCount: 3000, Rand: rand.New(rand.NewSource(20261205))}); err != nil {
		t.Fatal(err)
	}
}

// FuzzWebUIHandlerMatchesLegacy runs the same comparison on arbitrary paths and
// headers (`go test -fuzz FuzzWebUIHandlerMatchesLegacy ./server`).
func FuzzWebUIHandlerMatchesLegacy(f *testing.F) {
	seeds := []webUIRequest{
		{http.MethodGet, "/", "", "gzip", ""},
		{http.MethodGet, "/dashboard/", "_rsc=1", "gzip, br", ""},
		{http.MethodGet, "/dashboard/index.html", "a=b", "gzip", ""},
		{http.MethodGet, "/_next/static/chunks/app-3f9a1c.js", "", "gzip", "bytes=0-9"},
		{http.MethodGet, "/_next/static/chunks/missing.js", "", "gzip", ""},
		{http.MethodHead, "/login", "", "gzip;q=0", ""},
		{http.MethodGet, "/../etc/passwd", "", "", ""},
		{http.MethodGet, "/robots", "", "*", ""},
	}
	for _, s := range seeds {
		f.Add(s.Method == http.MethodHead, s.Path, s.RawQuery, s.AcceptEncoding, s.Range)
	}
	root := webUIFixture()
	cur, old := newWebUIHandler(root), legacyWebUIHandler(root)
	f.Fuzz(func(t *testing.T, head bool, p, rawQuery, acceptEncoding, rng string) {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") ||
			strings.ContainsAny(rawQuery+acceptEncoding+rng, "\x00\r\n") {
			t.Skip("HTTP の要求として届かない値")
		}
		method := http.MethodGet
		if head {
			method = http.MethodHead
		}
		checkWebUIMatchesLegacy(t, cur, old, webUIRequest{method, p, rawQuery, acceptEncoding, rng})
	})
}
