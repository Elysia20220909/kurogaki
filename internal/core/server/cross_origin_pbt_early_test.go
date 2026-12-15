package server

import (
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/quick"
)

// PR #46 (50ebde0, pre-fix compatible via Server.Handler()):
// Across all combinations of HTTP method, Sec-Fetch-Site, Origin, and Host,
// a request returns 403 iff method is NOT GET/HEAD/OPTIONS AND
//   (Sec-Fetch-Site is present and neither "same-origin" nor "none") OR
//   (Sec-Fetch-Site is absent, Origin is present, and its host:port != Host).

func TestCrossOriginProtectionMatrixProperty(t *testing.T) {
	handler := (&Server{jwtKey: []byte("cross-origin-pbt-key-32-bytes-00"), m: &Manager{}}).Handler()

	methods := []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}
	hosts := []string{"localhost:8787", "127.0.0.1:8787", "liminwall.example:9000", "localhost"}
	secFetchSites := []string{"", "same-origin", "none", "same-site", "cross-site", "unexpected"}

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(4601)),
	}
	prop := func(mIdx, hIdx, sfsIdx, origKind uint8) bool {
		method := methods[int(mIdx)%len(methods)]
		host := hosts[int(hIdx)%len(hosts)]
		sfs := secFetchSites[int(sfsIdx)%len(secFetchSites)]

		var origin string
		switch origKind % 7 {
		case 0:
			origin = ""
		case 1:
			origin = "http://" + host
		case 2:
			origin = "https://" + host
		case 3:
			origin = "http://localhost:3000"
		case 4:
			origin = "http://evil.example:8787"
		case 5:
			origin = "null"
		default:
			origin = "http://127.0.0.1:9999"
		}

		// Use /api/auth/init (exempt from requireAuth; with nil pg it returns 503 on POST and
		// 405 on other unsafe methods, never 403 on its own) and /api/health for GET/HEAD/OPTIONS.
		path := "/api/auth/init"
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			path = "/api/health"
		}

		r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(`{}`))
		r.Host = host
		r.Header.Set("Content-Type", "text/plain")
		if sfs != "" {
			r.Header.Set("Sec-Fetch-Site", sfs)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)

		// Compute expected 403 condition per http.CrossOriginProtection specification.
		safeMethod := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
		want403 := false
		if !safeMethod {
			if sfs != "" {
				want403 = sfs != "same-origin" && sfs != "none"
			} else if origin != "" {
				u, err := url.Parse(origin)
				want403 = err != nil || origin == "null" || u.Host != host
			}
		}

		got403 := rec.Code == http.StatusForbidden
		if got403 != want403 {
			t.Logf("method=%s host=%q sfs=%q origin=%q -> status=%d (got403=%v, want403=%v)",
				method, host, sfs, origin, rec.Code, got403, want403)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
