package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Browsers attach the liminwall_token cookie to requests from any port on the same host, so a page on
// another localhost port must not be able to drive state-changing API calls (or claim setup).
func TestCrossOriginWritesRejected(t *testing.T) {
	handler := (&Server{jwtKey: []byte("cross-origin-test-key"), m: &Manager{}}).Handler()
	for _, tc := range []struct {
		name, method, path string
		headers            map[string]string
		blocked            bool
	}{
		{"another port, fetch metadata", "POST", "/api/tools/custom/test", map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		{"another site, fetch metadata", "POST", "/api/auth/init", map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"another port, origin only", "POST", "/api/auth/init", map[string]string{"Origin": "http://localhost:3000"}, true},
		{"same origin", "POST", "/api/auth/init", map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"non-browser client", "POST", "/api/auth/init", nil, false},
		{"cross-site read", "GET", "/api/health", map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://localhost:8787"+tc.path, strings.NewReader(`{"kind":"command"}`))
			r.Header.Set("Content-Type", "text/plain")
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if got := w.Code == http.StatusForbidden; got != tc.blocked {
				t.Errorf("status %d, want blocked=%v", w.Code, tc.blocked)
			}
		})
	}
}
