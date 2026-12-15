//go:build localpagecheck

package traffic

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestLocalPageScope(t *testing.T) {
	const page = "http://liminwall-local-page.invalid:18080/index.html"
	const runner = "192.0.2.10:40000"
	ip := netip.MustParseAddr("192.0.2.10")
	for _, c := range []struct {
		name, method, url, peer string
		want                    bool
	}{
		{"fixed page", "GET", page, runner, true},
		{"another peer", "GET", page, "192.0.2.11:40000", false},
		{"post", "POST", page, runner, false},
		{"tunnel", "CONNECT", "liminwall-local-page.invalid:18080", runner, false},
		{"different port", "GET", "http://liminwall-local-page.invalid:80/index.html", runner, false},
		{"different host", "GET", "http://other.invalid:18080/index.html", runner, false},
		{"different path", "GET", page + "/next", runner, false},
		{"escaped path", "GET", "http://liminwall-local-page.invalid:18080/%69ndex.html", runner, false},
		{"query", "GET", page + "?next=/", runner, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.url, nil)
			r.RemoteAddr = c.peer
			if got := localPageRequest(r, ip); got != c.want {
				t.Errorf("allowed = %v, want %v", got, c.want)
			}
		})
	}
	r := httptest.NewRequest("GET", page, nil)
	r.RemoteAddr, r.Host = runner, "other.invalid"
	if localPageRequest(r, ip) {
		t.Error("mismatched Host accepted")
	}
}
