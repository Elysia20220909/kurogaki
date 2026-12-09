package enrich

import (
	"net/http"
	"testing"
)

// The probes go through the address proxy() returns. An address that names no proxy
// host (the server hands one out when the global egress proxy cannot be used: RFC 0006)
// or does not parse fails the probe. It never turns into a direct dial, and never into a
// dial to whatever listens on this machine's port 80 (net/http dials ":80" for a proxy
// URL without a host).
func TestProbeClientRefusesAProxyItCannotUse(t *testing.T) {
	for _, addr := range []string{"http://", "http://[::1"} {
		c := buildClient(func() string { return addr })
		req, _ := http.NewRequest("GET", "http://target.invalid/", nil)
		if u, err := c.Transport.(*http.Transport).Proxy(req); err == nil {
			t.Errorf("proxy %q: the probe would dial %v; want an error", addr, u)
		}
	}
	direct := buildClient(func() string { return "" })
	req, _ := http.NewRequest("GET", "http://target.invalid/", nil)
	if u, err := direct.Transport.(*http.Transport).Proxy(req); err != nil || u != nil {
		t.Fatalf("no proxy set: %v, %v; want a direct probe as before", u, err)
	}
}
