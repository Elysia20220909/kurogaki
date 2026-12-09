package torpolicy

import (
	"net/url"
	"strings"
	"testing"
)

// Invariant I-T5: for schemed URLs with a non-colon host, HostIsOnion(rawURL) matches HostIsOnion(url.Parse(rawURL).Hostname()).
func FuzzInvHostIsOnionVsURLParse(f *testing.F) {
	for _, s := range []string{
		"http://a.onion/",
		"http://u:p@a.onion:80/x",
		"https://x.com/?a.onion",
		"http://a.onion.@x/",
		"http://[::1]/a.onion",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || !strings.Contains(raw, "://") {
			return
		}
		if strings.Contains(u.Hostname(), ":") {
			return
		}
		if a, b := HostIsOnion(raw), HostIsOnion(u.Hostname()); a != b {
			t.Fatalf("HostIsOnion(raw)=%v but HostIsOnion(url.Hostname()=%q)=%v for %q", a, u.Hostname(), b, raw)
		}
	})
}
