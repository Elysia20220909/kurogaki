package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// trustProxies sets TrustedProxies for one test. Tests that use it must not run in parallel.
func trustProxies(t *testing.T, prefixes ...string) {
	t.Helper()
	prev := TrustedProxies
	t.Cleanup(func() { TrustedProxies = prev })
	TrustedProxies = nil
	for _, p := range prefixes {
		TrustedProxies = append(TrustedProxies, netip.MustParsePrefix(p))
	}
}

// forwardedRequest is a login request from remote that carries the given X-Forwarded-For lines.
func forwardedRequest(remote string, forwardedFor ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	r.RemoteAddr = remote
	for _, v := range forwardedFor {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

// Issue #186: with no trusted proxy named, a forwarding header never changes the key, even
// when the connection comes from this host.
func TestLoginClientKeyIgnoresForwardedHeadersByDefault(t *testing.T) {
	trustProxies(t)
	for _, c := range []struct{ remote, want string }{
		{"127.0.0.1:1234", "127.0.0.1"},
		{"10.0.0.5:1234", "10.0.0.5"},
		{"[::1]:1234", "::/64"},
	} {
		r := forwardedRequest(c.remote, "203.0.113.9")
		r.Header.Set("X-Real-IP", "203.0.113.9")
		r.Header.Set("Forwarded", "for=203.0.113.9")
		if got := loginClientKey(r); got != c.want {
			t.Errorf("loginClientKey(%q) = %q, want %q", c.remote, got, c.want)
		}
	}
}

// A connection from a trusted proxy is counted against the client the proxy names.
func TestLoginClientKeyUsesForwardedAddrFromTrustedProxy(t *testing.T) {
	trustProxies(t, "127.0.0.1/32", "10.0.0.0/8")
	for _, c := range []struct{ remote, forwarded, want string }{
		{"127.0.0.1:1234", "203.0.113.9", "203.0.113.9"},
		{"127.0.0.1:1234", "198.51.100.7", "198.51.100.7"},
		{"10.1.2.3:1234", " 203.0.113.9 ", "203.0.113.9"},
		{"[::ffff:127.0.0.1]:1234", "203.0.113.9", "203.0.113.9"},
		{"127.0.0.1:1234", "203.0.113.9:51234", "203.0.113.9"},
	} {
		if got := loginClientKey(forwardedRequest(c.remote, c.forwarded)); got != c.want {
			t.Errorf("loginClientKey(%q, XFF %q) = %q, want %q", c.remote, c.forwarded, got, c.want)
		}
	}
}

// Anyone can write the header, so a peer outside the trusted ranges cannot pick its own key.
func TestLoginClientKeyIgnoresForwardedHeaderFromUntrustedPeer(t *testing.T) {
	trustProxies(t, "127.0.0.1/32", "10.0.0.0/8")
	for _, c := range []struct{ remote, want string }{
		{"192.0.2.1:1234", "192.0.2.1"},
		{"127.0.0.2:1234", "127.0.0.2"},
		{"11.0.0.1:1234", "11.0.0.1"},
		{"[2001:db8:1:2::1]:1234", "2001:db8:1:2::/64"},
	} {
		if got := loginClientKey(forwardedRequest(c.remote, "203.0.113.9")); got != c.want {
			t.Errorf("loginClientKey(%q) = %q, want %q", c.remote, got, c.want)
		}
	}
}

// Each proxy appends the address it saw, so only the right end of the header is trustworthy:
// the client is the first address from the right that is not a trusted proxy. Whatever the
// client wrote itself sits to the left of that and is never read.
func TestLoginClientKeyCountsForwardedHopsFromTheRight(t *testing.T) {
	trustProxies(t, "127.0.0.1/32", "10.0.0.0/8")
	for _, c := range []struct {
		name      string
		forwarded []string
		want      string
	}{
		{"a spoofed entry on the left", []string{"198.51.100.200, 203.0.113.9"}, "203.0.113.9"},
		{"two proxies in a row", []string{"203.0.113.9, 10.0.0.7"}, "203.0.113.9"},
		{"a spoofed entry and two proxies", []string{"198.51.100.200, 203.0.113.9, 10.0.0.7"}, "203.0.113.9"},
		{"a spoofed trusted address on the left", []string{"10.9.9.9, 203.0.113.9"}, "203.0.113.9"},
		{"several header lines", []string{"198.51.100.200", "203.0.113.9", "10.0.0.7"}, "203.0.113.9"},
		{"unreadable text on the left", []string{"unknown, 203.0.113.9"}, "203.0.113.9"},
	} {
		if got := loginClientKey(forwardedRequest("127.0.0.1:1234", c.forwarded...)); got != c.want {
			t.Errorf("%s: loginClientKey = %q, want %q", c.name, got, c.want)
		}
	}
}

// When the header gives no usable client, the key is the connection address, as without a proxy.
func TestLoginClientKeyFallsBackToTheConnectionAddr(t *testing.T) {
	trustProxies(t, "127.0.0.1/32", "10.0.0.0/8")
	for _, c := range []struct {
		name      string
		forwarded []string
	}{
		{"no header", nil},
		{"an empty header", []string{""}},
		{"text that is not an address", []string{"unknown"}},
		{"unreadable text on the right", []string{"203.0.113.9, unknown"}},
		{"unreadable text behind a proxy", []string{"203.0.113.9, _hidden, 10.0.0.7"}},
		{"a trailing comma", []string{"203.0.113.9,"}},
		{"only trusted proxies", []string{"10.0.0.7, 10.0.0.8"}},
	} {
		if got := loginClientKey(forwardedRequest("127.0.0.1:1234", c.forwarded...)); got != "127.0.0.1" {
			t.Errorf("%s: loginClientKey = %q, want the connection address", c.name, got)
		}
	}
}

// A forwarded address is normalised like a connection address: IPv6 by /64, IPv4-mapped as IPv4.
func TestLoginClientKeyGroupsForwardedIPv6By64(t *testing.T) {
	trustProxies(t, "::1/128", "fd00::/8")
	for _, c := range []struct{ forwarded, want string }{
		{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:bbbb::2", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		{"[2001:db8:1:2:aaaa::1]:443", "2001:db8:1:2::/64"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"fe80::1%eth0", "fe80::/64"},
		{"2001:db8:1:2::1, fd00::7", "2001:db8:1:2::/64"},
	} {
		if got := loginClientKey(forwardedRequest("[::1]:1234", c.forwarded)); got != c.want {
			t.Errorf("loginClientKey(XFF %q) = %q, want %q", c.forwarded, got, c.want)
		}
	}
}

// Issue #186: behind a trusted proxy, one client's failures do not lock out another client.
func TestLoginLimiterBehindTrustedProxyLocksOutOnlyTheOffender(t *testing.T) {
	trustProxies(t, "127.0.0.1/32")
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	attacker := forwardedRequest("127.0.0.1:1234", "203.0.113.9")
	admin := forwardedRequest("127.0.0.1:5678", "198.51.100.7")
	for i := range loginFreeAttempts {
		if _, ok := l.acquire(loginClientKey(attacker), now); !ok {
			t.Fatalf("attempt %d refused early", i+1)
		}
	}
	if _, ok := l.acquire(loginClientKey(attacker), now); ok {
		t.Fatal("the offender is not locked out")
	}
	if _, ok := l.acquire(loginClientKey(admin), now); !ok {
		t.Fatal("another client behind the same proxy is locked out")
	}
}

func TestParseTrustedProxies(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{" , ", nil},
		{"127.0.0.1", []string{"127.0.0.1/32"}},
		{"::1", []string{"::1/128"}},
		{" 127.0.0.1 , 10.0.0.0/8,fd00::/8, ", []string{"127.0.0.1/32", "10.0.0.0/8", "fd00::/8"}},
		{"10.1.2.3/8", []string{"10.0.0.0/8"}},
	} {
		got, err := ParseTrustedProxies(c.in)
		if err != nil {
			t.Errorf("ParseTrustedProxies(%q): %v", c.in, err)
			continue
		}
		var text []string
		for _, p := range got {
			text = append(text, p.String())
		}
		if strings.Join(text, " ") != strings.Join(c.want, " ") {
			t.Errorf("ParseTrustedProxies(%q) = %v, want %v", c.in, text, c.want)
		}
	}
}

// A value that cannot be read stops the start: dropping it silently would leave everyone
// behind the proxy on one limit, which is the fault the setting exists to fix.
func TestParseTrustedProxiesRejectsUnreadableValues(t *testing.T) {
	for _, in := range []string{
		"proxy.example.com",
		"10.0.0.0/33",
		"10.0.0.1/",
		"10.0.0.1-10.0.0.9",
		"127.0.0.1 10.0.0.1",
		"127.0.0.1,nonsense",
		"fe80::1%eth0",
		"::ffff:10.0.0.0/104",
		"::ffff:10.0.0.1",
		"*",
	} {
		got, err := ParseTrustedProxies(in)
		if err == nil {
			t.Errorf("ParseTrustedProxies(%q) = %v, want an error", in, got)
			continue
		}
		if !strings.Contains(err.Error(), TrustedProxiesVar) {
			t.Errorf("ParseTrustedProxies(%q): the error does not name %s: %v", in, TrustedProxiesVar, err)
		}
		assertJapaneseError(t, in, err.Error())
	}
}

// A range that covers every address stops the start: every client could then write
// X-Forwarded-For and pick the address it is counted against, so the limit would bind nobody.
func TestParseTrustedProxiesRejectsEveryAddress(t *testing.T) {
	for _, in := range []string{
		"0.0.0.0/0",
		"::/0",
		"10.1.2.3/0",
		"2001:db8::1/0",
		"10.0.0.5, ::/0",
	} {
		got, err := ParseTrustedProxies(in)
		if err == nil {
			t.Errorf("ParseTrustedProxies(%q) = %v, want an error", in, got)
			continue
		}
		if !strings.Contains(err.Error(), TrustedProxiesVar) {
			t.Errorf("ParseTrustedProxies(%q): the error does not name %s: %v", in, TrustedProxiesVar, err)
		}
		assertJapaneseError(t, in, err.Error())
	}
}
