package runner

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func proxyHostAsUsed(v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if u2, err2 := url.Parse("http://" + v); err2 == nil {
			u = u2
		} else {
			return "", false
		}
	}
	return u.Hostname(), true
}

func loopbackName(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// Invariant: forwardEnv only forwards allowlisted or TOOL_* variables, and only forwards
// proxy variables pointing to loopback.
func FuzzForwardEnvNeverSendsForeignProxy(f *testing.F) {
	f.Add("HTTP_PROXY", "http://user:pw@127.0.0.1:8080")
	f.Add("https_proxy", "localhost:3128")
	f.Add("ALL_PROXY", "socks5://[::ffff:127.0.0.1]:1080")
	f.Add("HTTPS_PROXY", "http://127.0.0.1@evil.example:80")
	f.Add("SECRET", "x")
	f.Fuzz(func(t *testing.T, k, v string) {
		kv := k + "=" + v
		out := forwardEnv([]string{kv, "PATH=/bin", "LIMINWALL_SECRET=s"})
		for _, o := range out {
			if o != kv {
				t.Fatalf("forwarded something not given or not allowed: %q", o)
			}
			key, val, _ := strings.Cut(o, "=")
			if proxyNames[key] {
				h, ok := proxyHostAsUsed(val)
				if ok && h != "" && !loopbackName(h) {
					t.Fatalf("forwarded proxy %q whose host as used is %q", val, h)
				}
			} else if !forwardNames[key] && !strings.HasPrefix(key, "TOOL_") {
				t.Fatalf("forwarded key %q", key)
			}
		}
	})
}

// Invariant: InSandbox fails closed for unparseable addresses and matches netip containment.
func FuzzInSandboxFailsClosed(f *testing.F) {
	f.Add("10.1.2.3:5", "10.0.0.0/8")
	f.Add("[::ffff:10.1.2.3]:5", "10.0.0.0/8")
	f.Add("[fe80::1%eth0]:5", "fe80::/10")
	f.Add("garbage", "172.16.0.0/12")
	f.Fuzz(func(t *testing.T, remote, cidr string) {
		_, sandbox, err := net.ParseCIDR(cidr)
		if err != nil {
			return
		}
		got := InSandbox(remote, sandbox)
		ap, perr := netip.ParseAddrPort(remote)
		if perr != nil {
			host, _, serr := net.SplitHostPort(remote)
			if !got && (serr != nil || net.ParseIP(host) == nil) {
				t.Fatalf("unreadable %q allowed", remote)
			}
			return
		}
		pfx, _ := netip.ParsePrefix(sandbox.String())
		inside := pfx.Contains(ap.Addr().Unmap().WithZone("")) || pfx.Contains(ap.Addr().WithZone(""))
		if inside && !got {
			t.Fatalf("%q is inside %s but not treated as sandbox", remote, sandbox)
		}
	})
}

// Invariant: commandEnv with a run home emits exactly one HOME and TMPDIR and strips homeRedirects.
func FuzzCommandEnvOneHome(f *testing.F) {
	f.Add("HOME=/root", "XDG_CONFIG_HOME=/x", "/data/tasks/1/.liminwall-home")
	f.Fuzz(func(t *testing.T, a, b, home string) {
		if home == "" {
			return
		}
		env := commandEnv([]string{a, "HOME=/root"}, []string{b, "TMPDIR=/tmp"}, home)
		homes, tmps := 0, 0
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			switch {
			case k == "HOME":
				homes++
				if v != home {
					t.Fatalf("HOME=%q", v)
				}
			case k == "TMPDIR":
				tmps++
			case homeRedirects[k]:
				t.Fatalf("redirect kept: %q", kv)
			}
		}
		if homes != 1 || tmps != 1 {
			t.Fatalf("homes=%d tmps=%d in %q", homes, tmps, env)
		}
	})
}
