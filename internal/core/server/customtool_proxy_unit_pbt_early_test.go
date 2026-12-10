package server

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/quick"

	actool "github.com/Autumn-27/norma/tool"
)

// PR #62 (HEAD unit properties for httpProxyTransport, sessionRecordingProxy, and sessionEnv):
// - Any scheme (http/https), port, IPv4, hostname, or bracketed IPv6 ProxyAddr is preserved verbatim
//   without double-prefixing a scheme.
// - sessionEnv always returns the last entry for a repeated variable name.
// - sessionRecordingProxy returns non-empty only when both HTTPS_PROXY and SSL_CERT_FILE are non-empty.

func TestHTTPProxyTransportArbitraryProxyAddrProperty(t *testing.T) {
	schemes := []string{"http", "https"}
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6203)),
	}
	prop := func(seed int64, schemeIdx, hostKind uint8, port uint16) bool {
		rng := rand.New(rand.NewSource(seed))
		scheme := schemes[int(schemeIdx)%len(schemes)]
		p := 1 + int(port%65534)

		var hostPort string
		switch hostKind % 4 {
		case 0: // IPv4
			hostPort = fmt.Sprintf("%d.%d.%d.%d:%d", 1+rng.Intn(223), rng.Intn(256), rng.Intn(256), 1+rng.Intn(254), p)
		case 1: // Bracketed IPv6
			hostPort = fmt.Sprintf("[2001:db8::%x]:%d", 1+rng.Intn(0xffff), p)
		case 2: // Bracketed IPv6 loopback
			hostPort = fmt.Sprintf("[::1]:%d", p)
		default: // Hostname
			hostPort = fmt.Sprintf("proxy%d.internal:%d", rng.Intn(500), p)
		}
		addr := scheme + "://" + hostPort

		s := &Server{m: &Manager{globalProxy: addr}}
		tr := s.httpProxyTransport(httpExec{UseRecordingProxy: true}, nil)
		if tr == nil || tr.Proxy == nil {
			t.Logf("httpProxyTransport returned nil for ProxyAddr=%q", addr)
			return false
		}
		req := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)
		gotURL, err := tr.Proxy(req)
		if err != nil || gotURL == nil {
			t.Logf("tr.Proxy failed for ProxyAddr=%q: err=%v", addr, err)
			return false
		}
		if gotURL.String() != addr {
			t.Logf("proxy URL = %q, want %q", gotURL.String(), addr)
			return false
		}
		if strings.Contains(gotURL.String(), "://http://") || strings.Contains(gotURL.String(), "://https://") {
			t.Logf("double scheme detected in %q", gotURL.String())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestSessionEnvAndRecordingProxyProperty(t *testing.T) {
	names := []string{"HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "OTHER_VAR", "FOO"}
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6204)),
	}
	prop := func(seed int64, n uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		count := int(n % 20)
		env := make([]string, 0, count)
		expected := map[string]string{}
		for i := range count {
			k := names[rng.Intn(len(names))]
			var v string
			if rng.Intn(5) == 0 {
				v = "" // empty override clears earlier value
			} else {
				v = fmt.Sprintf("val-%d-%d", i, rng.Intn(1000))
			}
			env = append(env, k+"="+v)
			expected[k] = v
		}
		tc := &actool.ToolContext{Env: env}

		for _, k := range names {
			if got := sessionEnv(tc, k); got != expected[k] {
				t.Logf("sessionEnv(%q) = %q, want %q (env=%v)", k, got, expected[k], env)
				return false
			}
		}

		gotProxy, gotCA := sessionRecordingProxy(tc)
		wantProxy, wantCA := expected["HTTPS_PROXY"], expected["SSL_CERT_FILE"]
		if wantProxy == "" || wantCA == "" {
			if gotProxy != "" || gotCA != "" {
				t.Logf("sessionRecordingProxy = (%q, %q), want empty when either is missing (env=%v)", gotProxy, gotCA, env)
				return false
			}
		} else {
			if gotProxy != wantProxy || gotCA != wantCA {
				t.Logf("sessionRecordingProxy = (%q, %q), want (%q, %q)", gotProxy, gotCA, wantProxy, wantCA)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
