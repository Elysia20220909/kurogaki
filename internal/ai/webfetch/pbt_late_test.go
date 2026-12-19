package webfetch

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// #178 property: with any non-empty Proxy config and any URL (including paths/queries with
// eof, connection reset, http2, tls: keywords), proxy failures (CONNECT refusal, abrupt close,
// unusable proxy address, broken HTTP/2 / TLS stream) NEVER trigger a direct fetch to the target.
// Also newFetchClient sets a non-nil Transport.Proxy returning non-nil for any valid Proxy, and
// invalid/hostless Proxy configs fail before dialing.
func TestPBT178ProxyFailureNeverFallsBackToDirect(t *testing.T) {
	var httpHits atomic.Int32
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpHits.Add(1)
		w.Write([]byte("direct-http-hit"))
	}))
	t.Cleanup(httpTarget.Close)

	var httpsHits atomic.Int32
	httpsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpsHits.Add(1)
		w.Write([]byte("direct-https-hit"))
	}))
	t.Cleanup(httpsTarget.Close)

	// Proxy 1: refuses CONNECT and plain HTTP with 403.
	refuseProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "blocked by proxy", http.StatusForbidden)
	}))
	t.Cleanup(refuseProxy.Close)

	// Proxy 2: immediately closes the TCP connection (EOF / connection reset).
	dropLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropLn.Close() })
	go func() {
		for {
			c, err := dropLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dropProxyURL := "http://" + dropLn.Addr().String()

	// Proxy 3: answers CONNECT 200 then writes invalid TLS / HTTP2-like garbage and closes.
	garbledLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { garbledLn.Close() })
	go func() {
		for {
			c, err := garbledLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 && strings.HasPrefix(string(buf[:n]), "CONNECT ") {
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
				} else {
					_, _ = conn.Write([]byte("HTTP/2.0 garbage tls: internal error\r\n"))
				}
			}(c)
		}
	}()
	garbledProxyURL := "http://" + garbledLn.Addr().String()

	unusableProxies := []string{
		"127.0.0.1:9",
		"http://127.0.0.1:port",
		"http://[::1",
		" http://127.0.0.1:9",
		"http://",
		"://missing-scheme",
		"http:///no-host",
	}
	failingProxies := append([]string{refuseProxy.URL, dropProxyURL, garbledProxyURL}, unusableProxies...)
	keywords := []string{"eof", "connection-reset", "http2", "tls:", "handshake", "stream-reset"}

	rng := rand.New(rand.NewPCG(178, 1))
	for iter := range 60 {
		proxyAddr := failingProxies[rng.IntN(len(failingProxies))]
		kw1 := keywords[rng.IntN(len(keywords))]
		kw2 := keywords[rng.IntN(len(keywords))]
		base := httpTarget.URL
		if rng.IntN(2) == 0 {
			base = httpsTarget.URL
		}
		targetURL := fmt.Sprintf("%s/%s/%d?err=%s&k=%s", base, kw1, iter, kw2, kw1)
		cfg := Config{Proxy: proxyAddr, InsecureTLS: rng.IntN(2) == 0}

		out := call(t, New(cfg), fmt.Sprintf(`{"url":%q}`, targetURL))
		if httpHits.Load() != 0 || httpsHits.Load() != 0 {
			t.Fatalf("iter %d proxy=%q url=%q: direct hit occurred (http=%d https=%d); out=%s",
				iter, proxyAddr, targetURL, httpHits.Load(), httpsHits.Load(), out)
		}
		if strings.Contains(out, "direct-http-hit") || strings.Contains(out, "direct-https-hit") {
			t.Fatalf("iter %d proxy=%q: leaked direct target body: %s", iter, proxyAddr, out)
		}
	}

	// Property: for any non-empty Config.Proxy, either newFetchClient's Transport.Proxy returns
	// a non-nil URL for every request, or webFetchRunner rejects before dialing.
	validProxies := []string{
		"http://127.0.0.1:8080",
		"http://user:pass@127.0.0.1:8080",
		"https://proxy.example.test:3128",
		"http://[::1]:9090",
	}
	allProxies := append(validProxies, unusableProxies...)
	for iter := range 100 {
		p := allProxies[rng.IntN(len(allProxies))]
		cfg := Config{Proxy: p, InsecureTLS: rng.IntN(2) == 0}
		pu, parseErr := url.Parse(p)
		valid := parseErr == nil && pu.Host != ""

		client := newFetchClient(cfg)
		tr, ok := client.Transport.(*http.Transport)
		if !ok || tr == nil {
			t.Fatalf("iter %d proxy=%q: expected *http.Transport", iter, p)
		}
		if valid {
			if tr.Proxy == nil {
				t.Fatalf("iter %d valid proxy=%q: Transport.Proxy is nil", iter, p)
			}
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://example.test/%d", iter), nil)
			gotProxy, err := tr.Proxy(req)
			if err != nil || gotProxy == nil {
				t.Fatalf("iter %d valid proxy=%q: Transport.Proxy(req) = (%v, %v), want non-nil URL", iter, p, gotProxy, err)
			}
		} else {
			out := call(t, New(cfg), fmt.Sprintf(`{"url":%q}`, httpTarget.URL+"/unusable"))
			if !strings.Contains(out, `"IsError":true`) || httpHits.Load() != 0 {
				t.Fatalf("iter %d unusable proxy=%q: want error without direct hit, hits=%d out=%s", iter, p, httpHits.Load(), out)
			}
		}
	}
}
