package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/quick"

	actool "github.com/Autumn-27/norma/tool"
)

// PR #62 (a9dd1b3, pre-fix compatible via Server.runHTTPTool):
// 1. use_recording_proxy uses ProxyAddr as-is without prepending a duplicate scheme
//    (covering IPv4 and bracketed IPv6 addresses).
// 2. When tc.Env carries both HTTPS_PROXY and SSL_CERT_FILE, the session's recording
//    proxy always takes precedence over spec.Proxy and spec.UseRecordingProxy, and the
//    last occurrence of a repeated env key wins.

type pbt62Proxy struct {
	*httptest.Server
	hits     atomic.Int32
	lastAuth atomic.Value
	lastURL  atomic.Value
}

func newPBT62Proxy(t *testing.T, ipv6 bool) *pbt62Proxy {
	t.Helper()
	p := &pbt62Proxy{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.lastAuth.Store(r.Header.Get("Proxy-Authorization"))
		p.lastURL.Store(r.URL.String())
		_, _ = w.Write([]byte("pbt62-proxy-ok"))
	})
	if ipv6 {
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			return nil
		}
		srv := httptest.NewUnstartedServer(h)
		srv.Listener = ln
		srv.Start()
		p.Server = srv
	} else {
		p.Server = httptest.NewServer(h)
	}
	t.Cleanup(p.Close)
	return p
}

func TestHTTPToolUseRecordingProxyNoDoubleSchemeProperty(t *testing.T) {
	p4 := newPBT62Proxy(t, false)
	proxies := []*pbt62Proxy{p4}
	if p6 := newPBT62Proxy(t, true); p6 != nil {
		proxies = append(proxies, p6)
	}

	methods := []string{"GET", "POST", "PUT", "DELETE"}
	cfg := &quick.Config{
		MaxCount: 40,
		Rand:     rand.New(rand.NewSource(6201)),
	}
	prop := func(proxyIdx, methodIdx uint8, pathID uint16) bool {
		px := proxies[int(proxyIdx)%len(proxies)]
		before := px.hits.Load()

		s := &Server{m: &Manager{globalProxy: px.URL}}
		target := fmt.Sprintf("http://198.51.100.1/pbt62/%d", pathID)
		spec, _ := json.Marshal(map[string]any{
			"method":              methods[int(methodIdx)%len(methods)],
			"url":                 target,
			"use_recording_proxy": true,
		})
		res, err := s.runHTTPTool(context.Background(), spec, map[string]any{}, nil)
		if err != nil || res.IsError {
			t.Logf("use_recording_proxy with ProxyAddr=%q failed: err=%v res=%+v", px.URL, err, res)
			return false
		}
		if px.hits.Load() != before+1 {
			t.Logf("proxy %q hits did not increment", px.URL)
			return false
		}
		if gotURL, _ := px.lastURL.Load().(string); gotURL != target {
			t.Logf("proxied URL = %q, want %q", gotURL, target)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPToolSessionRecordingProxyCannotBeBypassedProperty(t *testing.T) {
	rec1 := newPBT62Proxy(t, false)
	rec2 := newPBT62Proxy(t, false)
	own := newPBT62Proxy(t, false)
	global := newPBT62Proxy(t, false)

	s := &Server{m: &Manager{globalProxy: global.URL}}

	cfg := &quick.Config{
		MaxCount: 50,
		Rand:     rand.New(rand.NewSource(6202)),
	}
	prop := func(seed int64, ownProxyMode uint8, useRecFlag bool, dupCount uint8, taskNum uint16) bool {
		rng := rand.New(rand.NewSource(seed))
		winner := rec1
		stale := rec2
		if rng.Intn(2) == 1 {
			winner, stale = rec2, rec1
		}

		user := fmt.Sprintf("task-%d", 1+int(taskNum%999))
		winURL := strings.Replace(winner.URL, "http://", "http://"+user+":pw@", 1)
		staleURL := strings.Replace(stale.URL, "http://", "http://task-stale:pw@", 1)

		// Build tc.Env with 0..3 earlier stale entries so the last HTTPS_PROXY & SSL_CERT_FILE must win.
		env := []string{"HTTP_PROXY=" + staleURL}
		for i := range int(dupCount % 4) {
			env = append(env, "HTTPS_PROXY="+staleURL, fmt.Sprintf("SSL_CERT_FILE=/stale/%d.pem", i))
		}
		env = append(env, "HTTPS_PROXY="+winURL, "SSL_CERT_FILE=/nonexistent/ca.pem")

		var specProxy string
		switch ownProxyMode % 3 {
		case 0:
			specProxy = ""
		case 1:
			specProxy = own.URL
		default:
			specProxy = "http://127.0.0.1:1" // unreachable own proxy must still be ignored
		}

		winBefore := winner.hits.Load()
		staleBefore := stale.hits.Load()
		ownBefore := own.hits.Load()
		globalBefore := global.hits.Load()

		target := fmt.Sprintf("http://198.51.100.2/item/%d", rng.Intn(10000))
		spec, _ := json.Marshal(map[string]any{
			"url":                 target,
			"proxy":               specProxy,
			"use_recording_proxy": useRecFlag,
		})
		tc := &actool.ToolContext{Env: env}
		res, err := s.runHTTPTool(context.Background(), spec, map[string]any{}, tc)
		if err != nil || res.IsError {
			t.Logf("session proxy call failed: err=%v res=%+v", err, res)
			return false
		}
		if winner.hits.Load() != winBefore+1 {
			t.Logf("final session proxy did not receive request (hits=%d -> %d)", winBefore, winner.hits.Load())
			return false
		}
		if stale.hits.Load() != staleBefore || own.hits.Load() != ownBefore || global.hits.Load() != globalBefore {
			t.Logf("traffic bypassed final session proxy: stale=%d own=%d global=%d",
				stale.hits.Load()-staleBefore, own.hits.Load()-ownBefore, global.hits.Load()-globalBefore)
			return false
		}
		authHdr, _ := winner.lastAuth.Load().(string)
		rawCred, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authHdr, "Basic "))
		gotUser, _, _ := strings.Cut(string(rawCred), ":")
		if err != nil || gotUser != user {
			t.Logf("proxy user = %q (hdr=%q), want %q", gotUser, authHdr, user)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
