package traffic

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A task's agent reaches the network through the recording proxy with a per-task credential.
// The proxy must refuse hosts the task's gate refuses, before any connection is made, and must
// never pass the credential on to the target.
func TestProxyRefusesHostsOutsideTaskGate(t *testing.T) {
	var hits atomic.Int32
	var leaked atomic.Bool
	target := func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" {
			leaked.Store(true)
		}
		io.WriteString(w, "target")
	}
	plain := httptest.NewServer(http.HandlerFunc(target))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(target))
	defer secure.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const task = 7
	// Task 7 may reach "127.0.0.1" only; the same servers under the name "localhost" are outside.
	tr.SetConnectGate(func(taskID int64, host string) error {
		if taskID == task && host == "127.0.0.1" {
			return nil
		}
		return errors.New("outside the allow rules")
	})
	go tr.Start()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			t.Fatal("proxy did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// status returns the HTTP status, or 0 when the proxy refused the CONNECT (a transport error).
	status := func(proxy, target string) int {
		t.Helper()
		pu, err := url.Parse(proxy)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the proxy re-signs with its own CA
		}}
		res, err := client.Get(target)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	outside := func(u string) string { return strings.Replace(u, "127.0.0.1", "localhost", 1) }
	tagged := tr.TaskProxyAddr(task)
	forged := strings.Replace(tagged, "@", "0@", 1) // a wrong secret
	otherTask := strings.Replace(tagged, "task-7:", "task-8:", 1)

	for _, c := range []struct {
		name, proxy, target string
		want                int
		reaches             bool
	}{
		{"allowed host over HTTP", tagged, plain.URL, 200, true},
		{"allowed host over HTTPS", tagged, secure.URL, 200, true},
		{"host outside the gate over HTTP", tagged, outside(plain.URL), 403, false},
		{"host outside the gate over HTTPS", tagged, outside(secure.URL), 0, false},
		{"wrong secret", forged, plain.URL, 403, false},
		{"another task's name with this task's secret", otherTask, plain.URL, 403, false},
		{"no credential (chat, manual use) is unchanged", tr.ProxyAddr(), outside(plain.URL), 200, true},
	} {
		before := hits.Load()
		if got := status(c.proxy, c.target); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
		if reached := hits.Load() > before; reached != c.reaches {
			t.Errorf("%s: target reached = %v, want %v", c.name, reached, c.reaches)
		}
	}
	if leaked.Load() {
		t.Error("the task credential was forwarded to the target")
	}
}

// With no gate installed the proxy cannot judge a task's traffic, so it refuses it.
func TestProxyRefusesTaskTrafficWithoutGate(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	u, _ := url.Parse(tr.TaskProxyAddr(3))
	pw, _ := u.User.Password()
	req.SetBasicAuth(u.User.Username(), pw)
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	req.Header.Del("Authorization")
	rec := httptest.NewRecorder()
	if ok, _ := tr.authorize(rec, req); ok || rec.Code != http.StatusForbidden {
		t.Fatalf("authorize = %v with status %d, want a 403 refusal", ok, rec.Code)
	}
}

// Tor hidden services are refused for everyone who uses the proxy: tasks whose gate would allow
// them, and requests without a task credential (chat, manual use) alike.
func TestProxyRefusesOnionHosts(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	tr.SetConnectGate(func(int64, string) error { return nil }) // a gate that allows everything
	tagged, _ := url.Parse(tr.TaskProxyAddr(3))
	pw, _ := tagged.User.Password()
	for _, c := range []struct {
		name, method, target string
		withTask             bool
		want                 bool
	}{
		{"untagged HTTP to an onion host", "GET", "http://abcdefexample.onion/", false, false},
		{"untagged CONNECT to an onion host", "CONNECT", "abcdefexample.onion:443", false, false},
		{"task traffic to an onion host", "GET", "http://abcdefexample.onion/", true, false},
		{"untagged HTTP to an ordinary host", "GET", "http://onion.example.test/", false, true},
	} {
		req := httptest.NewRequest(c.method, c.target, nil)
		if c.withTask {
			req.SetBasicAuth(tagged.User.Username(), pw)
			req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
		}
		rec := httptest.NewRecorder()
		if ok, _ := tr.authorize(rec, req); ok != c.want || (!ok && rec.Code != http.StatusForbidden) {
			t.Errorf("%s: authorize = %v (status %d), want %v", c.name, ok, rec.Code, c.want)
		}
	}
}

// RFC 0004: commands run in a container on the sandbox network. What comes from there must name
// a task, so that it is judged; the "no credential passes unjudged" rule is for everyone else.
func TestProxyRefusesUntaggedTrafficFromSandbox(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	tr.SetConnectGate(func(int64, string) error { return nil }) // a gate that allows everything
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	// A task's request is also checked for the address it would dial (the server's own side is
	// refused). example.test stands for an ordinary target outside the server's networks.
	stubLookup(t, map[string]string{"example.test": "198.18.0.5"})
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return []*net.IPNet{sandbox}, nil })
	tagged, _ := url.Parse(tr.TaskProxyAddr(3))
	pw, _ := tagged.User.Password()
	// RFC 0004 の 3d：認証情報のない sandbox からの接続には、403 ではなく 407 と
	// Proxy-Authenticate で認証を求める。Chromium（ブラウザー MCP）は、求められるまで
	// プロキシの認証情報を送らないためである。断ること自体は変わらない。
	for _, method := range []string{"GET", "CONNECT"} {
		for _, c := range []struct {
			name, from string
			withTask   bool
			want       bool
		}{
			{"sandbox without a credential", "172.31.255.3:40000", false, false},
			{"sandbox with a task credential", "172.31.255.3:40000", true, true},
			{"elsewhere without a credential (asset probes, manual use)", "127.0.0.1:40000", false, true},
			{"a source address that cannot be read", "not-an-address", false, false},
		} {
			target := "http://example.test/"
			if method == "CONNECT" {
				target = "example.test:443"
			}
			req := httptest.NewRequest(method, target, nil)
			req.RemoteAddr = c.from
			if c.withTask {
				req.SetBasicAuth(tagged.User.Username(), pw)
				req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
				req.Header.Del("Authorization")
			}
			rec := httptest.NewRecorder()
			ok, _ := tr.authorize(rec, req)
			if ok != c.want {
				t.Errorf("%s %s: authorize = %v (status %d), want %v", method, c.name, ok, rec.Code, c.want)
				continue
			}
			if ok {
				continue
			}
			if rec.Code != http.StatusProxyAuthRequired || !strings.HasPrefix(rec.Header().Get("Proxy-Authenticate"), "Basic ") {
				t.Errorf("%s %s: want 407 with a Basic challenge, got %d %q", method, c.name, rec.Code, rec.Header().Get("Proxy-Authenticate"))
			}
			if !strings.Contains(rec.Body.String(), "【LIMINWALL 平台管控·非目标防御】") {
				t.Errorf("%s %s: the refusal must still read as a platform decision: %q", method, c.name, rec.Body.String())
			}
		}
	}
}

// 認証情報が無効、または判定で断った接続は、403 のままにする。認証を求め直すと、
// ブラウザーが同じ認証情報で何度も試すだけになるためである。
func TestProxyDoesNotChallengeRefusedCredentials(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	tr.SetConnectGate(func(_ int64, host string) error {
		if host == "refused.test" {
			return errors.New("不在任务的授权范围内")
		}
		return nil
	})
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	tagged, _ := url.Parse(tr.TaskProxyAddr(3))
	pw, _ := tagged.User.Password()
	for _, c := range []struct{ name, user, pass, target string }{
		{"invalid credential", tagged.User.Username(), "wrong", "http://example.test/"},
		{"host refused by the gate", tagged.User.Username(), pw, "http://refused.test/"},
	} {
		req := httptest.NewRequest("GET", c.target, nil)
		req.RemoteAddr = "172.31.255.3:40000"
		req.SetBasicAuth(c.user, c.pass)
		req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
		req.Header.Del("Authorization")
		rec := httptest.NewRecorder()
		if ok, _ := tr.authorize(rec, req); ok || rec.Code != http.StatusForbidden || rec.Header().Get("Proxy-Authenticate") != "" {
			t.Errorf("%s: want 403 without a challenge, got ok=%v %d %q", c.name, ok, rec.Code, rec.Header().Get("Proxy-Authenticate"))
		}
	}
}
