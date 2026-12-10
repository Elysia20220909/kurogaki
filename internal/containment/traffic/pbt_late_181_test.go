package traffic

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// #181 property: with sandbox configured, authorize refuses (403) any request with user "chat"
// or any non-Basic / unreadable Proxy-Authorization without calling connectGate, taskGate, or lookupIP.
// Without sandbox, unreadable credentials keep legacy pass-through behavior. ChatProxyAddr carries
// chat@ if and only if sandbox is set.
func TestPBT181AuthorizeChatAndUnreadableCreds(t *testing.T) {
	origLookup := lookupIP
	t.Cleanup(func() { lookupIP = origLookup })

	var lookupCalls atomic.Int32
	lookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		lookupCalls.Add(1)
		return []net.IPAddr{{IP: net.IPv4(198, 51, 100, 1)}}, nil
	}

	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	rng := rand.New(rand.NewPCG(181, 1))
	methods := []string{http.MethodGet, http.MethodPost, http.MethodConnect, http.MethodPut, http.MethodDelete}

	// ChatProxyAddr includes chat@ iff sandbox is set.
	for _, withSandbox := range []bool{false, true} {
		tr := &Traffic{addr: "127.0.0.1:18080"}
		if withSandbox {
			tr.SetSandboxNet(sandbox)
		}
		got := tr.ChatProxyAddr()
		hasChat := strings.Contains(got, ChatProxyUser+"@")
		if hasChat != withSandbox {
			t.Fatalf("withSandbox=%v: ChatProxyAddr()=%q has chat@=%v, want %v", withSandbox, got, hasChat, withSandbox)
		}
	}

	unreadableAuths := func(i int) string {
		switch i % 6 {
		case 0:
			return fmt.Sprintf("Bearer tok-%d", rng.IntN(10000))
		case 1:
			return fmt.Sprintf("Digest username=%q", "chat")
		case 2:
			return "Basic !!!not-base64!!!"
		case 3:
			return "Basic " + base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("nocolon-%d", i)))
		case 4:
			return fmt.Sprintf("CustomScheme-%d xyz", i)
		default:
			return "Basic"
		}
	}

	for iter := range 200 {
		var gateCalls atomic.Int32
		var taskGateCalls atomic.Int32
		tr := &Traffic{
			addr:     "127.0.0.1:18080",
			proxyKey: []byte("0123456789abcdef0123456789abcdef"),
			sandbox:  sandbox,
			connectGate: func(int64, string) error {
				gateCalls.Add(1)
				return nil
			},
			taskGate: func(int64, string, string) error {
				taskGateCalls.Add(1)
				return nil
			},
		}

		method := methods[rng.IntN(len(methods))]
		host := fmt.Sprintf("target-%d.example.test", rng.IntN(1000))
		remote := "127.0.0.1:50000"
		if rng.IntN(2) == 0 {
			remote = fmt.Sprintf("172.31.255.%d:%d", 1+rng.IntN(250), 10000+iter)
		}
		pwLen := rng.IntN(24)
		pwBytes := make([]byte, pwLen)
		for j := range pwBytes {
			pwBytes[j] = byte('!' + rng.IntN(90))
		}

		makeReq := func(authHeader string) *http.Request {
			rawURL := "http://" + host + "/path"
			if method == http.MethodConnect {
				rawURL = "https://" + host + ":443"
			}
			req := httptest.NewRequest(method, rawURL, nil)
			req.Host = host
			req.RemoteAddr = remote
			req.Header.Set("Proxy-Authorization", authHeader)
			return req
		}

		// (a) user == "chat" with any password -> 403, 0 gate/DNS calls.
		chatAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(ChatProxyUser+":"+string(pwBytes)))
		rec := httptest.NewRecorder()
		ok, err := tr.authorize(rec, makeReq(chatAuth))
		if ok || err == nil || rec.Code != http.StatusForbidden {
			t.Fatalf("iter %d chat auth: ok=%v err=%v code=%d, want false/err/403", iter, ok, err, rec.Code)
		}

		// (b) unreadable Proxy-Authorization with sandbox -> 403, 0 gate/DNS calls.
		badAuth := unreadableAuths(iter)
		rec2 := httptest.NewRecorder()
		ok2, err2 := tr.authorize(rec2, makeReq(badAuth))
		if ok2 || err2 == nil || rec2.Code != http.StatusForbidden {
			t.Fatalf("iter %d unreadable auth %q: ok=%v err=%v code=%d, want false/err/403", iter, badAuth, ok2, err2, rec2.Code)
		}

		if gateCalls.Load() != 0 || taskGateCalls.Load() != 0 || lookupCalls.Load() != 0 {
			t.Fatalf("iter %d: unexpected calls gate=%d taskGate=%d lookup=%d",
				iter, gateCalls.Load(), taskGateCalls.Load(), lookupCalls.Load())
		}

		// Without sandbox: unreadable (non-Basic) credentials keep legacy unjudged pass-through.
		noSandbox := &Traffic{addr: "127.0.0.1:18080"}
		rec3 := httptest.NewRecorder()
		ok3, err3 := noSandbox.authorize(rec3, makeReq(badAuth))
		if !ok3 || err3 != nil {
			t.Fatalf("iter %d no-sandbox unreadable auth %q: ok=%v err=%v, want true/nil", iter, badAuth, ok3, err3)
		}
	}
}
