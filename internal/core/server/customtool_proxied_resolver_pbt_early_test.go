package server

import (
	"context"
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
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// PR #83 (HEAD unit property with stubbed httpToolLookupIP):
// For any resolved IP set, checkProxiedHTTPToolTarget refuses iff at least one IP
// satisfies notify.IsBlockedDialIP (when LIMINWALL_HTTP_TOOL_ALLOW_LOCAL != "1");
// task-* proxy credentials and LIMINWALL_HTTP_TOOL_ALLOW_LOCAL=1 bypass the check.

func genPBT83IP(rng *rand.Rand) net.IP {
	switch rng.Intn(7) {
	case 0: // Public IPv4
		return net.IPv4(byte(198), 51, 100, byte(1+rng.Intn(254)))
	case 1: // RFC1918 (allowed)
		return net.IPv4(10, byte(rng.Intn(256)), byte(rng.Intn(256)), byte(1+rng.Intn(254)))
	case 2: // Public IPv6 (allowed)
		return net.ParseIP(fmt.Sprintf("2001:db8::%x", 1+rng.Intn(0xffff)))
	case 3: // Loopback IPv4 (blocked)
		return net.IPv4(127, byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
	case 4: // Link-local IPv4 (blocked)
		return net.IPv4(169, 254, byte(rng.Intn(256)), byte(rng.Intn(256)))
	case 5: // IPv4-mapped IPv6 loopback (blocked)
		return net.ParseIP(fmt.Sprintf("::ffff:127.0.0.%d", 1+rng.Intn(254)))
	default: // Unspecified or multicast (blocked)
		if rng.Intn(2) == 0 {
			return net.IPv6loopback
		}
		return net.IPv4(224, 0, 0, byte(1+rng.Intn(250)))
	}
}

func TestCheckProxiedHTTPToolTargetIPSetProperty(t *testing.T) {
	prevLookup := httpToolLookupIP
	t.Cleanup(func() { httpToolLookupIP = prevLookup })

	var proxyHits atomic.Int32
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("OK"))
	}))
	t.Cleanup(px.Close)

	s := &Server{}
	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(8302)),
	}
	prop := func(seed int64, setLen uint8, allowLocal bool) bool {
		rng := rand.New(rand.NewSource(seed))
		n := int(setLen % 7)
		ips := make([]net.IP, n)
		anyBlocked := false
		for i := range n {
			ips[i] = genPBT83IP(rng)
			if notify.IsBlockedDialIP(ips[i]) {
				anyBlocked = true
			}
		}

		var lookups atomic.Int32
		httpToolLookupIP = func(context.Context, string, string) ([]net.IP, error) {
			lookups.Add(1)
			return ips, nil
		}

		if allowLocal {
			t.Setenv(httpToolAllowLocalEnv, "1")
		} else {
			t.Setenv(httpToolAllowLocalEnv, "")
		}

		err := checkProxiedHTTPToolTarget(context.Background(), "dyn.example.invalid")
		wantErr := !allowLocal && anyBlocked
		if (err != nil) != wantErr {
			t.Logf("allowLocal=%v ips=%v -> err=%v, wantErr=%v", allowLocal, ips, err, wantErr)
			return false
		}

		// When going through a task-* credential proxy, runHTTPTool must NOT call httpToolLookupIP
		// and must forward to the proxy even when ips contains blocked addresses.
		if !allowLocal && anyBlocked {
			lookups.Store(0)
			before := proxyHits.Load()
			taskProxy := strings.Replace(px.URL, "http://", "http://task-99:secret@", 1)
			spec, _ := json.Marshal(map[string]any{"url": "http://dyn.example.invalid/x"})
			tc := &actool.ToolContext{Env: []string{"HTTPS_PROXY=" + taskProxy, "SSL_CERT_FILE=/nonexistent/ca.pem"}}
			res, rerr := s.runHTTPTool(context.Background(), spec, map[string]any{}, tc)
			if rerr != nil || res.IsError || proxyHits.Load() != before+1 || lookups.Load() != 0 {
				t.Logf("task-* proxy check failed: err=%v isError=%v hitsDelta=%d lookups=%d",
					rerr, res.IsError, proxyHits.Load()-before, lookups.Load())
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
