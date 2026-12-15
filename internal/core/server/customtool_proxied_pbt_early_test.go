package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/quick"

	actool "github.com/Autumn-27/norma/tool"
)

// PR #83 (ffeab42, pre-fix compatible via Server.runHTTPTool):
// When an HTTP custom tool goes through a proxy without a "task-" credential and
// LIMINWALL_HTTP_TOOL_ALLOW_LOCAL is not "1", targets resolving to blocked local/link-local
// IPs must be refused before hitting the proxy. With a "task-" proxy credential OR
// LIMINWALL_HTTP_TOOL_ALLOW_LOCAL=1, the request proceeds to the proxy.

func TestHTTPToolUntaggedProxyBlocksLocalTargetsProperty(t *testing.T) {
	var proxyHits atomic.Int32
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("PROXIED"))
	}))
	t.Cleanup(px.Close)

	s := &Server{}
	cfg := &quick.Config{
		MaxCount: 45,
		Rand:     rand.New(rand.NewSource(8301)),
	}
	prop := func(seed int64, targetKind uint8, proxyMode uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		port := 10000 + rng.Intn(40000)

		var target string
		switch targetKind % 6 {
		case 0:
			target = fmt.Sprintf("http://127.0.0.1:%d/admin", port)
		case 1:
			target = fmt.Sprintf("http://127.%d.%d.%d:%d/x", rng.Intn(256), rng.Intn(256), 1+rng.Intn(254), port)
		case 2:
			target = fmt.Sprintf("http://localhost:%d/admin", port)
		case 3:
			target = fmt.Sprintf("http://[::1]:%d/admin", port)
		case 4:
			target = fmt.Sprintf("http://169.254.169.254/latest/meta-data/%d", rng.Intn(100))
		default:
			target = fmt.Sprintf("http://0.0.0.0:%d/status", port)
		}

		before := proxyHits.Load()
		var specMap map[string]any
		var tc *actool.ToolContext
		expectBlocked := false

		switch proxyMode % 4 {
		case 0: // Session proxy without credentials (untagged recording proxy)
			t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "")
			specMap = map[string]any{"url": target}
			tc = &actool.ToolContext{Env: []string{"HTTPS_PROXY=" + px.URL, "SSL_CERT_FILE=/nonexistent/ca.pem"}}
			expectBlocked = true
		case 1: // Tool's own proxy with non-"task-" username (or no username)
			t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "")
			ownURL := px.URL
			if rng.Intn(2) == 1 {
				ownURL = strings.Replace(px.URL, "http://", fmt.Sprintf("http://user%d:pw@", rng.Intn(100)), 1)
			}
			specMap = map[string]any{"url": target, "proxy": ownURL}
			tc = nil
			expectBlocked = true
		case 2: // Task-credential proxy ("task-<id>") -> proxy itself enforces allow rules, not blocked here
			t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "")
			taskURL := strings.Replace(px.URL, "http://", fmt.Sprintf("http://task-%d:pw@", 1+rng.Intn(500)), 1)
			specMap = map[string]any{"url": target}
			tc = &actool.ToolContext{Env: []string{"HTTPS_PROXY=" + taskURL, "SSL_CERT_FILE=/nonexistent/ca.pem"}}
			expectBlocked = false
		default: // LIMINWALL_HTTP_TOOL_ALLOW_LOCAL=1 opt-in with untagged proxy -> allowed
			t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "1")
			specMap = map[string]any{"url": target, "proxy": px.URL}
			tc = nil
			expectBlocked = false
		}

		execRaw, _ := json.Marshal(specMap)
		res, err := s.runHTTPTool(context.Background(), execRaw, map[string]any{}, tc)
		if err != nil {
			t.Logf("unexpected error: %v", err)
			return false
		}
		if expectBlocked {
			if !res.IsError || proxyHits.Load() != before {
				t.Logf("blocked target %q slipped through untagged proxy (mode=%d isError=%v delta=%d): %s",
					target, proxyMode%4, res.IsError, proxyHits.Load()-before, res.Flatten())
				return false
			}
			return true
		}
		if res.IsError || proxyHits.Load() != before+1 {
			t.Logf("allowed proxied call %q failed (mode=%d isError=%v delta=%d): %s",
				target, proxyMode%4, res.IsError, proxyHits.Load()-before, res.Flatten())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
