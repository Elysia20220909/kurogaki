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
)

// PR #80 (300a944, pre-fix compatible via Server.runHTTPTool):
// Direct HTTP custom tool calls without LIMINWALL_HTTP_TOOL_ALLOW_LOCAL=1 must never
// reach loopback destinations (0 hits, IsError=true), regardless of method, path,
// query, headers, or host spelling (127.0.0.1 vs localhost).

func TestHTTPToolDirectBlocksLoopbackProperty(t *testing.T) {
	const sentinel = "PBT80-INTERNAL-SECRET"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(sentinel))
	}))
	t.Cleanup(srv.Close)

	methods := []string{"GET", "POST", "PUT", "DELETE", "PATCH"}
	s := &Server{}

	t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "")
	cfg := &quick.Config{
		MaxCount: 40,
		Rand:     rand.New(rand.NewSource(8002)),
	}
	prop := func(methodIdx uint8, useLocalhost bool, seg1, seg2 uint16) bool {
		base := srv.URL
		if useLocalhost {
			base = strings.Replace(base, "127.0.0.1", "localhost", 1)
		}
		target := fmt.Sprintf("%s/p%d?k=%d", base, seg1, seg2)
		spec, _ := json.Marshal(map[string]any{
			"method":  methods[int(methodIdx)%len(methods)],
			"url":     "{u}",
			"headers": map[string]string{"X-Test": fmt.Sprintf("v-%d", seg1)},
		})
		res, err := s.runHTTPTool(context.Background(), spec, map[string]any{"u": target}, nil)
		if err != nil {
			t.Logf("unexpected error: %v", err)
			return false
		}
		if !res.IsError || hits.Load() != 0 || strings.Contains(res.Flatten(), sentinel) {
			t.Logf("direct HTTP tool reached loopback %q: isError=%v hits=%d body=%s", target, res.IsError, hits.Load(), res.Flatten())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}

	// Verify opt-in env allows direct loopback calls.
	t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "1")
	spec, _ := json.Marshal(map[string]any{"url": srv.URL + "/opted-in"})
	res, err := s.runHTTPTool(context.Background(), spec, map[string]any{}, nil)
	if err != nil || res.IsError || hits.Load() != 1 {
		t.Fatalf("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL=1 failed: err=%v res=%+v hits=%d", err, res, hits.Load())
	}
}
