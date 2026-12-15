package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/quick"
)

// PR #80 (300a944, pre-fix compatible via Server.runHTTPTool):
// Any argument producing a rendered URL with userinfo (u.User != nil) must be refused
// before sending; when the template host carries no parameter, the rendered request
// never reaches a substituted host and preserves the template host.

func TestHTTPToolRejectsUserinfoInURLProperty(t *testing.T) {
	t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "1")

	var allowedHits, attackerHits atomic.Int32
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		allowedHits.Add(1)
		_, _ = w.Write([]byte("ALLOWED-OK"))
	}))
	t.Cleanup(allowed.Close)

	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attackerHits.Add(1)
		_, _ = w.Write([]byte("ATTACKER-REACHED"))
	}))
	t.Cleanup(attacker.Close)

	allowedURL, _ := url.Parse(allowed.URL)
	attackerHost := strings.TrimPrefix(attacker.URL, "http://")
	s := &Server{}

	cfg := &quick.Config{
		MaxCount: 60,
		Rand:     rand.New(rand.NewSource(8003)),
	}
	prop := func(mode uint8, seg uint16, pass uint16) bool {
		var param string
		expectUserinfo := false
		switch mode % 5 {
		case 0: // Direct @attacker/path host swap
			param = fmt.Sprintf("@%s/p%d", attackerHost, seg)
			expectUserinfo = true
		case 1: // :pass@attacker/path host swap
			param = fmt.Sprintf(":pw%d@%s/p%d", pass, attackerHost, seg)
			expectUserinfo = true
		case 2: // user:pass@attacker/path (template http://host{path} -> http://hostuser:pass@attacker/path)
			param = fmt.Sprintf("u%d:p%d@%s/x", seg, pass, attackerHost)
			expectUserinfo = true
		case 3: // Safe relative path /v1/item
			param = fmt.Sprintf("/v1/item/%d", seg)
			expectUserinfo = false
		default: // Safe path with query containing '@' (in query, NOT userinfo!)
			param = fmt.Sprintf("/search?email=a%d@example.test", seg)
			expectUserinfo = false
		}

		rendered := allowed.URL + param
		parsed, parseErr := url.Parse(rendered)
		if parseErr != nil {
			return true // skip unparseable combos
		}
		if (parsed.User != nil) != expectUserinfo {
			t.Logf("fixture mismatch for %q: parsed.User=%v expectUserinfo=%v", rendered, parsed.User, expectUserinfo)
			return false
		}

		allowedBefore := allowedHits.Load()
		attackerBefore := attackerHits.Load()

		spec, _ := json.Marshal(map[string]any{"url": allowed.URL + "{path}"})
		res, err := s.runHTTPTool(context.Background(), spec, map[string]any{"path": param}, nil)
		if err != nil {
			t.Logf("unexpected error: %v", err)
			return false
		}

		if expectUserinfo {
			if !res.IsError || attackerHits.Load() != attackerBefore || allowedHits.Load() != allowedBefore {
				t.Logf("userinfo URL %q was not refused (isError=%v attackerDelta=%d allowedDelta=%d): %s",
					rendered, res.IsError, attackerHits.Load()-attackerBefore, allowedHits.Load()-allowedBefore, res.Flatten())
				return false
			}
			return true
		}

		// Safe path: host must stay identical to template host and hit allowed server only.
		if parsed.Host != allowedURL.Host {
			t.Logf("safe path altered host: got %q want %q", parsed.Host, allowedURL.Host)
			return false
		}
		if res.IsError || attackerHits.Load() != attackerBefore || allowedHits.Load() != allowedBefore+1 {
			t.Logf("safe URL %q failed (isError=%v allowedDelta=%d attackerDelta=%d): %s",
				rendered, res.IsError, allowedHits.Load()-allowedBefore, attackerHits.Load()-attackerBefore, res.Flatten())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
