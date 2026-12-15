package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/quick"

	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// PR #17 (pre-fix compatible via Server.updateCheck + selfupdate.FetchLatest):
// Verifies that /api/update/check targets Elysia20220909/liminwall, classifies
// 404 as "no_release", transport errors as "network", and other failures as "other",
// and only includes a proxy hint on network errors.

type pbtUpdateCheckRT func(*http.Request) (*http.Response, error)

func (f pbtUpdateCheckRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateCheckClassificationProperty(t *testing.T) {
	prevCache := relCache
	t.Cleanup(func() { relCache = prevCache })

	s := &Server{m: &Manager{}}
	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(1703)),
	}
	prop := func(mode uint8, rawCode uint16, tag uint8) bool {
		var client *http.Client
		var wantKind string
		switch mode % 4 {
		case 0: // 404 no release
			wantKind = "no_release"
			client = &http.Client{Transport: pbtUpdateCheckRT(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader(`{"message":"Not Found"}`)),
					Header:     make(http.Header),
				}, nil
			})}
		case 1: // network/transport error
			wantKind = "network"
			client = &http.Client{Transport: pbtUpdateCheckRT(func(*http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("dial tcp: connection refused (%d)", tag)
			})}
		case 2: // arbitrary non-200 HTTP status
			code := 100 + int(rawCode%500)
			if code == http.StatusOK {
				code = http.StatusBadGateway
			}
			wantKind = "other"
			if code == http.StatusNotFound {
				wantKind = "no_release"
			}
			client = &http.Client{Transport: pbtUpdateCheckRT(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: code,
					Body:       io.NopCloser(strings.NewReader(`{}`)),
					Header:     make(http.Header),
				}, nil
			})}
		default: // 200 OK with bad JSON or empty tag
			wantKind = "other"
			body := "{not json"
			if tag%2 == 1 {
				body = `{}`
			}
			client = &http.Client{Transport: pbtUpdateCheckRT(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
					Header:     make(http.Header),
				}, nil
			})}
		}

		relCache = &releaseCache{fetch: func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
			return selfupdate.FetchLatest(ctx, client)
		}}

		rec := httptest.NewRecorder()
		s.updateCheck(rec, httptest.NewRequest(http.MethodGet, "/api/update/check?force=1", nil))
		if rec.Code != http.StatusOK {
			t.Logf("updateCheck status = %d", rec.Code)
			return false
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Logf("invalid JSON response: %v", err)
			return false
		}
		if out["repo"] != "Elysia20220909/liminwall" {
			t.Logf("repo = %v, want Elysia20220909/liminwall", out["repo"])
			return false
		}
		if out["error_kind"] != wantKind {
			t.Logf("mode=%d error_kind = %v, want %q (body=%s)", mode%4, out["error_kind"], wantKind, rec.Body.String())
			return false
		}
		errMsg, _ := out["error"].(string)
		hasProxyHint := strings.Contains(errMsg, "プロキシ")
		if wantKind == "network" && !hasProxyHint {
			t.Logf("network error missing proxy hint: %q", errMsg)
			return false
		}
		if wantKind != "network" && hasProxyHint {
			t.Logf("non-network error (%s) unexpectedly suggested proxy: %q", wantKind, errMsg)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
