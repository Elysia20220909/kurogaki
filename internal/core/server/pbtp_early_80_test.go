package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp80DBState struct {
	mu    sync.Mutex
	rules []db.InterceptRule
}

func (st *pbtp80DBState) openDB() *db.DB {
	return &db.DB{DB: sql.OpenDB(&pbtp80Connector{st: st})}
}

type pbtp80Connector struct{ st *pbtp80DBState }

func (c *pbtp80Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp80Conn{st: c.st}, nil
}
func (c *pbtp80Connector) Driver() driver.Driver { return pbtp80Driver{} }

type pbtp80Driver struct{}

func (pbtp80Driver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

type pbtp80Conn struct{ st *pbtp80DBState }

func (c *pbtp80Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pbtp80Conn) Close() error                        { return nil }
func (c *pbtp80Conn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }

func (c *pbtp80Conn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()

	if strings.Contains(query, "FROM settings") {
		return &pbtp80Rows{cols: []string{"value"}}, nil
	}
	if strings.Contains(query, "FROM intercept_rules") {
		now := time.Now()
		rows := make([][]driver.Value, 0, len(c.st.rules))
		for _, r := range c.st.rules {
			rows = append(rows, []driver.Value{
				r.ID, r.Name, r.Enabled, r.Priority,
				r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message,
				r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction,
				now, now,
			})
		}
		return &pbtp80Rows{
			cols: []string{"id", "name", "enabled", "priority", "match_target", "match_type", "pattern", "action", "message", "timeout_enabled", "timeout_seconds", "timeout_action", "created_at", "updated_at"},
			rows: rows,
		}, nil
	}
	return &pbtp80Rows{cols: []string{"v"}}, nil
}

type pbtp80Rows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *pbtp80Rows) Columns() []string { return r.cols }
func (r *pbtp80Rows) Close() error      { return nil }
func (r *pbtp80Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func pbtp80JSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// PR #80 (300a944, partial item A — strictly deduped from bugs-early.good's
// loopback/IsBlockedDialIP/userinfo tests):
// Across arbitrary redirect chains (status codes, relative/absolute Locations,
// chain lengths), runHTTPTool never sends a single request to a host different
// from the initial request's Host, and follows same-host redirects up to Go's
// 10-request (9-redirect) limit while stopping at 10 redirects.
func TestPBTP80HTTPToolRedirectPolicy(t *testing.T) {
	t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "1")
	rng := rand.New(rand.NewPCG(80001, 80002))
	redirectCodes := []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	}

	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte("OTHER-HOST-LEAK"))
	}))
	defer other.Close()

	var (
		mu          sync.Mutex
		crossAtHop  int
		sameHops    int
		hopCodes    []int
		hopAbsolute []bool
		finalToken  string
		originURL   string
	)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cAt, sHops, codes, absFlags, tok, selfURL := crossAtHop, sameHops, hopCodes, hopAbsolute, finalToken, originURL
		mu.Unlock()

		hop, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/hop/"))
		if cAt >= 0 && hop == cAt {
			http.Redirect(w, r, other.URL+"/landed", codes[hop%len(codes)])
			return
		}
		if hop < sHops {
			nextPath := fmt.Sprintf("/hop/%d", hop+1)
			if absFlags[hop%len(absFlags)] {
				nextPath = selfURL + nextPath
			}
			http.Redirect(w, r, nextPath, codes[hop%len(codes)])
			return
		}
		_, _ = w.Write([]byte(tok))
	}))
	defer origin.Close()
	originURL = origin.URL

	s := &Server{}

	// Sub-property 1: Cross-host redirect at any hop (0..8) never reaches the other host.
	for trial := range 30 {
		otherHits.Store(0)
		hopsBeforeCross := rng.IntN(9) // 0..8 same-host hops before jumping to other host
		codes := make([]int, hopsBeforeCross+1)
		absFlags := make([]bool, hopsBeforeCross+1)
		for i := range codes {
			codes[i] = redirectCodes[rng.IntN(len(redirectCodes))]
			absFlags[i] = rng.IntN(2) == 0
		}
		mu.Lock()
		crossAtHop = hopsBeforeCross
		sameHops = hopsBeforeCross + 1
		hopCodes = codes
		hopAbsolute = absFlags
		finalToken = "NEVER"
		mu.Unlock()

		res, err := s.runHTTPTool(context.Background(), pbtp80JSON(t, map[string]any{
			"url": origin.URL + "/hop/0",
		}), nil, nil)
		if err != nil {
			t.Fatalf("cross-host trial %d: unexpected error: %v", trial, err)
		}
		if !res.IsError || otherHits.Load() != 0 || strings.Contains(res.Flatten(), "OTHER-HOST-LEAK") {
			t.Fatalf("cross-host trial %d (hop=%d): followed redirect to another host (isError=%v, otherHits=%d): %s",
				trial, hopsBeforeCross, res.IsError, otherHits.Load(), res.Flatten())
		}
	}

	// Sub-property 2: Same-host redirect chains succeed for <= 9 redirects (10 requests)
	// and stop with an error for >= 10 redirects.
	for trial := range 28 {
		n := trial % 14 // covers 0..13 twice with varied codes & relative/absolute targets
		codes := make([]int, n+1)
		absFlags := make([]bool, n+1)
		for i := range codes {
			codes[i] = redirectCodes[rng.IntN(len(redirectCodes))]
			absFlags[i] = rng.IntN(2) == 0
		}
		tok := fmt.Sprintf("SAME-OK-%d-%x", n, rng.Uint32())
		mu.Lock()
		crossAtHop = -1
		sameHops = n
		hopCodes = codes
		hopAbsolute = absFlags
		finalToken = tok
		mu.Unlock()

		res, err := s.runHTTPTool(context.Background(), pbtp80JSON(t, map[string]any{
			"url": origin.URL + "/hop/0",
		}), nil, nil)
		if err != nil {
			t.Fatalf("same-host trial %d (n=%d): unexpected error: %v", trial, n, err)
		}
		if n <= 9 {
			if res.IsError || !strings.Contains(res.Flatten(), tok) {
				t.Fatalf("same-host trial %d (n=%d): expected success with %q, got isError=%v: %s",
					trial, n, tok, res.IsError, res.Flatten())
			}
		} else {
			if !res.IsError {
				t.Fatalf("same-host trial %d (n=%d): expected error after 10 redirects, got success: %s",
					trial, n, res.Flatten())
			}
		}
	}
}

// PR #80 (300a944, partial item B): For arbitrary URL templates, parameters,
// HTTP methods, and WebFetch deny rules, whether runHTTPTool sends the request
// matches intercept.Match("WebFetch", {"url": renderedURL, "method": method}).
func TestPBTP80HTTPToolObeysWebFetchDenyRules(t *testing.T) {
	t.Setenv("LIMINWALL_HTTP_TOOL_ALLOW_LOCAL", "1")
	rng := rand.New(rand.NewPCG(80003, 80004))
	methods := []string{"GET", "POST", "PUT", "DELETE"}

	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("TARGET-REACHED"))
	}))
	defer target.Close()

	for trial := range 60 {
		denyStr := fmt.Sprintf("blockpath_%x", rng.Uint32())
		denyRe := fmt.Sprintf("blockre_%x", rng.Uint32())
		st := &pbtp80DBState{
			rules: []db.InterceptRule{
				{
					ID: 1, Name: "webfetch-str", Enabled: true, Priority: 100,
					MatchTarget: "tool_input", MatchType: "string", Pattern: denyStr,
					Action: "deny", Message: "denied-str",
				},
				{
					ID: 2, Name: "webfetch-re", Enabled: true, Priority: 90,
					MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)` + denyRe,
					Action: "deny", Message: "denied-re",
				},
			},
		}
		pg := st.openDB()
		ic := intercept.New(pg)
		s := &Server{
			ctx: context.Background(),
			m:   &Manager{pg: pg, dir: t.TempDir(), interceptor: ic},
		}

		method := methods[rng.IntN(len(methods))]
		var tmpl string
		var params map[string]any
		switch rng.IntN(4) {
		case 0:
			tmpl = target.URL + "/{seg}"
			params = map[string]any{"seg": "x-" + denyStr + "-y"}
		case 1:
			tmpl = target.URL + "/items?q={q}"
			params = map[string]any{"q": strings.ToUpper(denyRe)}
		case 2:
			// Match formed across template + parameter boundary.
			tmpl = target.URL + "/{a}{b}"
			params = map[string]any{"a": denyStr[:5], "b": denyStr[5:]}
		case 3:
			tmpl = target.URL + "/{seg}?v={v}"
			params = map[string]any{"seg": fmt.Sprintf("ok_%x", rng.Uint32()), "v": rng.IntN(1000)}
		}

		rawURL := renderTemplate(tmpl, params, identity)
		gateIn, _ := json.Marshal(map[string]any{"url": rawURL, "method": method})
		dec, matched := ic.Match("WebFetch", gateIn)
		wantDenied := matched && dec.Action == "deny"

		hits.Store(0)
		res, err := s.runHTTPTool(context.Background(), pbtp80JSON(t, map[string]any{
			"method": method,
			"url":    tmpl,
		}), params, nil)
		_ = pg.Close()

		if err != nil {
			t.Fatalf("trial %d: unexpected Go error: %v", trial, err)
		}
		if wantDenied {
			if !res.IsError || hits.Load() != 0 {
				t.Fatalf("trial %d (url=%s method=%s): WebFetch Match denied, but HTTP tool sent request (isError=%v hits=%d): %s",
					trial, rawURL, method, res.IsError, hits.Load(), res.Flatten())
			}
		} else {
			if res.IsError || hits.Load() != 1 {
				t.Fatalf("trial %d (url=%s method=%s): WebFetch Match allowed, but HTTP tool failed (isError=%v hits=%d): %s",
					trial, rawURL, method, res.IsError, hits.Load(), res.Flatten())
			}
		}
	}
}
