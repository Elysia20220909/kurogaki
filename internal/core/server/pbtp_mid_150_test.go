package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp150Rule struct {
	id      int64
	taskID  int64
	enabled bool
	action  string
	kind    string
	pattern string
	note    string
}

type pbtp150Store struct {
	mu          sync.Mutex
	rules       map[int64]*pbtp150Rule
	ownerships  []db.TargetOwnership
	updateCalls int
	toggleCalls int
}

func (s *pbtp150Store) snapshotRules() map[int64]pbtp150Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int64]pbtp150Rule, len(s.rules))
	for id, r := range s.rules {
		out[id] = *r
	}
	return out
}

type pbtp150Connector struct{ store *pbtp150Store }

func (c pbtp150Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp150Conn{store: c.store}, nil
}
func (c pbtp150Connector) Driver() driver.Driver { return pbtp150Driver{} }

type pbtp150Driver struct{}

func (pbtp150Driver) Open(string) (driver.Conn, error) { return nil, io.EOF }

type pbtp150Conn struct{ store *pbtp150Store }

func (c *pbtp150Conn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (c *pbtp150Conn) Close() error                        { return nil }
func (c *pbtp150Conn) Begin() (driver.Tx, error)           { return nil, io.EOF }

func (c *pbtp150Conn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	if strings.Contains(query, "UPDATE task_intercept_rules SET enabled=") {
		c.store.toggleCalls++
		ruleID := args[0].Value.(int64)
		taskID := args[1].Value.(int64)
		enabled := args[2].Value.(bool)
		if r, ok := c.store.rules[ruleID]; ok && r.taskID == taskID {
			r.enabled = enabled
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	}
	return driver.RowsAffected(0), nil
}

func (c *pbtp150Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	now := time.Now().UTC()

	if strings.Contains(query, "FROM task_intercept_rules WHERE task_id=") {
		taskID := args[0].Value.(int64)
		var data [][]driver.Value
		for _, r := range c.store.rules {
			if r.taskID != taskID {
				continue
			}
			data = append(data, []driver.Value{
				r.id, r.enabled, r.action, r.kind, r.pattern, r.note, now, now,
			})
		}
		return &pbtp150Rows{
			cols: []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
			data: data,
		}, nil
	}

	if strings.Contains(query, "FROM target_ownership WHERE verified_at IS NOT NULL") {
		var data [][]driver.Value
		for _, o := range c.store.ownerships {
			if o.VerifiedAt == nil {
				continue
			}
			data = append(data, []driver.Value{
				o.ID, o.Kind, o.Value, o.Method, o.Token, *o.VerifiedAt, *o.VerifiedAt, o.LastError, now,
			})
		}
		return &pbtp150Rows{
			cols: []string{"id", "kind", "value", "method", "token", "verified_at", "last_checked_at", "last_error", "created_at"},
			data: data,
		}, nil
	}

	if strings.Contains(query, "UPDATE task_intercept_rules") && strings.Contains(query, "RETURNING") {
		c.store.updateCalls++
		ruleID := args[0].Value.(int64)
		taskID := args[1].Value.(int64)
		enabled := args[2].Value.(bool)
		action := args[3].Value.(string)
		kind := args[4].Value.(string)
		pattern := args[5].Value.(string)
		note := args[6].Value.(string)
		r, ok := c.store.rules[ruleID]
		if !ok || r.taskID != taskID {
			return &pbtp150Rows{
				cols: []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
			}, nil
		}
		r.enabled = enabled
		r.action = action
		r.kind = kind
		r.pattern = pattern
		r.note = note
		return &pbtp150Rows{
			cols: []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
			data: [][]driver.Value{{r.id, r.enabled, r.action, r.kind, r.pattern, r.note, now, now}},
		}, nil
	}

	return &pbtp150Rows{}, nil
}

type pbtp150Rows struct {
	cols []string
	data [][]driver.Value
	pos  int
}

func (r *pbtp150Rows) Columns() []string { return r.cols }
func (r *pbtp150Rows) Close() error      { return nil }
func (r *pbtp150Rows) Next(dest []driver.Value) error {
	if r.pos >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.pos])
	r.pos++
	return nil
}

func pbtp150Server(t *testing.T, store *pbtp150Store) (http.Handler, string) {
	t.Helper()
	sqlDB := sql.OpenDB(pbtp150Connector{store: store})
	t.Cleanup(func() { _ = sqlDB.Close() })
	key := []byte("pbtp-mid-150-test-signing-key-only")
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		m:      &Manager{pg: &db.DB{DB: sqlDB}},
		jwtKey: key,
	}
	return s.Handler(), token
}

func pbtp150Do(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// #150: 存在しない正のルール ID に対する PUT と toggle(enabled=true) は 404 を返し、
// 既存のルールを一切変えない。
func TestPBTPMid150MissingPositiveRuleIDReturns404AndChangesNothing(t *testing.T) {
	rng := rand.New(rand.NewPCG(15001, 15002))
	store := &pbtp150Store{
		rules: map[int64]*pbtp150Rule{
			7: {id: 7, taskID: 1, enabled: false, action: "allow", kind: "exact_domain", pattern: "keep.internal", note: "orig"},
			8: {id: 8, taskID: 2, enabled: false, action: "allow", kind: "exact_domain", pattern: "other-task.internal", note: "other"},
		},
	}
	h, token := pbtp150Server(t, store)
	before := store.snapshotRules()

	missingIDs := []int64{1, 8, 999999999, math.MaxInt32, math.MaxInt64 - 1, math.MaxInt64}
	for range 30 {
		id := int64(10) + rng.Int64N(1<<50)
		missingIDs = append(missingIDs, id)
	}

	for _, rid := range missingIDs {
		putBody := fmt.Sprintf(`{"action":"allow","kind":"exact_domain","pattern":"sub-%d.internal","enabled":%v}`, rid%1000, rng.IntN(2) == 0)
		wPut := pbtp150Do(h, token, http.MethodPut, "/api/tasks/1/intercept-rules/"+strconv.FormatInt(rid, 10), putBody)
		if wPut.Code != http.StatusNotFound {
			t.Fatalf("PUT missing rid=%d: got status %d (%s), want 404", rid, wPut.Code, wPut.Body.String())
		}

		wToggle := pbtp150Do(h, token, http.MethodPost, "/api/tasks/1/intercept-rules/"+strconv.FormatInt(rid, 10)+"/toggle", `{"enabled":true}`)
		if wToggle.Code != http.StatusNotFound {
			t.Fatalf("POST toggle(enabled=true) missing rid=%d: got status %d (%s), want 404", rid, wToggle.Code, wToggle.Body.String())
		}
	}

	after := store.snapshotRules()
	if len(after) != len(before) || after[7] != before[7] || after[8] != before[8] {
		t.Fatalf("missing-id requests mutated stored rules: before=%+v after=%+v", before, after)
	}
	if store.updateCalls != 0 || store.toggleCalls != 0 {
		t.Fatalf("missing-id requests reached DB mutation: updates=%d toggles=%d", store.updateCalls, store.toggleCalls)
	}
}

// #150 反例: (a) 存在しない正のルール ID に toggle(enabled=false) を送ると、
// taskInterceptToggleRule が req.Enabled=false のとき refuseUnownedEnable を呼ばず、
// ToggleTaskInterceptRule も RowsAffected を確認しないため 200 を返す。
// (b) 0 や負のルール ID に対して PUT と toggle は 404 ではなく 400 を返す。
func TestPBTPMid150CounterexampleMissingRuleToggleFalseAndNonPositiveIDs(t *testing.T) {
	t.Skip("counterexample: (1) POST /api/tasks/1/intercept-rules/999999999/toggle with {\"enabled\":false} returns 200 instead of 404 because server/task_intercept.go:201 skips refuseUnownedEnable when !req.Enabled and db.ToggleTaskInterceptRule ignores RowsAffected==0; (2) rid<=0 (0, -1) returns 400 (bad rule id) instead of 404 on both PUT and toggle")

	store := &pbtp150Store{rules: map[int64]*pbtp150Rule{}}
	h, token := pbtp150Server(t, store)

	w := pbtp150Do(h, token, http.MethodPost, "/api/tasks/1/intercept-rules/999999999/toggle", `{"enabled":false}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("POST toggle(enabled=false) missing rid=999999999: got %d, want 404", w.Code)
	}
	for _, rid := range []int64{0, -1, -99999} {
		for _, tc := range [][3]string{
			{http.MethodPut, "/api/tasks/1/intercept-rules/" + strconv.FormatInt(rid, 10), `{"action":"allow","kind":"exact_domain","pattern":"a.internal","enabled":true}`},
			{http.MethodPost, "/api/tasks/1/intercept-rules/" + strconv.FormatInt(rid, 10) + "/toggle", `{"enabled":true}`},
		} {
			rec := pbtp150Do(h, token, tc[0], tc[1], tc[2])
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s %s: got %d, want 404", tc[0], tc[1], rec.Code)
			}
		}
	}
}

// #150: db.HostNeedsOwnership が真となる公開対象を完全一致（exact_domain / exact_ip / exact_url）で指す
// 保存済み・無効の許可ルールは、有効な所有確認がなければ PUT・toggle ともに 409 を返し、無効のまま残る。
// 有効な所有確認があるか、非公開対象なら 200 で有効化できる。
func TestPBTPMid150PublicAllowRuleEnableRequiresVerifiedOwnership(t *testing.T) {
	rng := rand.New(rand.NewPCG(15003, 15004))
	const labels = "abcdefghijklmnopqrstuvwxyz0123456789"
	randLabel := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = labels[rng.IntN(len(labels))]
		}
		return string(b)
	}

	now := time.Now().UTC()
	expired := now.Add(-db.OwnershipValidity - time.Hour)

	for trial := range 60 {
		// Pick a randomized target host (public domain, public IP, private IP, reserved domain).
		var host, kind, pattern string
		switch trial % 5 {
		case 0:
			// Public domain (exact_domain)
			host = fmt.Sprintf("%s.%s.example.net", randLabel(5), randLabel(4))
			kind = "exact_domain"
			pattern = host
		case 1:
			// Public domain (exact_url)
			host = fmt.Sprintf("%s.%s.example.org", randLabel(5), randLabel(4))
			kind = "exact_url"
			pattern = fmt.Sprintf("https://%s/%s", host, randLabel(6))
		case 2:
			// Public IP (TEST-NET-2 / 203.0.113.x / 198.51.100.x)
			host = fmt.Sprintf("198.51.100.%d", 1+rng.IntN(250))
			kind = "exact_ip"
			pattern = host
		case 3:
			// Private IP (RFC1918)
			host = fmt.Sprintf("10.%d.%d.%d", rng.IntN(255), rng.IntN(255), 1+rng.IntN(250))
			kind = "exact_ip"
			pattern = host
		case 4:
			// Reserved internal name
			host = fmt.Sprintf("%s.internal", randLabel(6))
			kind = "exact_domain"
			pattern = host
		}

		// Pick ownership scenario: 0=none, 1=expired, 2=unrelated domain, 3=valid live match.
		var owned db.OwnedTargets
		switch rng.IntN(4) {
		case 0:
			owned = nil
		case 1:
			owned = db.OwnedTargets{{ID: 1, Kind: "domain", Value: host, Method: "dns", VerifiedAt: &expired}}
		case 2:
			owned = db.OwnedTargets{{ID: 2, Kind: "domain", Value: "unrelated-" + randLabel(5) + ".net", Method: "dns", VerifiedAt: &now}}
		case 3:
			if kind == "exact_ip" {
				owned = db.OwnedTargets{{ID: 3, Kind: "ip", Value: host, Method: "http", VerifiedAt: &now}}
			} else {
				// Half exact match, half parent-domain DNS match.
				val := host
				if rng.IntN(2) == 0 {
					if idx := strings.IndexByte(host, '.'); idx > 0 {
						val = host[idx+1:]
					}
				}
				owned = db.OwnedTargets{{ID: 3, Kind: "domain", Value: val, Method: "dns", VerifiedAt: &now}}
			}
		}

		wantRefuse := db.HostNeedsOwnership(host) && !owned.Covers(host)
		wantCode := http.StatusOK
		if wantRefuse {
			wantCode = http.StatusConflict
		}

		// Test both toggle and PUT on fresh disabled saved rule instances.
		for _, usePut := range []bool{false, true} {
			store := &pbtp150Store{
				rules: map[int64]*pbtp150Rule{
					10: {id: 10, taskID: 1, enabled: false, action: "allow", kind: kind, pattern: pattern, note: "candidate"},
				},
				ownerships: owned,
			}
			h, token := pbtp150Server(t, store)

			var rec *httptest.ResponseRecorder
			if usePut {
				body, _ := json.Marshal(map[string]any{
					"action":  "allow",
					"kind":    kind,
					"pattern": pattern,
					"note":    "candidate",
					"enabled": true,
				})
				rec = pbtp150Do(h, token, http.MethodPut, "/api/tasks/1/intercept-rules/10", string(body))
			} else {
				rec = pbtp150Do(h, token, http.MethodPost, "/api/tasks/1/intercept-rules/10/toggle", `{"enabled":true}`)
			}

			if rec.Code != wantCode {
				t.Fatalf("trial %d (put=%v host=%q kind=%s needsOwn=%v covers=%v): got status %d (%s), want %d",
					trial, usePut, host, kind, db.HostNeedsOwnership(host), owned.Covers(host), rec.Code, rec.Body.String(), wantCode)
			}
			gotEnabled := store.rules[10].enabled
			if wantRefuse && gotEnabled {
				t.Fatalf("trial %d (put=%v host=%q): refused rule became enabled", trial, usePut, host)
			}
			if !wantRefuse && !gotEnabled {
				t.Fatalf("trial %d (put=%v host=%q): allowed rule stayed disabled", trial, usePut, host)
			}
		}
	}
}
