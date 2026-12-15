package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type fakeTaskRuleStore struct {
	mu    sync.Mutex
	rules map[[2]int64]db.AssetInterceptRule
}

func (s *fakeTaskRuleStore) Connect(context.Context) (driver.Conn, error) {
	return &fakeTaskRuleConn{store: s}, nil
}

func (s *fakeTaskRuleStore) Driver() driver.Driver { return nil }

type fakeTaskRuleConn struct {
	store *fakeTaskRuleStore
}

func (c *fakeTaskRuleConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *fakeTaskRuleConn) Close() error                        { return nil }
func (c *fakeTaskRuleConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c *fakeTaskRuleConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM settings") {
		return &fakeTaskRuleRows{cols: []string{"value"}}, nil
	}
	if strings.Contains(query, "FROM task_intercept_rules") {
		taskID, _ := args[0].Value.(int64)
		c.store.mu.Lock()
		defer c.store.mu.Unlock()
		var rows [][]driver.Value
		for key, rule := range c.store.rules {
			if key[0] != taskID {
				continue
			}
			rows = append(rows, []driver.Value{
				rule.ID, rule.Enabled, rule.Action, rule.Kind, rule.Pattern, rule.Note, rule.CreatedAt, rule.UpdatedAt,
			})
		}
		return &fakeTaskRuleRows{
			cols: []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
			rows: rows,
		}, nil
	}
	if strings.Contains(query, "FROM target_ownership") {
		return &fakeTaskRuleRows{
			cols: []string{"id", "kind", "value", "method", "token", "verified_at", "note", "created_at"},
		}, nil
	}
	return nil, driver.ErrSkip
}

func (c *fakeTaskRuleConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(query, "UPDATE task_intercept_rules SET enabled=") {
		ruleID, _ := args[0].Value.(int64)
		taskID, _ := args[1].Value.(int64)
		enabled, _ := args[2].Value.(bool)
		c.store.mu.Lock()
		defer c.store.mu.Unlock()
		key := [2]int64{taskID, ruleID}
		rule, ok := c.store.rules[key]
		if !ok {
			return driver.RowsAffected(0), nil
		}
		rule.Enabled = enabled
		c.store.rules[key] = rule
		return driver.RowsAffected(1), nil
	}
	return nil, driver.ErrSkip
}

type fakeTaskRuleRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeTaskRuleRows) Columns() []string { return r.cols }
func (r *fakeTaskRuleRows) Close() error      { return nil }
func (r *fakeTaskRuleRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestTaskInterceptToggleMissingRuleReturns404(t *testing.T) {
	now := time.Now().UTC()
	store := &fakeTaskRuleStore{
		rules: map[[2]int64]db.AssetInterceptRule{
			{1, 10}: {
				ID:        10,
				Enabled:   true,
				Action:    "allow",
				Kind:      "exact_domain",
				Pattern:   "lab.internal",
				CreatedAt: now,
				UpdatedAt: now,
			},
		},
	}
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { sqlDB.Close() })

	key := []byte("task-intercept-toggle-test-key")
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		jwtKey: key,
		m:      &Manager{pg: &db.DB{DB: sqlDB}},
	}
	handler := s.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// Missing rule must return 404 for both enabled:true and enabled:false.
	for _, body := range []string{`{"enabled":true}`, `{"enabled":false}`} {
		w := doReq(http.MethodPost, "/api/tasks/1/intercept-rules/999/toggle", body)
		if w.Code != http.StatusNotFound {
			t.Errorf("POST toggle missing rule body=%s: status = %d (%s), want 404", body, w.Code, w.Body.String())
		}
	}

	// Rule belonging to another task must also return 404.
	for _, body := range []string{`{"enabled":true}`, `{"enabled":false}`} {
		w := doReq(http.MethodPost, "/api/tasks/2/intercept-rules/10/toggle", body)
		if w.Code != http.StatusNotFound {
			t.Errorf("POST toggle wrong task body=%s: status = %d (%s), want 404", body, w.Code, w.Body.String())
		}
	}

	// Existing rule toggles cleanly in both directions.
	for _, want := range []bool{false, true} {
		body := `{"enabled":false}`
		if want {
			body = `{"enabled":true}`
		}
		w := doReq(http.MethodPost, "/api/tasks/1/intercept-rules/10/toggle", body)
		if w.Code != http.StatusOK {
			t.Fatalf("POST toggle existing rule enabled=%v: status = %d (%s), want 200", want, w.Code, w.Body.String())
		}
		var resp struct {
			OK      bool `json:"ok"`
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if !resp.OK || resp.Enabled != want {
			t.Fatalf("response = %+v, want ok=true enabled=%v", resp, want)
		}
	}
}
