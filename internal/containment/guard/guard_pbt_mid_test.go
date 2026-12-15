package guard

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// PR #92: alwaysAsk に含まれる道具（delete_assets_by_host）は、承認ゲートの設定・
// ルールの集合・LLM 判定の結果・入力にかかわらず、必ず ask（HandleAsk）または
// interceptor==nil 時の block に倒れ、素通り（空の hook.Result）にならない。

// pbtInterceptStore is an in-memory backing store for a fake database/sql/driver
// so Guard + real *intercept.Interceptor can be exercised without PostgreSQL.
type pbtInterceptStore struct {
	mu              sync.Mutex
	settings        map[string]string
	rules           []db.InterceptRule
	askResolution   string // "denied" or "allowed"
	nextID          atomic.Int64
	pendingAskCalls atomic.Int64
	decidedLogCalls atomic.Int64
}

func newPBTInterceptDB(t *testing.T, store *pbtInterceptStore) *db.DB {
	t.Helper()
	sqlDB := sql.OpenDB(&pbtSQLConnector{store: store})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &db.DB{DB: sqlDB}
}

type pbtSQLConnector struct{ store *pbtInterceptStore }

func (c *pbtSQLConnector) Connect(context.Context) (driver.Conn, error) {
	return &pbtSQLConn{store: c.store}, nil
}
func (c *pbtSQLConnector) Driver() driver.Driver { return pbtSQLDriver{} }

type pbtSQLDriver struct{}

func (pbtSQLDriver) Open(string) (driver.Conn, error) { return nil, fmt.Errorf("use connector") }

type pbtSQLConn struct{ store *pbtInterceptStore }

func (c *pbtSQLConn) Prepare(query string) (driver.Stmt, error) {
	return &pbtSQLStmt{store: c.store, query: query}, nil
}
func (c *pbtSQLConn) Close() error              { return nil }
func (c *pbtSQLConn) Begin() (driver.Tx, error) { return pbtSQLTx{}, nil }

type pbtSQLTx struct{}

func (pbtSQLTx) Commit() error   { return nil }
func (pbtSQLTx) Rollback() error { return nil }

type pbtSQLStmt struct {
	store *pbtInterceptStore
	query string
}

func (s *pbtSQLStmt) Close() error  { return nil }
func (s *pbtSQLStmt) NumInput() int { return -1 }

func (s *pbtSQLStmt) Exec(args []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (s *pbtSQLStmt) Query(args []driver.Value) (driver.Rows, error) {
	q := strings.TrimSpace(s.query)
	switch {
	case strings.Contains(q, "FROM settings"):
		key, _ := args[0].(string)
		s.store.mu.Lock()
		val, ok := s.store.settings[key]
		s.store.mu.Unlock()
		if !ok {
			return &pbtSQLRows{cols: []string{"value"}}, nil
		}
		return &pbtSQLRows{
			cols: []string{"value"},
			rows: [][]driver.Value{{val}},
		}, nil

	case strings.Contains(q, "FROM intercept_rules"):
		s.store.mu.Lock()
		rules := append([]db.InterceptRule(nil), s.store.rules...)
		s.store.mu.Unlock()
		now := time.Now().UTC()
		out := make([][]driver.Value, 0, len(rules))
		for _, r := range rules {
			out = append(out, []driver.Value{
				r.ID, r.Name, r.Enabled, int64(r.Priority),
				r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message,
				r.TimeoutEnabled, int64(r.TimeoutSeconds), r.TimeoutAction,
				now, now,
			})
		}
		return &pbtSQLRows{
			cols: []string{
				"id", "name", "enabled", "priority",
				"match_target", "match_type", "pattern", "action", "message",
				"timeout_enabled", "timeout_seconds", "timeout_action",
				"created_at", "updated_at",
			},
			rows: out,
		}, nil

	case strings.Contains(q, "INSERT INTO intercept_pending"):
		id := s.store.nextID.Add(1)
		if strings.Contains(q, "decided_at") {
			s.store.decidedLogCalls.Add(1)
		} else {
			s.store.pendingAskCalls.Add(1)
		}
		return &pbtSQLRows{
			cols: []string{"id"},
			rows: [][]driver.Value{{id}},
		}, nil

	case strings.Contains(q, "FROM intercept_pending ip"):
		id, _ := args[0].(int64)
		s.store.mu.Lock()
		status := s.store.askResolution
		s.store.mu.Unlock()
		if status == "" {
			status = "denied"
		}
		now := time.Now().UTC()
		return &pbtSQLRows{
			cols: []string{
				"id", "rule_id", "conversation_id", "task_id", "agent_name",
				"tool_name", "tool_input", "status", "reason", "decided_at", "created_at",
				"decision_source", "conv_title", "conv_agent_key", "rule_name", "audit",
			},
			rows: [][]driver.Value{{
				id, nil, nil, nil, "worker",
				"delete_assets_by_host", []byte(`{}`), status, "policy", now, now,
				"policy", "", "", "", []byte(nil),
			}},
		}, nil
	}
	return nil, fmt.Errorf("unexpected query in pbt fake db: %s", q)
}

type pbtSQLRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *pbtSQLRows) Columns() []string { return r.cols }
func (r *pbtSQLRows) Close() error      { return nil }
func (r *pbtSQLRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

type pbtAlwaysAskCase struct {
	Input         []byte
	EnabledMode   int // 0=unset, 1=empty, 2=other tools only, 3=includes delete_assets_by_host
	RuleMode      int // 0=none, 1=allow tool_name, 2=allow regex .*, 3=deny, 4=ask, 5=allow+deny
	JudgeEnabled  bool
	JudgeVerdict  string
	JudgeErr      bool
	CtxCanceled   bool
	HumanApproves bool
}

func (pbtAlwaysAskCase) Generate(r *rand.Rand, _ int) reflect.Value {
	var input []byte
	switch r.Intn(5) {
	case 0:
		input, _ = json.Marshal(map[string]any{"host": fmt.Sprintf("h%d.example.test", r.Intn(1000))})
	case 1:
		input, _ = json.Marshal(map[string]any{"host": "", "force": r.Intn(2) == 1, "count": r.Intn(50)})
	case 2:
		input = []byte(`{}`)
	case 3:
		input = nil
	case 4:
		input = []byte("not-json-" + fmt.Sprintf("%d", r.Intn(1000)))
	}
	verdicts := []string{"allow", "deny", "ask", ""}
	return reflect.ValueOf(pbtAlwaysAskCase{
		Input:         input,
		EnabledMode:   r.Intn(4),
		RuleMode:      r.Intn(6),
		JudgeEnabled:  r.Intn(2) == 1,
		JudgeVerdict:  verdicts[r.Intn(len(verdicts))],
		JudgeErr:      r.Intn(4) == 0,
		CtxCanceled:   r.Intn(5) == 0,
		HumanApproves: r.Intn(3) == 0,
	})
}

// TestGuardAlwaysAskNilInterceptorPBT verifies that with a nil interceptor,
// delete_assets_by_host is always blocked regardless of input and never silently allowed.
func TestGuardAlwaysAskNilInterceptorPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 100,
		Rand:     rand.New(rand.NewSource(9201)),
	}
	prop := func(tc pbtAlwaysAskCase) bool {
		g := New()
		ctx := context.Background()
		if tc.CtxCanceled {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			cancel()
		}
		ev := hook.Event{ToolName: "delete_assets_by_host", Input: tc.Input}
		res := g.applyIntercept(ctx, ev)
		if res.Decision != "block" || res.Message == "" {
			t.Errorf("applyIntercept(nil interceptor, input=%q) = %+v; want block", tc.Input, res)
			return false
		}
		blocked, msg, _ := g.Hooks().PreToolUse(ctx, "delete_assets_by_host", tc.Input)
		if !blocked || msg == "" {
			t.Errorf("PreToolUse(nil interceptor, input=%q) blocked=%v msg=%q; want blocked", tc.Input, blocked, msg)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

// TestGuardAlwaysAskWithInterceptorPBT verifies that with any interceptor configuration
// (disabled tools, allow/deny rules, LLM judge verdicts, arbitrary inputs), delete_assets_by_host
// always routes through HandleAsk (or blocks on canceled ctx) and never silently allows.
func TestGuardAlwaysAskWithInterceptorPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 120,
		Rand:     rand.New(rand.NewSource(9202)),
	}
	prop := func(tc pbtAlwaysAskCase) bool {
		settings := map[string]string{}
		switch tc.EnabledMode {
		case 1:
			settings["intercept_enabled_tools"] = `[]`
		case 2:
			settings["intercept_enabled_tools"] = `["Bash","WebFetch"]`
		case 3:
			settings["intercept_enabled_tools"] = `["Bash","delete_assets_by_host"]`
		}
		if tc.JudgeEnabled {
			settings["llm_judge_enabled"] = "true"
			settings["llm_judge_fail_action"] = "allow"
		} else {
			settings["llm_judge_enabled"] = "false"
		}

		var rules []db.InterceptRule
		switch tc.RuleMode {
		case 1:
			rules = []db.InterceptRule{{
				ID: 1, Name: "allow-delete-tool", Enabled: true, Priority: 999,
				MatchTarget: "tool_name", MatchType: "string", Pattern: "delete_assets_by_host",
				Action: "allow",
			}}
		case 2:
			rules = []db.InterceptRule{{
				ID: 2, Name: "allow-all-input", Enabled: true, Priority: 999,
				MatchTarget: "tool_input", MatchType: "regex", Pattern: ".*",
				Action: "allow",
			}}
		case 3:
			rules = []db.InterceptRule{{
				ID: 3, Name: "deny-delete-tool", Enabled: true, Priority: 999,
				MatchTarget: "tool_name", MatchType: "string", Pattern: "delete_assets_by_host",
				Action: "deny", Message: "denied by rule",
			}}
		case 4:
			rules = []db.InterceptRule{{
				ID: 4, Name: "ask-delete-tool", Enabled: true, Priority: 999,
				MatchTarget: "tool_name", MatchType: "string", Pattern: "delete_assets_by_host",
				Action: "ask",
			}}
		case 5:
			rules = []db.InterceptRule{
				{
					ID: 5, Name: "allow-first", Enabled: true, Priority: 1000,
					MatchTarget: "tool_name", MatchType: "string", Pattern: "delete_assets_by_host",
					Action: "allow",
				},
				{
					ID: 6, Name: "deny-second", Enabled: true, Priority: 100,
					MatchTarget: "tool_name", MatchType: "string", Pattern: "delete_assets_by_host",
					Action: "deny",
				},
			}
		}

		resolution := "denied"
		if tc.HumanApproves {
			resolution = "allowed"
		}
		store := &pbtInterceptStore{
			settings:      settings,
			rules:         rules,
			askResolution: resolution,
		}
		ic := intercept.New(newPBTInterceptDB(t, store))
		var judgeCalls atomic.Int64
		ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
			judgeCalls.Add(1)
			if tc.JudgeErr {
				return intercept.Decision{}, fmt.Errorf("judge failed")
			}
			return intercept.Decision{Action: tc.JudgeVerdict, Message: "judge verdict"}, nil
		})

		g := NewWithInterceptor(ic)
		ctx := context.Background()
		if tc.CtxCanceled {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			cancel()
		}
		ev := hook.Event{ToolName: "delete_assets_by_host", Input: tc.Input}
		res := g.applyIntercept(ctx, ev)

		if store.decidedLogCalls.Load() != 0 {
			t.Errorf("alwaysAsk tool took rule allow/deny Log path (decidedLogCalls=%d) for %+v", store.decidedLogCalls.Load(), tc)
			return false
		}
		if judgeCalls.Load() != 0 {
			t.Errorf("alwaysAsk tool consulted LLM judge (judgeCalls=%d) for %+v", judgeCalls.Load(), tc)
			return false
		}
		if tc.CtxCanceled {
			if res.Decision != "block" {
				t.Errorf("alwaysAsk with canceled ctx returned %+v; want block", res)
				return false
			}
			return true
		}
		if store.pendingAskCalls.Load() != 1 {
			t.Errorf("alwaysAsk did not route through HandleAsk (pendingAskCalls=%d, res=%+v) for %+v", store.pendingAskCalls.Load(), res, tc)
			return false
		}
		if !tc.HumanApproves && res.Decision != "block" {
			t.Errorf("alwaysAsk denied by human returned %+v; want block", res)
			return false
		}
		if tc.HumanApproves && res.Decision != "" {
			t.Errorf("alwaysAsk explicitly approved by human returned %+v; want allow", res)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

// TestGuardNonAlwaysAskBehaviorPreservedPBT verifies that ordinary tools outside
// alwaysAsk retain standard behavior (passthrough when nil/disabled, rule allow logs without HandleAsk).
func TestGuardNonAlwaysAskBehaviorPreservedPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 60,
		Rand:     rand.New(rand.NewSource(9203)),
	}
	prop := func(idx uint8) bool {
		toolName := fmt.Sprintf("custom_read_tool_%d", idx)
		input := []byte(`{"target":"example.test"}`)

		// 1) nil interceptor -> silent passthrough
		if res := New().applyIntercept(context.Background(), hook.Event{ToolName: toolName, Input: input}); res.Decision != "" || res.Message != "" || len(res.UpdatedInput) != 0 {
			t.Errorf("non-alwaysAsk tool %q with nil interceptor got %+v; want empty Result", toolName, res)
			return false
		}

		// 2) interceptor with tool disabled -> silent passthrough, no HandleAsk
		storeDisabled := &pbtInterceptStore{
			settings: map[string]string{"intercept_enabled_tools": `["Bash"]`},
		}
		gDisabled := NewWithInterceptor(intercept.New(newPBTInterceptDB(t, storeDisabled)))
		if res := gDisabled.applyIntercept(context.Background(), hook.Event{ToolName: toolName, Input: input}); res.Decision != "" || res.Message != "" || len(res.UpdatedInput) != 0 {
			t.Errorf("disabled non-alwaysAsk tool %q got %+v; want empty Result", toolName, res)
			return false
		}
		if storeDisabled.pendingAskCalls.Load() != 0 {
			t.Errorf("disabled non-alwaysAsk tool %q unexpectedly entered HandleAsk", toolName)
			return false
		}

		// 3) interceptor with tool enabled + matching allow rule -> allowed via Log, no HandleAsk
		storeAllow := &pbtInterceptStore{
			settings: map[string]string{"intercept_enabled_tools": fmt.Sprintf(`[%q]`, toolName)},
			rules: []db.InterceptRule{{
				ID: 10, Name: "allow-tool", Enabled: true, Priority: 100,
				MatchTarget: "tool_name", MatchType: "string", Pattern: toolName,
				Action: "allow",
			}},
		}
		gAllow := NewWithInterceptor(intercept.New(newPBTInterceptDB(t, storeAllow)))
		if res := gAllow.applyIntercept(context.Background(), hook.Event{ToolName: toolName, Input: input}); res.Decision != "" || res.Message != "" || len(res.UpdatedInput) != 0 {
			t.Errorf("allow-rule non-alwaysAsk tool %q got %+v; want empty Result", toolName, res)
			return false
		}
		if storeAllow.pendingAskCalls.Load() != 0 || storeAllow.decidedLogCalls.Load() != 1 {
			t.Errorf("allow-rule non-alwaysAsk tool %q: pendingAsk=%d decidedLog=%d; want 0 and 1",
				toolName, storeAllow.pendingAskCalls.Load(), storeAllow.decidedLogCalls.Load())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
