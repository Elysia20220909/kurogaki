package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp68DBState struct {
	mu       sync.Mutex
	settings map[string]string
	rules    []db.InterceptRule
}

func (st *pbtp68DBState) openDB() *db.DB {
	return &db.DB{DB: sql.OpenDB(&pbtp68Connector{st: st})}
}

type pbtp68Connector struct{ st *pbtp68DBState }

func (c *pbtp68Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp68Conn{st: c.st}, nil
}
func (c *pbtp68Connector) Driver() driver.Driver { return pbtp68Driver{} }

type pbtp68Driver struct{}

func (pbtp68Driver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

type pbtp68Conn struct{ st *pbtp68DBState }

func (c *pbtp68Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pbtp68Conn) Close() error                        { return nil }
func (c *pbtp68Conn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }

func (c *pbtp68Conn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}

func (c *pbtp68Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()

	if strings.Contains(query, "FROM settings") {
		key, _ := args[0].Value.(string)
		v, ok := c.st.settings[key]
		if !ok {
			return &pbtp68Rows{cols: []string{"value"}}, nil
		}
		return &pbtp68Rows{cols: []string{"value"}, rows: [][]driver.Value{{v}}}, nil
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
		return &pbtp68Rows{
			cols: []string{"id", "name", "enabled", "priority", "match_target", "match_type", "pattern", "action", "message", "timeout_enabled", "timeout_seconds", "timeout_action", "created_at", "updated_at"},
			rows: rows,
		}, nil
	}
	if strings.Contains(query, "INSERT INTO intercept_pending") {
		return &pbtp68Rows{cols: []string{"id"}, rows: [][]driver.Value{{int64(1)}}}, nil
	}
	return &pbtp68Rows{cols: []string{"v"}}, nil
}

type pbtp68Rows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *pbtp68Rows) Columns() []string { return r.cols }
func (r *pbtp68Rows) Close() error      { return nil }
func (r *pbtp68Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// PR #68 (4ec1527): Across all four agent kinds (worker, planner, main, chat)
// and arbitrary tool inputs and deny rules, any call matching a deny rule is
// blocked and all four agent kinds yield the exact same decision.
func TestPBTP68AllAgentKindsShareApprovalGateDecisions(t *testing.T) {
	rng := rand.New(rand.NewPCG(68001, 68002))
	tools := []string{"Bash", "WebFetch", "Write", "Edit", "Read"}

	for trial := range 80 {
		marker := fmt.Sprintf("deny_marker_%x", rng.Uint32())
		regexWord := fmt.Sprintf("forbid_%x", rng.Uint32())
		rules := []db.InterceptRule{
			{
				ID: 1, Name: "deny-str", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "string", Pattern: marker,
				Action: "deny", Message: "blocked-by-str-" + marker,
			},
			{
				ID: 2, Name: "deny-re", Enabled: true, Priority: 90,
				MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)\b` + regexWord + `\b`,
				Action: "deny", Message: "blocked-by-re-" + regexWord,
			},
		}

		st := &pbtp68DBState{settings: map[string]string{}, rules: rules}
		d := st.openDB()
		ic := intercept.New(d)
		g := guard.NewWithInterceptor(ic)

		// Wire each of the 4 agent kinds using its real hook path.
		p := &Planner{}
		p.SetGuard(g)
		m := &MainAgent{}
		m.SetGuard(g)
		c := &ChatAgent{}
		c.SetGuard(g)

		agentHooks := map[string]*hook.Registry{
			"worker":  g.Hooks(),
			"planner": gateHooks(p.guard),
			"main":    gateHooks(m.guard),
			"chat":    c.guard.Hooks(),
		}

		toolName := tools[rng.IntN(len(tools))]
		var payload map[string]string
		var wantDeny bool
		switch rng.IntN(4) {
		case 0:
			payload = map[string]string{"command": "echo " + marker}
			wantDeny = ic.IsToolEnabled(toolName)
		case 1:
			payload = map[string]string{"url": "https://example.test/" + strings.ToUpper(regexWord)}
			wantDeny = ic.IsToolEnabled(toolName)
		case 2:
			payload = map[string]string{"command": "torsocks curl https://example.test/"}
			wantDeny = true // Tor floor applies to Bash across all kinds
			toolName = "Bash"
		case 3:
			payload = map[string]string{"command": fmt.Sprintf("echo safe_%x", rng.Uint32())}
			wantDeny = false
		}
		raw, _ := json.Marshal(payload)

		var firstKind string
		var firstBlocked bool
		var firstMsg string
		for _, kind := range []string{"worker", "planner", "main", "chat"} {
			ctx := gateContext(context.Background(), int64(trial+1), kind, nil)
			blocked, msg, err := agentHooks[kind].PreToolUse(ctx, toolName, raw)
			if err != nil {
				_ = d.Close()
				t.Fatalf("trial %d kind=%s: unexpected error: %v", trial, kind, err)
			}
			if blocked != wantDeny {
				_ = d.Close()
				t.Fatalf("trial %d kind=%s tool=%s input=%s: blocked=%v, want %v (msg=%q)",
					trial, kind, toolName, raw, blocked, wantDeny, msg)
			}
			if firstKind == "" {
				firstKind, firstBlocked, firstMsg = kind, blocked, msg
			} else if blocked != firstBlocked || msg != firstMsg {
				_ = d.Close()
				t.Fatalf("trial %d tool=%s: %s=(%v,%q) != %s=(%v,%q)",
					trial, toolName, kind, blocked, msg, firstKind, firstBlocked, firstMsg)
			}
		}
		_ = d.Close()
	}
}
