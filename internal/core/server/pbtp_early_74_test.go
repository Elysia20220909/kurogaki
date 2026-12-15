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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// Helper subprocess entrypoint used by TestPBTP74MCPChildEnvBlanksServerSecrets
// and TestPBTP74AgentToolsAndMCPAlwaysDisabled so MCP stdio spawning works
// identically on Windows, Linux, and pre-fix commits without relying on /bin/sh.
func TestPBTP74HelperDumpEnv(t *testing.T) {
	dump := os.Getenv("PBTP74_DUMP_ENV_FILE")
	if dump == "" {
		return
	}
	_ = os.WriteFile(dump, []byte(strings.Join(os.Environ(), "\n")), 0o600)
	os.Exit(0)
}

type pbtp74DBState struct {
	mu      sync.Mutex
	tools   map[string]*db.Tool
	mcps    map[int64]*db.MCPServer
	nextMCP int64
	rules   []db.InterceptRule
	setting map[string]string
}

func newPBTP74DB() *pbtp74DBState {
	return &pbtp74DBState{
		tools:   map[string]*db.Tool{},
		mcps:    map[int64]*db.MCPServer{},
		nextMCP: 1,
		setting: map[string]string{},
	}
}

func (st *pbtp74DBState) openDB() *db.DB {
	return &db.DB{DB: sql.OpenDB(&pbtp74Connector{st: st})}
}

type pbtp74Connector struct{ st *pbtp74DBState }

func (c *pbtp74Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp74Conn{st: c.st}, nil
}
func (c *pbtp74Connector) Driver() driver.Driver { return pbtp74Driver{} }

type pbtp74Driver struct{}

func (pbtp74Driver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

type pbtp74Conn struct{ st *pbtp74DBState }

func (c *pbtp74Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pbtp74Conn) Close() error                        { return nil }
func (c *pbtp74Conn) Begin() (driver.Tx, error)           { return pbtp74Tx{}, nil }

type pbtp74Tx struct{}

func (pbtp74Tx) Commit() error   { return nil }
func (pbtp74Tx) Rollback() error { return nil }

func pbtp74Bytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return append([]byte(nil), x...)
	case string:
		return []byte(x)
	default:
		return nil
	}
}

func (c *pbtp74Conn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()

	switch {
	case strings.Contains(query, "INSERT INTO tools"):
		key, _ := args[0].Value.(string)
		desc, _ := args[1].Value.(string)
		schema := json.RawMessage(pbtp74Bytes(args[2].Value))
		var agents []string
		_ = json.Unmarshal(pbtp74Bytes(args[3].Value), &agents)
		enabled, _ := args[4].Value.(bool)
		kind, _ := args[5].Value.(string)
		execRaw := json.RawMessage(pbtp74Bytes(args[6].Value))
		deferred, _ := args[7].Value.(bool)
		c.st.tools[key] = &db.Tool{
			Key: key, System: false, Description: desc, Schema: schema,
			Agents: agents, Enabled: enabled, Kind: kind, Exec: execRaw, Deferred: deferred,
		}
		return driver.RowsAffected(1), nil

	case strings.Contains(query, "UPDATE tools"):
		key, _ := args[0].Value.(string)
		existing := c.st.tools[key]
		if existing == nil || existing.System {
			return driver.RowsAffected(0), nil
		}
		desc, _ := args[1].Value.(string)
		schema := json.RawMessage(pbtp74Bytes(args[2].Value))
		var agents []string
		_ = json.Unmarshal(pbtp74Bytes(args[3].Value), &agents)
		enabled, _ := args[4].Value.(bool)
		kind, _ := args[5].Value.(string)
		execRaw := json.RawMessage(pbtp74Bytes(args[6].Value))
		deferred, _ := args[7].Value.(bool)
		c.st.tools[key] = &db.Tool{
			Key: key, System: false, Description: desc, Schema: schema,
			Agents: agents, Enabled: enabled, Kind: kind, Exec: execRaw, Deferred: deferred,
		}
		return driver.RowsAffected(1), nil

	case strings.Contains(query, "UPDATE mcp_servers"):
		name, _ := args[0].Value.(string)
		transport, _ := args[1].Value.(string)
		command, _ := args[2].Value.(string)
		argsRaw := json.RawMessage(pbtp74Bytes(args[3].Value))
		envRaw := json.RawMessage(pbtp74Bytes(args[4].Value))
		u, _ := args[5].Value.(string)
		enabled, _ := args[6].Value.(bool)
		insecure, _ := args[7].Value.(bool)
		id, _ := args[8].Value.(int64)
		prevTools := []string(nil)
		if prev := c.st.mcps[id]; prev != nil {
			prevTools = prev.Tools
		}
		c.st.mcps[id] = &db.MCPServer{
			ID: id, Name: name, Transport: transport, Command: command,
			Args: argsRaw, Env: envRaw, URL: u, Enabled: enabled, Insecure: insecure, Tools: prevTools,
		}
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(1), nil
}

func (c *pbtp74Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()

	switch {
	case strings.Contains(query, "FROM tools WHERE key"):
		key, _ := args[0].Value.(string)
		t := c.st.tools[key]
		if t == nil {
			return &pbtp74Rows{cols: []string{"key", "system", "description", "schema", "agents", "enabled", "kind", "exec", "deferred"}}, nil
		}
		agentsJSON, _ := json.Marshal(t.Agents)
		return &pbtp74Rows{
			cols: []string{"key", "system", "description", "schema", "agents", "enabled", "kind", "exec", "deferred"},
			rows: [][]driver.Value{{t.Key, t.System, t.Description, []byte(t.Schema), agentsJSON, t.Enabled, t.Kind, []byte(t.Exec), t.Deferred}},
		}, nil

	case strings.Contains(query, "INSERT INTO mcp_servers"):
		id := c.st.nextMCP
		c.st.nextMCP++
		name, _ := args[0].Value.(string)
		transport, _ := args[1].Value.(string)
		command, _ := args[2].Value.(string)
		argsRaw := json.RawMessage(pbtp74Bytes(args[3].Value))
		envRaw := json.RawMessage(pbtp74Bytes(args[4].Value))
		u, _ := args[5].Value.(string)
		enabled, _ := args[6].Value.(bool)
		insecure, _ := args[7].Value.(bool)
		c.st.mcps[id] = &db.MCPServer{
			ID: id, Name: name, Transport: transport, Command: command,
			Args: argsRaw, Env: envRaw, URL: u, Enabled: enabled, Insecure: insecure,
		}
		return &pbtp74Rows{cols: []string{"id"}, rows: [][]driver.Value{{id}}}, nil

	case strings.Contains(query, "FROM mcp_servers"):
		rows := make([][]driver.Value, 0, len(c.st.mcps))
		for id := int64(1); id < c.st.nextMCP; id++ {
			m := c.st.mcps[id]
			if m == nil {
				continue
			}
			rows = append(rows, []driver.Value{
				m.ID, m.Name, m.Transport, m.Command, []byte(m.Args), []byte(m.Env), m.URL, m.Enabled, m.Insecure,
			})
		}
		return &pbtp74Rows{
			cols: []string{"id", "name", "transport", "command", "args", "env", "url", "enabled", "insecure"},
			rows: rows,
		}, nil

	case strings.Contains(query, "FROM mcp_tools_cache"):
		id, _ := args[0].Value.(int64)
		m := c.st.mcps[id]
		var rows [][]driver.Value
		if m != nil {
			for _, tn := range m.Tools {
				rows = append(rows, []driver.Value{tn})
			}
		}
		return &pbtp74Rows{cols: []string{"tool_name"}, rows: rows}, nil

	case strings.Contains(query, "FROM settings"):
		key, _ := args[0].Value.(string)
		v, ok := c.st.setting[key]
		if !ok {
			return &pbtp74Rows{cols: []string{"value"}}, nil
		}
		return &pbtp74Rows{cols: []string{"value"}, rows: [][]driver.Value{{v}}}, nil

	case strings.Contains(query, "FROM intercept_rules"):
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
		return &pbtp74Rows{
			cols: []string{"id", "name", "enabled", "priority", "match_target", "match_type", "pattern", "action", "message", "timeout_enabled", "timeout_seconds", "timeout_action", "created_at", "updated_at"},
			rows: rows,
		}, nil
	}
	return &pbtp74Rows{cols: []string{"v"}}, nil
}

type pbtp74Rows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *pbtp74Rows) Columns() []string { return r.cols }
func (r *pbtp74Rows) Close() error      { return nil }
func (r *pbtp74Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func pbtp74JSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// PR #74 (6847ff8, item A): Across arbitrary enabled inputs and arbitrary
// sequences of agent create/update vs operator API create/update, tools and
// MCPs written via agent tools are ALWAYS saved disabled, operator API writes
// preserve the requested enabled state, and disabled MCPs are never launched
// by startup auto-discovery.
func TestPBTP74AgentToolsAndMCPAlwaysDisabled(t *testing.T) {
	rng := rand.New(rand.NewPCG(74001, 74002))
	st := newPBTP74DB()
	pg := st.openDB()
	defer pg.Close()

	s := &Server{
		ctx: context.Background(),
		m:   &Manager{pg: pg, dir: t.TempDir(), interceptor: intercept.New(pg)},
	}

	enabledInputs := []any{true, false, nil, "true", 1}
	kinds := []string{"shell", "command", "script", "http"}

	// Property 1: custom tools (agent vs operator API sequences).
	for trial := range 30 {
		key := fmt.Sprintf("pbtp74_tool_%d", trial)
		kind := kinds[rng.IntN(len(kinds))]
		schema := map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}}
		execSpec := map[string]any{"command": "echo hi", "code": "print(1)", "url": "https://example.test/{q}"}

		// Start with either agent create or operator create.
		if rng.IntN(2) == 0 {
			in := map[string]any{"key": key, "kind": kind, "exec": execSpec, "schema": schema}
			if v := enabledInputs[rng.IntN(len(enabledInputs))]; v != nil {
				in["enabled"] = v
			}
			res, err := s.toolCreateCustomTool().Call(context.Background(), pbtp74JSON(t, in), nil)
			if err != nil || res.IsError {
				t.Fatalf("trial %d agent create: err=%v res=%s", trial, err, res.Flatten())
			}
			if row := st.tools[key]; row == nil || row.Enabled {
				t.Fatalf("trial %d: agent-created tool %q stored enabled=%v, want false", trial, key, row)
			}
		} else {
			wantEnabled := rng.IntN(2) == 0
			body := string(pbtp74JSON(t, map[string]any{
				"key": key, "kind": kind, "exec": execSpec, "schema": schema, "enabled": wantEnabled,
			}))
			rec := httptest.NewRecorder()
			s.pgCreateCustomTool(rec, httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(body)))
			if rec.Code != http.StatusOK {
				t.Fatalf("trial %d operator create: status=%d body=%s", trial, rec.Code, rec.Body.String())
			}
			if row := st.tools[key]; row == nil || row.Enabled != wantEnabled {
				t.Fatalf("trial %d: operator-created tool enabled=%v, want %v", trial, row.Enabled, wantEnabled)
			}
		}

		// Apply 3..6 random interleaved agent/operator updates.
		for step := range 3 + rng.IntN(4) {
			nextKind := kinds[rng.IntN(len(kinds))]
			if rng.IntN(2) == 0 {
				// Agent update: must always force Enabled=false regardless of prior state or input.
				in := map[string]any{"key": key, "kind": nextKind, "exec": execSpec, "schema": schema}
				if v := enabledInputs[rng.IntN(len(enabledInputs))]; v != nil {
					in["enabled"] = v
				}
				res, err := s.toolUpdateCustomTool().Call(context.Background(), pbtp74JSON(t, in), nil)
				if err != nil || res.IsError {
					t.Fatalf("trial %d step %d agent update: err=%v res=%s", trial, step, err, res.Flatten())
				}
				if row := st.tools[key]; row == nil || row.Enabled {
					t.Fatalf("trial %d step %d: agent update left tool enabled", trial, step)
				}
			} else {
				// Operator update: must keep the requested enabled flag.
				wantEnabled := rng.IntN(2) == 0
				body := string(pbtp74JSON(t, map[string]any{
					"key": key, "kind": nextKind, "exec": execSpec, "schema": schema, "enabled": wantEnabled,
				}))
				req := httptest.NewRequest(http.MethodPut, "/api/tools/custom/"+key, strings.NewReader(body))
				req.SetPathValue("key", key)
				rec := httptest.NewRecorder()
				s.pgUpdateCustomTool(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("trial %d step %d operator update: status=%d body=%s", trial, step, rec.Code, rec.Body.String())
				}
				if row := st.tools[key]; row == nil || row.Enabled != wantEnabled {
					t.Fatalf("trial %d step %d: operator update enabled=%v, want %v", trial, step, row.Enabled, wantEnabled)
				}
			}
		}
	}

	// Property 2: MCPs created/updated by agents are always disabled; operator API preserves enabled;
	// disabled MCPs are NEVER launched by discoverEmptyMCPsOnStartup.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	markerDir := t.TempDir()
	var disabledMarkers []string

	for trial := range 15 {
		name := fmt.Sprintf("pbtp74-mcp-%d", trial)
		marker := filepath.Join(markerDir, fmt.Sprintf("ran-%d", trial))
		in := map[string]any{
			"name": name, "transport": "stdio", "command": exe,
			"args": []string{"-test.run=^TestPBTP74HelperDumpEnv$"},
			"env":  map[string]string{"PBTP74_DUMP_ENV_FILE": marker},
		}
		if v := enabledInputs[rng.IntN(len(enabledInputs))]; v != nil {
			in["enabled"] = v
		}
		res, callErr := s.toolCreateMCP().Call(context.Background(), pbtp74JSON(t, in), nil)
		if callErr != nil || res.IsError {
			t.Fatalf("trial %d create_mcp: err=%v res=%s", trial, callErr, res.Flatten())
		}
		id := st.nextMCP - 1
		if m := st.mcps[id]; m == nil || m.Enabled {
			t.Fatalf("trial %d: agent-created MCP stored enabled=%+v", trial, m)
		}

		// Operator toggles enabled via pgSaveMCP without changing command/args (so RFC 0006
		// Stage 3 preserves the stored env, and plain updates do not trigger sync discovery).
		opEnabled := rng.IntN(2) == 0
		opBody := string(pbtp74JSON(t, map[string]any{
			"id": id, "name": name, "transport": "stdio", "command": exe,
			"args":    []string{"-test.run=^TestPBTP74HelperDumpEnv$"},
			"enabled": opEnabled,
		}))
		rec := httptest.NewRecorder()
		s.pgSaveMCP(rec, httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(opBody)))
		if rec.Code != http.StatusOK {
			t.Fatalf("trial %d pgSaveMCP: status=%d body=%s", trial, rec.Code, rec.Body.String())
		}
		if m := st.mcps[id]; m == nil || m.Enabled != opEnabled {
			t.Fatalf("trial %d: operator pgSaveMCP enabled=%v, want %v", trial, m.Enabled, opEnabled)
		}

		// Agent rewrites MCP with arbitrary enabled -> must become disabled again.
		upd := map[string]any{
			"id": id, "name": name, "transport": "stdio", "command": exe,
			"args": []string{"-test.run=^TestPBTP74HelperDumpEnv$"},
			"env":  map[string]string{"PBTP74_DUMP_ENV_FILE": marker},
		}
		if v := enabledInputs[rng.IntN(len(enabledInputs))]; v != nil {
			upd["enabled"] = v
		}
		res, callErr = s.toolUpdateMCP().Call(context.Background(), pbtp74JSON(t, upd), nil)
		if callErr != nil || res.IsError {
			t.Fatalf("trial %d update_mcp: err=%v res=%s", trial, callErr, res.Flatten())
		}
		if m := st.mcps[id]; m == nil || m.Enabled {
			t.Fatalf("trial %d: agent-updated MCP stored enabled=%+v", trial, m)
		}
		disabledMarkers = append(disabledMarkers, marker)
	}

	s.discoverEmptyMCPsOnStartup()
	for _, marker := range disabledMarkers {
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("startup discovery launched a disabled agent-registered MCP (marker %s created)", marker)
		}
	}
}

// PR #74 (6847ff8, item B): For arbitrary command templates, parameters, and
// Bash deny rules, runCommandTool's decision to execute agrees with
// intercept.Match("Bash", {"command": rendered}).
func TestPBTP74CommandToolObeysBashDenyRules(t *testing.T) {
	rng := rand.New(rand.NewPCG(74003, 74004))
	outDir := t.TempDir()

	for trial := range 50 {
		st := newPBTP74DB()
		denyToken := fmt.Sprintf("forbid_%x", rng.Uint32())
		denyRegex := fmt.Sprintf("banre_%x", rng.Uint32())
		st.rules = []db.InterceptRule{
			{
				ID: 1, Name: "deny-str", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "string", Pattern: denyToken,
				Action: "deny", Message: "denied-str",
			},
			{
				ID: 2, Name: "deny-re", Enabled: true, Priority: 90,
				MatchTarget: "tool_input", MatchType: "regex", Pattern: `(?i)` + denyRegex,
				Action: "deny", Message: "denied-re",
			},
		}
		pg := st.openDB()
		ic := intercept.New(pg)
		s := &Server{
			ctx: context.Background(),
			m:   &Manager{pg: pg, dir: outDir, interceptor: ic},
		}

		markerFile := filepath.Join(outDir, fmt.Sprintf("cmd-%d", trial))
		var tmpl string
		var params map[string]any
		switch rng.IntN(4) {
		case 0:
			tmpl = "echo {arg} > " + filepath.ToSlash(markerFile)
			params = map[string]any{"arg": "prefix-" + denyToken + "-suffix"}
		case 1:
			tmpl = "echo " + strings.ToUpper(denyRegex) + " {arg} > " + filepath.ToSlash(markerFile)
			params = map[string]any{"arg": fmt.Sprintf("val_%x", rng.Uint32())}
		case 2:
			// Rule hits across template + parameter boundary.
			tmpl = "echo {a}{b} > " + filepath.ToSlash(markerFile)
			params = map[string]any{"a": denyToken[:6], "b": denyToken[6:]}
		case 3:
			tmpl = "echo {arg} > " + filepath.ToSlash(markerFile)
			params = map[string]any{"arg": fmt.Sprintf("safe_%x", rng.Uint32())}
		}

		rendered := renderTemplate(tmpl, params, shellQuote)
		bashIn, _ := json.Marshal(map[string]any{"command": rendered})
		dec, matched := ic.Match("Bash", bashIn)
		wantDenied := matched && dec.Action == "deny"

		if wantDenied {
			res, err := s.runCommandTool(context.Background(), pbtp74JSON(t, map[string]string{"command": tmpl}), params, nil)
			_ = pg.Close()
			if err != nil {
				t.Fatalf("trial %d: unexpected Go error: %v", trial, err)
			}
			if _, statErr := os.Stat(markerFile); statErr == nil || !res.IsError {
				t.Fatalf("trial %d (cmd=%q): Match denied, but runCommandTool ran (isError=%v, fileExists=%v): %s",
					trial, rendered, res.IsError, statErr == nil, res.Flatten())
			}
		} else if runtime.GOOS != "windows" {
			res, err := s.runCommandTool(context.Background(), pbtp74JSON(t, map[string]string{"command": tmpl}), params, nil)
			_ = pg.Close()
			if err != nil || res.IsError {
				t.Fatalf("trial %d (cmd=%q): Match allowed, but runCommandTool failed: err=%v res=%s",
					trial, rendered, err, res.Flatten())
			}
			if _, statErr := os.Stat(markerFile); statErr != nil {
				t.Fatalf("trial %d (cmd=%q): allowed command did not execute: %v", trial, rendered, statErr)
			}
		} else {
			// On Windows, actool.NewBash() requires a POSIX shell; deny enforcement is verified above on all OSes.
			_ = pg.Close()
		}
	}
}

func pbtp74IsSecretEnvKey(key string, keep map[string]bool) bool {
	k := strings.ToUpper(key)
	if k == "LIMINWALL_RUNNER_ADDR" {
		return false
	}
	if strings.HasPrefix(k, "LIMINWALL_") {
		return true
	}
	if keep[k] {
		return false
	}
	for _, exact := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PGPASSWORD", "DATABASE_URL"} {
		if k == exact {
			return true
		}
	}
	for _, suf := range []string{"_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD"} {
		if strings.HasSuffix(k, suf) {
			return true
		}
	}
	return false
}

// PR #74 (6847ff8, item C): When connectMCP launches a stdio MCP child process,
// every server environment variable matching secretEnvKey must be blanked in
// the child, while variables explicitly configured in the MCP's own env pass
// through intact even when their names look like secrets.
func TestPBTP74MCPChildEnvBlanksServerSecrets(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(74005, 74006))
	suffixes := []string{"_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD"}
	dumpDir := t.TempDir()

	for trial := range 8 {
		tag := fmt.Sprintf("T%d_%X", trial, rng.Uint32())
		liminwallVar := "LIMINWALL_PBTP74_" + tag
		liminwallVal := "sec-liminwall-" + tag
		sufVar := fmt.Sprintf("PBTP74_%s%s", tag, suffixes[trial%len(suffixes)])
		sufVal := "sec-suf-" + tag
		exactNames := []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PGPASSWORD", "DATABASE_URL"}
		exactVar := exactNames[trial%len(exactNames)]
		exactVal := "sec-exact-" + tag
		keptSecretVar := fmt.Sprintf("PBTP74_KEPT_%s_API_KEY", tag)
		keptSecretVal := "kept-val-" + tag
		ordinaryVar := "PBTP74_ORD_" + tag
		ordinaryVal := "ord-val-" + tag

		// MCP-configured variables (including secret-shaped and LIMINWALL_-prefixed names).
		mcpSecretVar := fmt.Sprintf("PBTP74_MCP_%s_TOKEN", tag)
		mcpSecretVal := "mcp-cfg-secret-" + tag
		mcpLiminwallOverrideVal := "mcp-override-liminwall-" + tag

		t.Setenv(liminwallVar, liminwallVal)
		t.Setenv(sufVar, sufVal)
		t.Setenv(exactVar, exactVal)
		t.Setenv(keptSecretVar, keptSecretVal)
		t.Setenv(ordinaryVar, ordinaryVal)
		t.Setenv("LIMINWALL_AGENT_ENV_KEEP", keptSecretVar+","+liminwallVar)

		dumpFile := filepath.Join(dumpDir, fmt.Sprintf("env-%d.txt", trial))
		configured := map[string]string{
			"PBTP74_DUMP_ENV_FILE": dumpFile,
			mcpSecretVar:           mcpSecretVal,
		}
		if trial%2 == 1 {
			// Also test MCP config overriding a server LIMINWALL_* secret name.
			configured[liminwallVar] = mcpLiminwallOverrideVal
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cl, connErr := connectMCP(ctx, &db.MCPServer{
			Name:      "pbtp74-mcp-" + tag,
			Transport: "stdio",
			Command:   exe,
			Args:      pbtp74JSON(t, []string{"-test.run=^TestPBTP74HelperDumpEnv$"}),
			Env:       pbtp74JSON(t, configured),
		})
		cancel()
		if connErr == nil && cl != nil {
			_ = cl.Close()
		}

		var raw string
		for range 100 {
			if b, rerr := os.ReadFile(dumpFile); rerr == nil && len(b) > 0 {
				raw = string(b)
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if raw == "" {
			t.Fatalf("trial %d: MCP helper process did not dump environment", trial)
		}

		childEnv := map[string]string{}
		for _, line := range strings.Split(raw, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok && k != "" {
				childEnv[strings.ToUpper(k)] = v
			}
		}

		keepSet := map[string]bool{strings.ToUpper(keptSecretVar): true, strings.ToUpper(liminwallVar): true}
		checkSecretBlank := func(name, forbiddenVal string) {
			if _, overridden := configured[name]; overridden {
				return
			}
			if !pbtp74IsSecretEnvKey(name, keepSet) {
				t.Fatalf("internal test error: expected %s to be classified as secret", name)
			}
			if got := childEnv[strings.ToUpper(name)]; got != "" {
				t.Fatalf("trial %d: secret server env %s leaked value %q to MCP child", trial, name, got)
			}
			if strings.Contains(raw, forbiddenVal) {
				t.Fatalf("trial %d: secret value for %s (%q) appeared in MCP child env", trial, name, forbiddenVal)
			}
		}

		checkSecretBlank(liminwallVar, liminwallVal) // LIMINWALL_* must be blanked even when listed in KEEP!
		checkSecretBlank(sufVar, sufVal)
		checkSecretBlank(exactVar, exactVal)

		if got := childEnv[strings.ToUpper(keptSecretVar)]; got != keptSecretVal {
			t.Fatalf("trial %d: KEEP-listed var %s=%q, want %q", trial, keptSecretVar, got, keptSecretVal)
		}
		if got := childEnv[strings.ToUpper(ordinaryVar)]; got != ordinaryVal {
			t.Fatalf("trial %d: ordinary var %s=%q, want %q", trial, ordinaryVar, got, ordinaryVal)
		}
		for k, want := range configured {
			if got := childEnv[strings.ToUpper(k)]; got != want {
				t.Fatalf("trial %d: MCP configured var %s=%q, want %q", trial, k, got, want)
			}
		}
	}
}
