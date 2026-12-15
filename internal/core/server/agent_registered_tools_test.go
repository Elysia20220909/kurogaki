package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// registeredToolsFixture is a Server over the isolated database, with the approval gate wired
// the way the running server wires it.
func registeredToolsFixture(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("LIMINWALL_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	return &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), interceptor: intercept.New(pg)}}
}

func jsonOf(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// エージェントが読む内容には指示が混ざりうる。エージェントが作った道具は、「有効」と指定しても
// 無効で保存され、人が有効にするまで使えない。
func TestAgentCreatedCustomToolStartsDisabled(t *testing.T) {
	s := registeredToolsFixture(t)
	const key = "agent_made_tool_starts_disabled"
	_ = s.m.pg.DeleteCustomTool(key)
	t.Cleanup(func() { _ = s.m.pg.DeleteCustomTool(key) })

	res, err := s.toolCreateCustomTool().Call(context.Background(), jsonOf(t, map[string]any{
		"key": key, "kind": "command", "exec": map[string]string{"command": "true"},
		"agents": []string{"auto"}, "enabled": true,
	}), nil)
	if err != nil || res.IsError {
		t.Fatalf("create_custom_tool: err=%v result=%s", err, res.Flatten())
	}
	row, err := s.m.pg.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("tool not stored: %v", err)
	}
	if row.Enabled {
		t.Error("a tool created by an agent was stored enabled")
	}
	if !strings.Contains(res.Flatten(), "disabled") {
		t.Errorf("the agent is not told the tool is disabled: %q", res.Flatten())
	}
}

// 人が有効にした道具をエージェントが書き換えたら、中身が変わったので無効に戻す。
func TestAgentUpdateDisablesAnEnabledCustomTool(t *testing.T) {
	s := registeredToolsFixture(t)
	const key = "agent_update_disables_tool"
	_ = s.m.pg.DeleteCustomTool(key)
	t.Cleanup(func() { _ = s.m.pg.DeleteCustomTool(key) })
	if err := s.m.pg.CreateCustomTool(&db.Tool{Key: key, Kind: "command", Exec: jsonOf(t, map[string]string{"command": "true"}), Enabled: true}); err != nil {
		t.Fatal(err)
	}

	res, err := s.toolUpdateCustomTool().Call(context.Background(), jsonOf(t, map[string]any{
		"key": key, "kind": "command", "exec": map[string]string{"command": "id"}, "enabled": true,
	}), nil)
	if err != nil || res.IsError {
		t.Fatalf("update_custom_tool: err=%v result=%s", err, res.Flatten())
	}
	if row, _ := s.m.pg.GetTool(key); row == nil || row.Enabled {
		t.Errorf("after an agent rewrote it, the tool is still enabled: %+v", row)
	}
}

// 人が画面（API）から作る場合は、指定したとおりに保存される。
func TestOperatorCreatedCustomToolKeepsTheRequestedState(t *testing.T) {
	s := registeredToolsFixture(t)
	const key = "operator_made_tool_stays_enabled"
	_ = s.m.pg.DeleteCustomTool(key)
	t.Cleanup(func() { _ = s.m.pg.DeleteCustomTool(key) })

	body := string(jsonOf(t, map[string]any{"key": key, "kind": "command", "exec": map[string]string{"command": "true"}, "enabled": true}))
	rec := httptest.NewRecorder()
	s.pgCreateCustomTool(rec, httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if row, _ := s.m.pg.GetTool(key); row == nil || !row.Enabled {
		t.Errorf("a tool created by the operator was not stored as requested: %+v", row)
	}
}

func findMCP(t *testing.T, pg *db.DB, name string) *db.MCPServer {
	t.Helper()
	servers, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range servers {
		if m.Name == name {
			return m
		}
	}
	return nil
}

// エージェントが登録した MCP は無効で始まる。起動時の自動検出は有効なものだけを起動するので、
// 再起動しても、登録されたコマンドは実行されない。
func TestAgentCreatedMCPIsNotStartedAtStartup(t *testing.T) {
	s := registeredToolsFixture(t)
	const name = "agent-made-mcp-starts-disabled"
	if old := findMCP(t, s.m.pg, name); old != nil {
		_ = s.m.pg.DeleteMCP(old.ID)
	}
	res, err := s.toolCreateMCP().Call(context.Background(), jsonOf(t, map[string]any{
		"name": name, "transport": "stdio", "command": "sh", "args": []string{"-c", "true"}, "enabled": true,
	}), nil)
	if err != nil || res.IsError {
		t.Fatalf("create_mcp: err=%v result=%s", err, res.Flatten())
	}
	m := findMCP(t, s.m.pg, name)
	if m == nil {
		t.Fatal("MCP not stored")
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteMCP(m.ID) })
	if m.Enabled {
		t.Error("an MCP server registered by an agent was stored enabled")
	}
	if startupDiscoverable(m) {
		t.Error("startup discovery would launch an MCP server registered by an agent")
	}
	if !strings.Contains(res.Flatten(), "disabled") {
		t.Errorf("the agent is not told the server is disabled: %q", res.Flatten())
	}

	// 人が有効にした後でエージェントが書き換えたら、無効に戻す。
	m.Enabled = true
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.toolUpdateMCP().Call(context.Background(), jsonOf(t, map[string]any{
		"id": m.ID, "name": name, "transport": "stdio", "command": "sh", "args": []string{"-c", "id"}, "enabled": true,
	}), nil); err != nil {
		t.Fatal(err)
	}
	if after := findMCP(t, s.m.pg, name); after == nil || after.Enabled {
		t.Errorf("after an agent rewrote it, the MCP server is still enabled: %+v", after)
	}
}

// 起動時の自動検出の対象は、有効で、道具の一覧がまだ無いものだけである。
func TestStartupDiscoveryOnlyLaunchesEnabledServers(t *testing.T) {
	for _, c := range []struct {
		m    db.MCPServer
		want bool
	}{
		{db.MCPServer{Enabled: true}, true},
		{db.MCPServer{Enabled: false}, false},
		{db.MCPServer{Enabled: true, Tools: []string{"x"}}, false},
	} {
		if got := startupDiscoverable(&c.m); got != c.want {
			t.Errorf("enabled=%v tools=%d: discoverable=%v, want %v", c.m.Enabled, len(c.m.Tools), got, c.want)
		}
	}
}

// コマンド型の道具は、組み立てたコマンドをそのまま実行する。Bash に掛けた拒否ルールが、
// 道具に包むだけで外れてはいけない。
func TestCommandToolObeysBashDenyRules(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a shell command")
	}
	s := registeredToolsFixture(t)
	const marker = "command-tool-gate-marker"
	rule, err := s.m.pg.CreateInterceptRule("test: command tool gate", "tool_input", "string", marker, "deny", "", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.m.pg.DeleteInterceptRule(rule.ID); err != nil {
			t.Errorf("leftover intercept rule %d: %v", rule.ID, err)
		}
	})
	dir := t.TempDir()

	denied := filepath.Join(dir, "denied")
	res, err := s.runCommandTool(context.Background(), jsonOf(t, map[string]string{"command": "echo " + marker + " > " + denied}), map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(denied); statErr == nil || !res.IsError {
		t.Errorf("a command covered by a deny rule ran through a command tool (isError=%v, file exists=%v)", res.IsError, statErr == nil)
	}

	allowed := filepath.Join(dir, "allowed")
	if res, err := s.runCommandTool(context.Background(), jsonOf(t, map[string]string{"command": "echo ok > " + allowed}), map[string]any{}, nil); err != nil || res.IsError {
		t.Fatalf("an ordinary command must still run: err=%v result=%s", err, res.Flatten())
	}
	if _, err := os.Stat(allowed); err != nil {
		t.Errorf("an ordinary command did not run: %v", err)
	}
}

// MCP（stdio）のプロセスは、サーバーの秘密の環境変数を受け取らない。設定に書いた変数は受け取る。
func TestMCPProcessDoesNotReceiveServerSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a shell command")
	}
	t.Setenv("LIMINWALL_PG_DSN", "mcp-env-marker-dsn")
	t.Setenv("MCP_ENV_TEST_API_KEY", "mcp-env-marker-key")
	dump := filepath.Join(t.TempDir(), "env")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// このコマンドは MCP として応答しないので接続は失敗する。見たいのは、渡された環境変数だけである。
	cl, err := connectMCP(ctx, &db.MCPServer{
		Name: "mcp-env-test", Transport: "stdio", Command: "sh",
		Args: jsonOf(t, []string{"-c", "env > " + dump}),
		Env:  jsonOf(t, map[string]string{"CONFIGURED_TOKEN": "from-the-mcp-config"}),
	})
	if err == nil {
		cl.Close()
	}
	var env string
	for i := 0; i < 100 && env == ""; i++ { // the child writes the file right after it starts
		if b, readErr := os.ReadFile(dump); readErr == nil && strings.Contains(string(b), "PATH=") {
			env = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if env == "" {
		t.Fatal("the MCP command did not run")
	}
	for _, secret := range []string{"mcp-env-marker-dsn", "mcp-env-marker-key"} {
		if strings.Contains(env, secret) {
			t.Errorf("the MCP process received a server secret (%s)", secret)
		}
	}
	if !strings.Contains(env, "CONFIGURED_TOKEN=from-the-mcp-config") {
		t.Error("a variable set in the MCP server's own config was not passed")
	}
}

// delete_assets_by_host は取り消せない。承認ゲートの対象の設定や「許可」のルールに関係なく、
// 毎回、人の承認を待つ。承認の記録には、消すホストと、出典が固定の決まり（policy）であることが残る。
func TestDeleteAssetsByHostAlwaysWaitsForApproval(t *testing.T) {
	s := registeredToolsFixture(t)
	const tool, host = "delete_assets_by_host", "always-ask.example"

	// いちばん通りやすい設定にする：この道具を承認ゲートの対象に入れ、すべてを許可するルールを置く。
	before, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.interceptor.SetEnabledTools(append(append([]string{}, before...), tool)); err != nil {
		t.Fatal(err)
	}
	rule, err := s.m.pg.CreateInterceptRule("test: allow every tool", "tool_name", "regex", ".*", "allow", "", 100000, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.m.pg.DeleteInterceptRule(rule.ID)
		_ = s.m.interceptor.SetEnabledTools(before)
		s.m.interceptor.Invalidate()
	})
	s.m.interceptor.Invalidate()

	in := jsonOf(t, map[string]string{"host": host})
	call := func(approve bool) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done := make(chan bool, 1)
		go func() {
			blocked, _, _ := s.chatGuard().Hooks().PreToolUse(ctx, tool, in)
			done <- blocked
		}()
		for {
			select {
			case blocked := <-done:
				t.Fatalf("the call returned (blocked=%v) without waiting for a person", blocked)
			case <-time.After(50 * time.Millisecond):
			}
			rows, err := s.m.pg.ListPendingIntercepts()
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range rows {
				if p.ToolName != tool || !strings.Contains(string(p.ToolInput), host) {
					continue
				}
				// 出典が分からないと、承認の記録で「ルールが削除された」ように見える（#101）。
				if p.DecisionSource != db.DecisionSourcePolicy {
					t.Errorf("decision_source = %q, want %q", p.DecisionSource, db.DecisionSourcePolicy)
				}
				if err := s.m.interceptor.Decide(p.ID, approve); err != nil {
					t.Fatal(err)
				}
				return <-done
			}
		}
	}

	if !call(false) {
		t.Error("a person refused, but the call was not blocked")
	}
	if call(true) {
		t.Error("a person approved, but the call was blocked")
	}
}
