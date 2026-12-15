package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0004 の 3d：ランナーを使う構成で、タスクの実行が起動するブラウザー MCP に、
// そのタスクのプロキシの認証情報を渡す。認証情報は引数や環境変数に入れず（ランナーへの
// 中継で argv に載るため）、その実行だけの設定ファイル（0600）で渡す。

func browserRow() *db.MCPServer {
	return &db.MCPServer{
		Name:      browserMCPName,
		Transport: "stdio",
		Command:   "npx",
		Args:      json.RawMessage(`["@playwright/mcp","--headless","--proxy-server","http://127.0.0.1:8788","--config=/old.json"]`),
		Env:       json.RawMessage(`{"NODE_EXTRA_CA_CERTS":"/app/data/runner-ca/ca-cert.pem","PLAYWRIGHT_MCP_PROXY_SERVER":"http://elsewhere:1","PLAYWRIGHT_MCP_CONFIG":"/old.json"}`),
		Enabled:   true,
	}
}

func TestBrowserTaskMCPPassesCredentialInConfigFile(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, "tasks", "3")
	orig := browserRow()
	origArgs := string(orig.Args)
	got, cleanup, err := browserTaskMCP(orig, "http://task-3:0123abcd@127.0.0.1:8788", dataDir, dir)
	if err != nil {
		t.Fatal(err)
	}
	args := decodeStrSlice(got.Args)
	if len(args) != 4 || !slices.Equal(args[:3], []string{"@playwright/mcp", "--headless", "--config"}) {
		t.Fatalf("args = %v, want the proxy flags and the old config replaced by one --config", args)
	}
	path := args[3]
	if filepath.Dir(path) != dir {
		t.Errorf("config file %s must live in %s (a folder the runner sees)", path, dir)
	}
	for _, a := range args {
		if strings.Contains(a, "0123abcd") {
			t.Errorf("the secret must not appear in argv: %v", args)
		}
	}
	env := decodeStrMap(got.Env)
	if _, ok := env["PLAYWRIGHT_MCP_PROXY_SERVER"]; ok {
		t.Error("PLAYWRIGHT_MCP_PROXY_SERVER would replace the proxy (and its credential) from the file")
	}
	if _, ok := env["PLAYWRIGHT_MCP_CONFIG"]; ok {
		t.Error("PLAYWRIGHT_MCP_CONFIG must not point elsewhere")
	}
	if env["NODE_EXTRA_CA_CERTS"] == "" {
		t.Error("other environment must be kept")
	}
	if string(orig.Args) != origArgs {
		t.Error("the stored row must not be changed")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				Proxy struct{ Server, Username, Password string }
			}
			ContextOptions struct {
				IgnoreHTTPSErrors bool
			}
		}
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("config: %v (%s)", err, raw)
	}
	p := cfg.Browser.LaunchOptions.Proxy
	if p.Server != "http://127.0.0.1:8788" || p.Username != "task-3" || p.Password != "0123abcd" {
		t.Errorf("proxy = %+v", p)
	}
	if !cfg.Browser.ContextOptions.IgnoreHTTPSErrors {
		t.Error("the browser must accept the recording proxy's re-signed certificates")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Errorf("config file mode = %v, want 0600", fi.Mode().Perm())
		}
	}

	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("config file must be removed when the run ends: %v", err)
	}
}

// 記録を切っているなど、認証情報のないアドレスなら、行を変えない。
func TestBrowserTaskMCPWithoutCredential(t *testing.T) {
	orig := browserRow()
	dataDir := t.TempDir()
	got, cleanup, err := browserTaskMCP(orig, "http://127.0.0.1:8788", dataDir, filepath.Join(dataDir, "tasks", "3"))
	if err != nil || got != orig {
		t.Errorf("without a credential the row must pass unchanged (err=%v)", err)
	}
	cleanup()
}

// タスクの実行のブラウザー MCP にだけ重ねる。チャット、ほかの MCP、ランナーを使わない
// 構成（taskBrowser が nil）は、そのまま起動する。
func TestMCPForRunAppliesOnlyToTaskBrowser(t *testing.T) {
	dataDir := t.TempDir()
	taskBrowser := func(taskID int64) (string, string, string) {
		return "http://task-7:feedbeef@127.0.0.1:8788", dataDir, filepath.Join(dataDir, "tasks", "7")
	}
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})
	chatCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "s1"})
	other := &db.MCPServer{Name: "fs", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["x"]`)}

	for _, c := range []struct {
		name string
		ctx  context.Context
		m    *db.MCPServer
		tb   func(int64) (string, string, string)
		want bool // overlaid
	}{
		{"task run, browser", taskCtx, browserRow(), taskBrowser, true},
		{"chat run, browser", chatCtx, browserRow(), taskBrowser, false},
		{"task run, another MCP", taskCtx, other, taskBrowser, false},
		{"no runner", taskCtx, browserRow(), nil, false},
	} {
		got, cleanup := mcpForRun(c.ctx, c.m, c.tb)
		overlaid := got != c.m
		if overlaid != c.want {
			t.Errorf("%s: overlaid = %v, want %v", c.name, overlaid, c.want)
		}
		if overlaid && !slices.Contains(decodeStrSlice(got.Args), "--config") {
			t.Errorf("%s: want --config in %s", c.name, got.Args)
		}
		cleanup()
	}
}

// #248 案 B：LIMINWALL_BROWSER_RUNNER_ADDR が設定されているときは browser MCP を専用ランナーへ
// 振り分け、chromiumSandbox: true を有効にして --no-sandbox 引数を除去する。
func TestBrowserRunnerModeEnablesSandboxAndRoutesOnlyBrowserMCP(t *testing.T) {
	t.Setenv(runner.BrowserAddrVar, "browser-runner:8791")
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, "tasks", "9")
	row := browserRow()
	row.Args = json.RawMessage(`["@playwright/mcp","--headless","--no-sandbox","--disable-setuid-sandbox"]`)

	got, cleanup, err := browserTaskMCP(row, "http://task-9:pw99@127.0.0.1:8788", dataDir, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	args := decodeStrSlice(got.Args)
	if slices.Contains(args, "--no-sandbox") || slices.Contains(args, "--disable-setuid-sandbox") {
		t.Fatalf("sandbox disable flags were not stripped: %v", args)
	}
	cfgIdx := slices.Index(args, "--config")
	if cfgIdx < 0 || cfgIdx+1 >= len(args) {
		t.Fatalf("missing --config in %v", args)
	}
	raw, err := os.ReadFile(args[cfgIdx+1])
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				ChromiumSandbox bool `json:"chromiumSandbox"`
			} `json:"launchOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Browser.LaunchOptions.ChromiumSandbox {
		t.Fatalf("chromiumSandbox = false, want true in dedicated browser-runner mode (%s)", raw)
	}

	bEnv := mcpProcessEnvFor(row)
	if bEnv[runner.AddrVar] != "browser-runner:8791" {
		t.Fatalf("browser MCP %s = %q, want browser-runner:8791", runner.AddrVar, bEnv[runner.AddrVar])
	}
	other := &db.MCPServer{Name: "fs", Transport: "stdio", Command: "npx"}
	oEnv := mcpProcessEnvFor(other)
	if oEnv[runner.AddrVar] == "browser-runner:8791" {
		t.Fatalf("non-browser MCP must not route to browser-runner: %q", oEnv[runner.AddrVar])
	}
}
