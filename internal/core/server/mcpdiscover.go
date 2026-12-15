package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/ai/mcphttp"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP が返す転送設定の検証エラー四つは、利用者に見える。
// pgRefreshMCP（server_mgmt.go）が discoverAndCacheMCP の失敗を
// writeErr(502, errMgmtToolDiscoverFail+err.Error()) で応答本文にそのまま載せる。
// ほかの呼び出し元（assembly.go のエージェント組み立て・discoverEmptyMCPsOnStartup の起動時自動発見・
// sync_scopesentry.go の同期・pgSaveMCP の追加直後の発見）はすべて log.Printf に残すか
// 捨てるだけで、エージェントの頭脳入力ではない。だから日本語にする。転送方式の enum
// （stdio/http/sse）と URL はワイヤー識別子なので原文を維持し、UI の mcpPage（転送方式・コマンド・
// リモート URL）と表記を合わせる。
var (
	errMCPDisabled            = locale.T("無効な MCP サーバーには接続できません")
	errMCPStdioNoCommand      = locale.T("stdio の転送方式にコマンドがありません")
	errMCPHTTPNoURL           = locale.T("http の転送方式に URL がありません")
	errMCPSSENoURL            = locale.T("sse の転送方式に URL がありません")
	errMCPUnknownTransportFmt = locale.T("不明な転送方式です: %q")
)

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	// A sealed env that does not open (RFC 0006) is never replaced by an empty one: the
	// server would start or be called without the credentials it was configured with.
	if m.EnvUnreadable {
		return nil, errors.New(errMCPEnvUnreadable)
	}
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, errors.New(errMCPStdioNoCommand)
		}
		// With a command runner (RFC 0004) the MCP server starts there, not next to this process.
		command, args := runner.Wrap(m.Command, jsonStrSlice(m.Args), jsonStrMap(m.Env))
		return mcp.NewStdioClient(ctx, m.Name, command, mcpProcessEnvForCtx(ctx, m), args...)
	case "http":
		if m.URL == "" {
			return nil, errors.New(errMCPHTTPNoURL)
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, errors.New(errMCPSSENoURL)
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf(errMCPUnknownTransportFmt, m.Transport)
	}
}

// mcpProcessEnv is the environment a stdio MCP server is started with, on top of the
// server's own. norma copies os.Environ() into the child and cannot drop a variable, so the
// server's secrets (the database DSN, API keys) are blanked the same way the agent's shell
// blanks them. What the MCP server's own config sets is passed as written.
func mcpProcessEnv(configured json.RawMessage) map[string]string {
	env := agent.SecretBlanks()
	for k, v := range jsonStrMap(configured) {
		env[k] = v
	}
	return env
}

// mcpProcessEnvFor builds the child environment for a stdio MCP server, routing
// browser MCP to LIMINWALL_BROWSER_RUNNER_ADDR when dedicated browser isolation (#248
// Option B) is configured.
func mcpProcessEnvFor(m *db.MCPServer) map[string]string {
	return mcpProcessEnvForCtx(context.Background(), m)
}

// mcpProcessEnvForCtx builds the child environment for a stdio MCP server.
// Dedicated browser-runner (#248 Option B) takes precedence for browser MCP;
// otherwise when a per-task runner container is active on ctx (#245), stdio MCPs
// for that task route to the task container (or fail closed with blank addr).
func mcpProcessEnvForCtx(ctx context.Context, m *db.MCPServer) map[string]string {
	env := mcpProcessEnv(m.Env)
	if m != nil && m.Name == browserMCPName {
		if addr := browserRunnerAddr(); addr != "" {
			env[runner.AddrVar] = addr
			// The browser-runner shares the sandbox network with per-task runner containers
			// (#245), so with task containers on it demands its own dedicated token
			// (deploy/compose/launcher-browser-runner.yml), kept separate from the shared
			// runner token because browser MCP runs without Landlock under the same UID.
			// Always overwrite TokenVar so neither shared/task tokens nor MCP env rows leak.
			env[runner.TokenVar] = runner.DefaultBrowserToken()
			return env
		}
	}
	if target := agent.RunnerTargetFrom(ctx); target.Override {
		env[runner.AddrVar] = target.Addr
		env[runner.TokenVar] = target.Token
	} else if runner.Installed {
		if tok := runner.DefaultToken(); tok != "" {
			env[runner.TokenVar] = tok
		}
	}
	return env
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	if m == nil || !m.Enabled {
		return errors.New(errMCPDisabled)
	}
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf(locale.T("[mcp] %s でツール%d件を見つけ、キャッシュしました"), m.Name, len(tools))
	return nil
}

// startupDiscoverable reports whether startup may launch m to list its tools: only a server
// that is enabled and has no cached tools yet. A server an agent registered is stored
// disabled, so a restart never runs its command. A server whose env does not open is not started.
func startupDiscoverable(m *db.MCPServer) bool {
	return m.Enabled && len(m.Tools) == 0 && !m.EnvUnreadable
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf(locale.T("[mcp] 起動時の自動検出: 一覧を読み取れませんでした: %v"), err)
		return
	}
	for _, m := range servers {
		if !startupDiscoverable(m) {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf(locale.T("[mcp] 起動時の %s の自動検出に失敗しました: %v"), m.Name, err)
		}
		cancel()
	}
}
