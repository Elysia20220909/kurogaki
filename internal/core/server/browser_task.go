package server

import (
	"context"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0004, 3d: the browser MCP a task's run starts gets that task's proxy credential, so that
// the recording proxy judges the browser's traffic like the task's commands. The proxy asks
// for it with a 407 (traffic.authorize); Chromium answers from the credential in Playwright's
// launch options.

// mcpForRun returns the server row to start for this run. For the browser MCP of a task run, in
// the runner configuration (taskBrowser set), it is a copy that carries the task's credential;
// otherwise m itself. cleanup removes what the copy left behind and is always safe to call.
func mcpForRun(ctx context.Context, m *db.MCPServer, taskBrowser func(taskID int64) (proxy, dataDir, dir string)) (*db.MCPServer, func()) {
	noop := func() {}
	taskID := agent.RunInfoFrom(ctx).TaskID
	if taskBrowser == nil || m.Name != browserMCPName || taskID == 0 {
		return m, noop
	}
	proxy, dataDir, dir := taskBrowser(taskID)
	run, cleanup, err := browserTaskMCP(m, proxy, dataDir, dir)
	if err != nil {
		// Without the credential the proxy refuses every request: the browser starts, but cannot
		// reach anything. Nothing is let through unjudged.
		log.Printf("[mcp] %s: タスク %d の認証情報を渡せません: %v", m.Name, taskID, err)
		return m, noop
	}
	return run, cleanup
}

// browserTaskMCP returns a copy of the browser MCP row that reads the proxy, with its
// credential, from a config file written to dir (a folder the runner sees, at the same path). dir
// lies in a runner folder of dataDir; the file is created inside that folder with os.Root, so a
// link the runner planted cannot lead the credential out of it.
// The secret stays out of argv and the environment: the relay to the runner carries both on
// a command line. A proxy address without a credential (capture off) leaves m as it is.
// browserRunnerAddr returns the dedicated browser-runner address when configured
// (#248 Option B: LIMINWALL_BROWSER_RUNNER_ADDR=browser-runner:8791).
func browserRunnerAddr() string {
	return strings.TrimSpace(os.Getenv(runner.BrowserAddrVar))
}

func browserTaskMCP(m *db.MCPServer, proxy, dataDir, dir string) (*db.MCPServer, func(), error) {
	noop := func() {}
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		return m, noop, nil
	}
	pass, _ := u.User.Password()
	dedicatedBrowser := browserRunnerAddr() != ""
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				ChromiumSandbox bool `json:"chromiumSandbox,omitempty"`
				Proxy           struct {
					Server   string `json:"server"`
					Username string `json:"username"`
					Password string `json:"password"`
				} `json:"proxy"`
			} `json:"launchOptions"`
			// The recording proxy re-signs every certificate, and Chromium does not read the CA
			// that NODE_EXTRA_CA_CERTS names. The proxy itself does not verify the targets
			// (traffic.Start: SslInsecure), so this check would add nothing.
			ContextOptions struct {
				IgnoreHTTPSErrors bool `json:"ignoreHTTPSErrors"`
			} `json:"contextOptions"`
		} `json:"browser"`
	}
	cfg.Browser.LaunchOptions.ChromiumSandbox = dedicatedBrowser
	cfg.Browser.LaunchOptions.Proxy.Username = u.User.Username()
	cfg.Browser.LaunchOptions.Proxy.Password = pass
	u.User = nil
	cfg.Browser.LaunchOptions.Proxy.Server = u.String()
	cfg.Browser.ContextOptions.IgnoreHTTPSErrors = true
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, noop, err
	}

	root, rel, err := agent.OpenRunnerDir(dataDir, dir)
	if err != nil {
		return nil, noop, err
	}
	f, name, err := agent.CreateTempIn(root, rel, ".browser-mcp-*.json") // mode 0600
	if err != nil {
		root.Close()
		return nil, noop, err
	}
	path := f.Name()
	cleanup := func() {
		_ = root.Remove(name)
		_ = root.Close()
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		cleanup()
		return nil, noop, err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return nil, noop, err
	}

	// A --proxy-server flag or PLAYWRIGHT_MCP_PROXY_SERVER would replace the whole proxy from the
	// file, credential included; another config would replace the file.
	args := stripConfigArgs(stripProxyArgs(decodeStrSlice(m.Args)))
	if dedicatedBrowser {
		// In dedicated browser-runner mode (#248 Option B), strip user-supplied sandbox
		// disable flags so Chromium fails closed instead of silently running unsandboxed.
		args = stripNoSandboxArgs(args)
	}
	args = append(args, "--config", path)
	env := decodeStrMap(m.Env)
	delete(env, "PLAYWRIGHT_MCP_PROXY_SERVER")
	delete(env, "PLAYWRIGHT_MCP_CONFIG")
	run := *m
	run.Args = encodeJSON(args)
	run.Env = encodeJSON(env)
	return &run, cleanup, nil
}

// stripConfigArgs removes --config (both "--config val" and "--config=val").
func stripConfigArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" {
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--config=") {
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// stripNoSandboxArgs removes Chromium sandbox disable flags (--no-sandbox,
// --disable-setuid-sandbox) when dedicated browser-runner isolation is active (#248).
func stripNoSandboxArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--no-sandbox" || a == "--disable-setuid-sandbox" {
			continue
		}
		out = append(out, a)
	}
	return out
}
