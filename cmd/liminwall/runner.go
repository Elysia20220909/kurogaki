package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/config"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// sandboxCIDRVar names the network the runner container is on. Connections from it are held to
// stricter rules (server.SandboxGuard, traffic.SetSandboxNet).
const sandboxCIDRVar = "LIMINWALL_SANDBOX_CIDR"

// socksAddrVar is where the server's SOCKS5 gate listens (RFC 0004, 3b): TCP other than HTTP
// and HTTPS, for the runner's commands.
const socksAddrVar = "LIMINWALL_SOCKS_ADDR"

// sandboxConfig reads the runner setup, and refuses a setup that would leave the runner's
// traffic unjudged: a runner without its network named, a network that cannot be read, or no
// recording proxy to judge anything.
func sandboxConfig(runnerAddr, cidr, proxy string) (*net.IPNet, error) {
	if cidr == "" {
		if runnerAddr != "" {
			return nil, fmt.Errorf(locale.T("ランナー（%s）を使うには、ランナーのネットワークの範囲（%s）も必要です"), runner.AddrVar, sandboxCIDRVar)
		}
		return nil, nil
	}
	_, sandbox, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf(locale.T("%s を読めません: %w"), sandboxCIDRVar, err)
	}
	if proxy == "" {
		return nil, errors.New(locale.T("ランナーを使う構成では、記録プロキシ（-proxy）を無効にできません"))
	}
	return sandbox, nil
}

// fileScopeRoots names where the file tools may read and write once commands run in the runner
// (RFC 0004, 3c): the work folders the runner also sees, and, to read only, the skills, the
// archives of noa, the files attached while drafting a task (their paths go into the task's
// description) and the spilled large tool output (the tool's result points there). Everything
// else in the server's container stays out of reach.
func fileScopeRoots(dataDir, skillDir string) (readWrite, readOnly []string) {
	return []string{filepath.Join(dataDir, "tasks"), filepath.Join(dataDir, "sessions")},
		[]string{skillDir, filepath.Join(dataDir, "noa"), filepath.Join(dataDir, "drafts"), agent.CmdOutputRoot(dataDir)}
}

// settleRunnerPaths readies this process for commands that run in the runner; call it before any
// agent can start. The file tools run here, not in the runner, so they are held to the folders the
// runner sees (3c); large tool output, which this process writes, goes where the runner cannot
// plant links (agent.CmdOutDir).
func settleRunnerPaths(dataDir, skillDir string) error {
	if err := guard.SetFileScope(fileScopeRoots(dataDir, skillDir)); err != nil {
		return fmt.Errorf(locale.T("ファイルの道具の範囲を設定できません: %w"), err)
	}
	if err := agent.SetCmdOutputRoot(dataDir); err != nil {
		return fmt.Errorf(locale.T("道具の出力の書き出し先を設定できません: %w"), err)
	}
	return nil
}

// runRunner is "liminwall runner": the process of the runner container. It runs the commands the
// server's relay sends, and offers them the server's recording proxy on its own loopback
// address — the address the server hands out in HTTP_PROXY.
func runRunner(args []string) int {
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	listen := fs.String("listen", ":8790", "address the server's relay connects to")
	proxy := fs.String("proxy", "", "the server's recording proxy (host:port); offered to commands on the same port of 127.0.0.1")
	socks := fs.String("socks", "", "the server's SOCKS5 gate (host:port); offered to commands on the same port of 127.0.0.1")
	// The same default as the server's -data: both containers see the work folders at one path.
	dataDir := fs.String("data", filepath.Join(config.BaseDir(), "data"), "data directory, as the server names it; a command started in a task's or a session's folder there gets a HOME of its own in that folder")
	lockdownFile := fs.String("lockdown-file", runner.ResolveLockdownFile(), "optional path to a persistent or server-managed read-only ABSOLUTE ICE lockdown marker file")
	rejectSelfPeer := fs.Bool("reject-self-peer", false, "reject relay connections from loopback or the runner container's own IPs (#202)")
	tokenFile := fs.String("token-file", "", "optional path to a file containing the shared relay authentication token (#202 / #245)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var token string
	if *tokenFile != "" {
		raw, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Printf("[runner] cannot read -token-file %s: %v", *tokenFile, err)
			return 1
		}
		token = strings.TrimSpace(string(raw))
		if token == "" {
			log.Printf("[runner] -token-file %s is empty", *tokenFile)
			return 1
		}
	}
	for _, upstream := range []string{*proxy, *socks} {
		if upstream == "" {
			continue
		}
		_, port, err := net.SplitHostPort(upstream)
		if err != nil {
			log.Printf("[runner] %v", err)
			return 2
		}
		pl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			log.Printf("[runner] %v", err)
			return 1
		}
		go runner.Forward(pl, upstream)
	}
	data, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Printf("[runner] %v", err)
		return 2
	}
	// Not started with a data dir that is not the server's: no command would be in a run's folder,
	// and every command would get the HOME all runs share without a word.
	if err := runner.CheckDataDir(data); err != nil {
		log.Printf(locale.T("[runner] データのフォルダー（-data %s）に、実行のフォルダー（tasks、sessions）がありません。サーバーと同じ場所を指定してください: %v"), data, err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Printf("[runner] %v", err)
		return 1
	}
	log.Printf(locale.T("[runner] コマンドを待ち受けます: %s（記録プロキシ: %s、SOCKS5: %s）"), *listen, *proxy, *socks)
	log.Printf(locale.T("[runner] データのフォルダー: %s（この中の tasks と sessions から起動したコマンドは、実行ごとの HOME で動きます）"), data)
	log.Printf("[runner] Landlock ABI=%d reject-self-peer=%v token-auth=%v", runner.LandlockABI(), *rejectSelfPeer, token != "")
	log.Printf("[runner] %v", runner.ServeWithOptions(ln, data, runner.ServeOptions{
		LockdownFile:   *lockdownFile,
		Token:          token,
		RejectSelfPeer: *rejectSelfPeer,
	}))
	return 1
}
