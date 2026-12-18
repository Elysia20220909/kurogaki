// Command liminwall runs the Liminwall backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/launcher"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/config"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/server"
	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

// defaultAddr accepts local connections only; serving other hosts takes an explicit -addr.
const defaultAddr = "127.0.0.1:8787"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println(locale.T("  AI 自律型ペネトレーションテストシステム"))
	fmt.Printf(locale.T("  バージョン %s  ·  %s/%s  ·  %s  ·  待ち受け %s\n\n"),
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	if runner.MaybeExecLandlock(os.Args) {
		os.Exit(126)
	}
	runner.LandlockExecSupported = true
	switch {
	case filepath.Base(os.Args[0]) == "bash":
		// Started under the name "bash": this is the relay the server put first on its own
		// PATH (runner.Install). It hands the command to the runner container (RFC 0004).
		os.Exit(runner.Relay(append([]string{"bash"}, os.Args[1:]...)))
	case len(os.Args) > 1 && os.Args[1] == "runner":
		os.Exit(runRunner(os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "launcher":
		os.Exit(runLauncher(os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "pq":
		os.Exit(runPQ(os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "ice":
		os.Exit(runICE(os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "secrets":
		os.Exit(runSecrets(os.Args[2:]))
	case len(os.Args) > 1 && os.Args[1] == "sensor":
		os.Exit(runSensor(os.Args[2:]))
	}
	os.Exit(run())
}

func run() int {
	var (
		addr      = flag.String("addr", defaultAddr, "HTTP listen address (use :8787 to serve other hosts)")
		dataDir   = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy     = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		tlsCert   = flag.String("tls-cert", "", "certificate file (PEM) to serve HTTPS; needs -tls-key (env: LIMINWALL_TLS_CERT)")
		tlsKey    = flag.String("tls-key", "", "private key file (PEM) to serve HTTPS; needs -tls-cert (env: LIMINWALL_TLS_KEY)")
		tlsAuto   = flag.Bool("tls-auto", false, "serve HTTPS with a self-signed certificate made on first start (env: LIMINWALL_TLS_AUTO=1)")
		tlsPQOnly = flag.Bool("tls-pq-only", false, "require hybrid post-quantum TLS 1.3 key exchange (ML-KEM) for HTTPS clients (env: LIMINWALL_TLS_PQ_ONLY=1)")
	)
	flag.Parse()

	// -tls-auto fills in a self-signed pair only when the operator named no files of their own.
	// It lives next to the executable, like jwt.key: the data directory is browsable from the UI.
	if (*tlsAuto || os.Getenv("LIMINWALL_TLS_AUTO") == "1") &&
		*tlsCert == "" && *tlsKey == "" && os.Getenv("LIMINWALL_TLS_CERT") == "" && os.Getenv("LIMINWALL_TLS_KEY") == "" {
		var err error
		*tlsCert, *tlsKey, err = selfSignedPair(config.BaseDir(), server.ParseAllowedHosts(os.Getenv("LIMINWALL_ALLOWED_HOSTS")), time.Now())
		if err != nil {
			log.Printf("[config] %v", err)
			return 1
		}
	}

	pqOnly := *tlsPQOnly || os.Getenv("LIMINWALL_TLS_PQ_ONLY") == "1"
	// Refuse to start on a broken HTTPS setup before anything else runs: serving plain HTTP
	// instead would expose the login token and the LLM API keys on the wire.
	tlsConfig, err := listenTLSWithOptions(*tlsCert, *tlsKey, pqOnly)
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}

	// A reverse proxy list that cannot be read stops the start: ignoring it would leave every
	// client behind the proxy on one login limit while the operator believes otherwise.
	server.TrustedProxies, err = server.ParseTrustedProxies(os.Getenv(server.TrustedProxiesVar))
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf(locale.T("[config] 設定ファイル: %s"), cfgPath)
	} else {
		log.Printf(locale.T("[config] 設定ファイル: %s (ファイルなし · 環境変数 LIMINWALL_PG_DSN のみ使用)"), cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// RFC 0004: where the commands of agents run. Settled before any agent can start one.
	runnerAddr := os.Getenv(runner.AddrVar)
	launcherAddr := os.Getenv(launcher.AddrVar)
	effectiveRunner := runnerAddr
	if effectiveRunner == "" {
		effectiveRunner = launcherAddr
	}
	server.SandboxNet, err = sandboxConfig(effectiveRunner, os.Getenv(sandboxCIDRVar), *proxy)
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	// The SOCKS5 gate dials for the runner's commands. Without the runner's network named it
	// could not tell the server's own side from a target, so it is not offered.
	if server.SocksAddr = os.Getenv(socksAddrVar); server.SocksAddr != "" && server.SandboxNet == nil {
		log.Printf(locale.T("[config] %s は、ランナーを使う構成（%s と %s）でだけ使えます"), socksAddrVar, runner.AddrVar, sandboxCIDRVar)
		return 1
	}
	switch {
	case effectiveRunner != "" || (offensiveBuild && !hostExecBuild):
		// An offensive build never runs a command next to the server: without a runner the
		// relay refuses each command. No setting changes this; -tags hostexec does.
		cleanup, err := runner.Install()
		if err != nil {
			log.Printf(locale.T("[config] コマンドの中継を用意できません: %v（offensive のビルドは、Linux の Docker 構成のランナーでコマンドを実行します。開発用にサーバーと同じ場所で実行するには -tags hostexec でビルドします）"), err)
			return 1
		}
		defer cleanup()
		if runnerAddr != "" {
			log.Printf(locale.T("[config] エージェントのコマンドは、ランナー（%s）で実行します。通信の出口は記録プロキシだけです"), runnerAddr)
		} else {
			log.Print(locale.T("[config] ランナー（LIMINWALL_RUNNER_ADDR）がありません。エージェントのコマンドは実行されません（RFC 0004）"))
		}
	case offensiveBuild:
		log.Print(locale.T("[config] hostexec のビルドです。エージェントのコマンドをサーバーと同じ場所で実行し、通信の出口を絞りません（開発用）"))
	}

	// jwt.key の置き場所（RFC 0006）。DB を開く前に決める。決められなければ、何も書かずに止まる。
	keys, err := keyDir(os.Getenv, config.BaseDir(), *dataDir)
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.ValidateICEStartupConfig(keys); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}

	// RFC 0003: NewManager 内の初期化（containment 等）も DefenseOnly を参照するため、必ず先に確定する（#251）。
	server.DefenseOnly = !offensiveBuild
	if server.DefenseOnly {
		log.Print(locale.T("[config] 防御専用のビルドです。攻撃シミュレーションは -tags offensive のビルドでだけ動きます"))
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf(locale.T("[config] skill ディレクトリー: %s"), skillDir)
	if runner.Installed {
		if err := settleRunnerPaths(*dataDir, skillDir); err != nil {
			log.Printf("[config] %v", err)
			return 1
		}
	}
	srv := server.New(ctx, mgr, skillDir, *dataDir, keys)
	// 以前の版が平文で保存した LLM の API キーを暗号化する（RFC 0006）。何度動いても同じ結果になる。
	srv.EncryptStoredSecrets(ctx)
	srv.AnnounceSetup(*addr)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           server.SandboxGuard(server.HostGuard(srv.Handler(), server.ParseAllowedHosts(os.Getenv("LIMINWALL_ALLOWED_HOSTS"))), server.SandboxNet),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsConfig,
	}
	if len(server.TrustedProxies) > 0 {
		log.Printf(locale.T("[config] %s: %v からの接続では、ログインの試行回数を X-Forwarded-For の接続元ごとに数えます"), server.TrustedProxiesVar, server.TrustedProxies)
	}
	scheme := "https"
	if tlsConfig != nil {
		if pqOnly {
			log.Printf(locale.T("[config] HTTPS（TLS 1.3 · 耐量子ハイブリッド鍵交換必須: %v）で待ち受けます。証明書の SHA-256 フィンガープリント: %s"), server.PostQuantumCurveNames(), certFingerprint(tlsConfig))
		} else {
			log.Printf(locale.T("[config] HTTPS（TLS 1.3 · 耐量子ハイブリッド鍵交換対応: %v）で待ち受けます。証明書の SHA-256 フィンガープリント: %s"), server.PostQuantumCurveNames(), certFingerprint(tlsConfig))
		}
	} else {
		scheme = "http"
		if warning := server.PlainHTTPWarning(*addr); warning != "" {
			log.Print(warning)
		}
	}

	go func() {
		log.Printf("Liminwall %s backend listening on %s://%s (data=%s, workers=%d)", version, scheme, *addr, *dataDir, mgr.Workers())
		var err error
		if tlsConfig != nil {
			err = httpSrv.ListenAndServeTLS("", "") // the pair is already in TLSConfig
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
