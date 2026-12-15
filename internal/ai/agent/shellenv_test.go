package agent

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
)

// runShell は、エージェントの Bash ツールを shellEnv の環境で実際に動かし、出力を返す。
func runShell(t *testing.T, command string) string {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"command": command})
	res, err := actool.NewBash().Call(context.Background(), in,
		&actool.ToolContext{WorkingDir: t.TempDir(), Env: shellEnv("", "", "")})
	if err != nil {
		t.Fatalf("Bash tool: %v", err)
	}
	out, _ := json.Marshal(res)
	if res.IsError || !strings.Contains(string(out), "done") {
		t.Fatal("shell command failed or did not emit its completion marker")
	}
	return string(out)
}

// dumpEnvCommand は、norma の Bash ツールが使うシェル（Linux/macOS は bash、Windows は
// PowerShell）で全環境変数を出力したあと done を出すコマンドを返す。
func dumpEnvCommand() string {
	if runtime.GOOS == "windows" {
		return `Get-ChildItem Env: | ForEach-Object { "$($_.Name)=$($_.Value)" }; Write-Output done`
	}
	return "env; echo done"
}

// エージェントのシェルは、サーバー自身の秘密（DB の接続文字列、API キーなど）を受け取らない。
func TestShellEnvHidesServerSecrets(t *testing.T) {
	const marker = "shellenv-marker-not-a-real-secret"
	for _, k := range []string{"LIMINWALL_PG_DSN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PGPASSWORD", "DATABASE_URL", "SOME_SERVICE_TOKEN", "SOME_CLIENT_SECRET", "SOME_DB_PASSWORD"} {
		t.Setenv(k, marker)
	}
	if out := runShell(t, dumpEnvCommand()); strings.Contains(out, marker) {
		t.Error("the agent's shell can read a server secret from its environment")
	}
}

// 秘密でない変数はそのまま届く。PATH が無いと、診断ツールを起動できない。
func TestShellEnvKeepsOrdinaryVariables(t *testing.T) {
	t.Setenv("SHELLENV_ORDINARY", "ordinary-value")
	cmd := `echo "[$SHELLENV_ORDINARY]"; test -n "$PATH" && echo done`
	if runtime.GOOS == "windows" {
		cmd = `Write-Output "[$env:SHELLENV_ORDINARY]"; if ($env:PATH) { Write-Output done }`
	}
	out := runShell(t, cmd)
	if !strings.Contains(out, "[ordinary-value]") {
		t.Errorf("an ordinary variable must reach the shell: %s", out)
	}
}

// 運用者が診断ツール用に置いたキーは、LIMINWALL_AGENT_ENV_KEEP に名前を挙げれば届く。
func TestShellEnvKeepList(t *testing.T) {
	t.Setenv("SHODAN_API_KEY", "kept-value")
	t.Setenv("OTHER_API_KEY", "dropped-value")
	t.Setenv("LIMINWALL_AGENT_ENV_KEEP", " shodan_api_key , LIMINWALL_PG_DSN")
	t.Setenv("LIMINWALL_PG_DSN", "dsn-value")
	out := runShell(t, dumpEnvCommand())
	if !strings.Contains(out, "kept-value") {
		t.Error("a key named in LIMINWALL_AGENT_ENV_KEEP must reach the shell")
	}
	if strings.Contains(out, "dropped-value") {
		t.Error("a key not named in LIMINWALL_AGENT_ENV_KEEP must stay hidden")
	}
	if strings.Contains(out, "dsn-value") {
		t.Error("LIMINWALL_ variables must stay hidden even when named in the keep list")
	}
}

// プロキシの変数は今までどおり入り、秘密を空にする指定より後ろに来る。
func TestShellEnvKeepsProxyVariables(t *testing.T) {
	t.Setenv("LIMINWALL_PG_DSN", "dsn-value")
	env := shellEnv("", "http://127.0.0.1:8788", "/data/ca.pem")
	for _, want := range []string{"LIMINWALL_PG_DSN=", "HTTP_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/data/ca.pem"} {
		if !slices.Contains(env, want) {
			t.Errorf("shellEnv is missing %q", want)
		}
	}
}

// ランナーを使う構成では、作業用フォルダーの名前を、中継に伝える（RFC 0004、#175）。伝えないと、
// 中継はリンクをたどった先の名前を送り、実行のフォルダーに置かれたリンクを、ランナーが見分けられない。
// 秘密を空にする指定（LIMINWALL_*）より後ろに来る。
func TestShellEnvNamesTheWorkFolderForTheRelay(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(runner.DirVar, "/set/in/the/servers/environment")
	runner.Installed = true
	defer func() { runner.Installed = false }()

	env := shellEnv(dir, "", "")
	if want := runner.DirVar + "=" + dir; len(env) == 0 || env[len(env)-1] != want {
		t.Errorf("shellEnv ends with %q, want %q last", env, want)
	}
}

// ランナーを使わない構成では、伝えない（コマンドのシェルに、LIMINWALL_ の変数を増やさない）。
func TestShellEnvDoesNotNameTheWorkFolderWithoutARunner(t *testing.T) {
	for _, kv := range shellEnv(t.TempDir(), "", "") {
		if strings.HasPrefix(kv, runner.DirVar+"=") {
			t.Errorf("shellEnv has %q without a runner", kv)
		}
	}
}

func TestWithoutSecrets(t *testing.T) {
	got := WithoutSecrets([]string{"PATH=/bin", "LIMINWALL_PG_DSN=x", "liminwall_setup_token=x", "GITHUB_TOKEN=x", "HOME=/h", "malformed"})
	if want := []string{"PATH=/bin", "HOME=/h", "malformed"}; !slices.Equal(got, want) {
		t.Errorf("WithoutSecrets = %v, want %v", got, want)
	}
}

// ランナーの場所は秘密ではない。bash の名前で置いた中継が読むので、シェルにも、
// 自分で環境を組み立てる呼び出し元にも残す（RFC 0004）。消すと、すべてのコマンドが
// 「ランナーが設定されていません」で失敗する。
func TestRunnerAddrReachesTheShell(t *testing.T) {
	t.Setenv(runner.AddrVar, "runner:8790")
	if _, blanked := SecretBlanks()[runner.AddrVar]; blanked {
		t.Errorf("%s is blanked for the shell", runner.AddrVar)
	}
	if got := WithoutSecrets([]string{runner.AddrVar + "=runner:8790"}); len(got) != 1 {
		t.Errorf("%s is dropped from a child's environment", runner.AddrVar)
	}
}

func TestShellEnvWithRunnerOverrideAndFailClosed(t *testing.T) {
	t.Setenv(runner.AddrVar, "runner:8790")
	t.Setenv(runner.TokenVar, "old-server-token")

	// Per-task override sets dedicated runner addr + token after SecretBlanks.
	env := shellEnvWithRunner("", "", "", RunnerTarget{
		Override: true,
		Addr:     "172.31.255.42:8790",
		Token:    "task-42-secret",
	})
	var lastAddr, lastTok string
	for _, kv := range env {
		if strings.HasPrefix(kv, runner.AddrVar+"=") {
			lastAddr = strings.TrimPrefix(kv, runner.AddrVar+"=")
		}
		if strings.HasPrefix(kv, runner.TokenVar+"=") {
			lastTok = strings.TrimPrefix(kv, runner.TokenVar+"=")
		}
	}
	if lastAddr != "172.31.255.42:8790" || lastTok != "task-42-secret" {
		t.Fatalf("unexpected override env: addr=%q tok=%q", lastAddr, lastTok)
	}

	// Fail-closed override explicitly blanks LIMINWALL_RUNNER_ADDR so relay exits 126
	// instead of falling back to shared runner:8790.
	closedEnv := shellEnvWithRunner("", "", "", RunnerTarget{Override: true})
	sawBlankAddr := false
	for _, kv := range closedEnv {
		if kv == runner.AddrVar+"=" {
			sawBlankAddr = true
		}
	}
	if !sawBlankAddr {
		t.Fatalf("fail-closed override must emit %s=, got %v", runner.AddrVar, closedEnv)
	}

	// Context propagation preserves override target.
	ctx := WithRunnerTarget(context.Background(), RunnerTarget{Override: true, Addr: "172.31.255.9:8790", Token: "tok9"})
	got := RunnerTargetFrom(ctx)
	if !got.Override || got.Addr != "172.31.255.9:8790" || got.Token != "tok9" {
		t.Fatalf("RunnerTargetFrom mismatch: %+v", got)
	}

	// Non-override shared runner inherits LIMINWALL_RUNNER_TOKEN_FILE only when runner.Installed.
	tokFile := t.TempDir() + "/runner.token"
	if err := os.WriteFile(tokFile, []byte("shared-runner-secret\n"), 0o600); err != nil {
		t.Fatalf("write runner token file: %v", err)
	}
	t.Setenv(runner.TokenVar, "")
	t.Setenv(runner.TokenFileVar, tokFile)
	runner.Installed = true
	defer func() { runner.Installed = false }()
	sharedEnv := shellEnvWithRunner("", "", "", RunnerTarget{})
	var sharedTok string
	for _, kv := range sharedEnv {
		if strings.HasPrefix(kv, runner.TokenVar+"=") {
			sharedTok = strings.TrimPrefix(kv, runner.TokenVar+"=")
		}
	}
	if sharedTok != "shared-runner-secret" {
		t.Fatalf("expected shared runner token from %s when runner.Installed, got %q", runner.TokenFileVar, sharedTok)
	}
	// Fail-closed task override must NOT receive the shared runner token.
	closedWithShared := shellEnvWithRunner("", "", "", RunnerTarget{Override: true})
	for _, kv := range closedWithShared {
		if kv == runner.TokenVar+"=shared-runner-secret" {
			t.Fatalf("fail-closed task override leaked shared runner token: %v", closedWithShared)
		}
	}
}
