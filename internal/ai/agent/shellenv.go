package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/runner"
)

// エージェントのシェルに渡さない環境変数の決め方。サーバー自身の設定（LIMINWALL_*）と、
// 名前から秘密と分かるものを対象にする。
//
// shortcut: これは「env の出力に秘密が混ざって LLM の文脈や記録へ流れる」ことを防ぐだけで、
// 封じ込めではない。シェルはサーバーと同じ OS ユーザーで動くので、/proc や設定ファイルは
// 読める。分離が要るなら RFC 0002 段階 3（別コンテナでの実行）へ進む。
var (
	secretEnvNames    = []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PGPASSWORD", "DATABASE_URL"}
	secretEnvSuffixes = []string{"_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD"}
)

// agentEnvKeepVar は、運用者が診断ツール用に置いたキー（SHODAN_API_KEY など）を
// シェルへ通すための、カンマ区切りの名前の一覧である。LIMINWALL_* は挙げても通さない。
const agentEnvKeepVar = "LIMINWALL_AGENT_ENV_KEEP"

func secretEnvKey(key string, keep map[string]bool) bool {
	k := strings.ToUpper(key)
	if k == runner.AddrVar {
		return false // 秘密ではない。bash の名前で置いた中継が、ランナーの場所を知るために読む
	}
	if strings.HasPrefix(k, "LIMINWALL_") {
		return true
	}
	if keep[k] {
		return false
	}
	for _, n := range secretEnvNames {
		if k == n {
			return true
		}
	}
	for _, s := range secretEnvSuffixes {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	return false
}

func envKeepList() map[string]bool {
	keep := map[string]bool{}
	for _, n := range strings.Split(os.Getenv(agentEnvKeepVar), ",") {
		if n = strings.ToUpper(strings.TrimSpace(n)); n != "" {
			keep[n] = true
		}
	}
	return keep
}

// WithoutSecrets は、env（"KEY=value" の並び）から秘密の変数を除いて返す。
// 子プロセスの環境を自分で組み立てる呼び出し元（利用者定義ツール）が使う。
func WithoutSecrets(env []string) []string {
	keep := envKeepList()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok && secretEnvKey(k, keep) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// shellEnv は、エージェントの Bash・対話シェルに渡す追加の環境変数を返す：サーバーの
// 秘密を空にする指定と、プロキシの変数（proxyEnv）。ランナーを使う構成では、作業用フォルダー
// （dir）の名前も、中継に伝える（runner.DirVar）。中継が自分で調べると、リンクをたどった先の
// 名前になり、ランナーが、コマンドの HOME を別の実行や共有のものにしてしまう（RFC 0004、#175）。norma は子プロセスの環境を
// os.Environ() から作り、ここで返した変数で上書きする。変数を消す手段は無いので、
// 秘密は "KEY=" で空にする（名前は残るが、値は渡らない）。
// RunnerTarget identifies an opt-in per-task runner container endpoint (#245).
// When Override is true, Addr and Token replace the server's default runner
// address for this run; an empty Addr with Override=true intentionally fails
// closed (relay exits 126) instead of falling back to a shared runner.
type RunnerTarget struct {
	Override bool
	Addr     string
	Token    string
}

// RunnerTargetResolver resolves the runner target for an agent run.
type RunnerTargetResolver func(ctx context.Context) RunnerTarget

type runnerTargetCtxKey struct{}

// WithRunnerTarget attaches target to ctx so downstream stdio MCP launches
// inherit the same per-task runner container (#245).
func WithRunnerTarget(ctx context.Context, target RunnerTarget) context.Context {
	if !target.Override {
		return ctx
	}
	return context.WithValue(ctx, runnerTargetCtxKey{}, target)
}

// RunnerTargetFrom extracts a per-task RunnerTarget attached to ctx.
func RunnerTargetFrom(ctx context.Context) RunnerTarget {
	if ctx == nil {
		return RunnerTarget{}
	}
	if v, ok := ctx.Value(runnerTargetCtxKey{}).(RunnerTarget); ok {
		return v
	}
	return RunnerTarget{}
}

func shellEnv(dir, proxyAddr, caCert string) []string {
	return shellEnvWithRunner(dir, proxyAddr, caCert, RunnerTarget{})
}

func shellEnvWithRunner(dir, proxyAddr, caCert string, target RunnerTarget) []string {
	var out []string
	for k := range SecretBlanks() {
		out = append(out, k+"=")
	}
	out = append(out, proxyEnv(proxyAddr, caCert)...)
	if target.Override {
		// Place after SecretBlanks so per-task LIMINWALL_RUNNER_ADDR / LIMINWALL_RUNNER_TOKEN
		// override server env (or blank LIMINWALL_RUNNER_ADDR="" for fail-closed exit 126).
		// runner.forwardEnv never passes LIMINWALL_* into the runner container.
		out = append(out, runner.AddrVar+"="+target.Addr, runner.TokenVar+"="+target.Token)
	} else if runner.Installed {
		// Pass the shared runner relay token only to the server-side bash relay
		// (never in hostexec mode; runner.forwardEnv strips LIMINWALL_* before exec).
		if tok := runner.DefaultToken(); tok != "" {
			out = append(out, runner.TokenVar+"="+tok)
		}
	}
	if abs, err := filepath.Abs(dir); runner.Installed && dir != "" && err == nil {
		out = append(out, runner.DirVar+"="+abs) // 秘密を空にする指定（LIMINWALL_*）より後ろに置く
	}
	return out
}

// SecretBlanks は、サーバーの環境にある秘密の変数を空にする指定（名前 → ""）を返す。
// 子プロセスの環境を os.Environ() から作り、変数を消せない起動経路（エージェントのシェル、
// stdio の MCP サーバー）が、上書きとして渡す。
func SecretBlanks() map[string]string {
	keep := envKeepList()
	out := map[string]string{}
	for _, kv := range os.Environ() {
		if k, _, ok := strings.Cut(kv, "="); ok && k != "" && secretEnvKey(k, keep) {
			out[k] = ""
		}
	}
	return out
}
