package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func repoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// エージェントのコマンドはコンテナの中で動く。root のままだと /app の実行ファイルや
// liminwall.new を書き換えられ、次の起動でそのまま実行される（selfupdate.Bootstrap）。
func TestLocalContainerDoesNotRunAsRoot(t *testing.T) {
	dockerfile := repoFile(t, filepath.Join("deploy", "docker", "Dockerfile.local"))
	runtime := dockerfile[strings.LastIndex(dockerfile, "\nFROM "):]
	if !regexp.MustCompile(`(?m)^USER 1000:1000$`).MatchString(runtime) {
		t.Error("Dockerfile.local の実行用ステージが、root 以外の USER に切り替えていません")
	}
	// /app を実行ユーザーの所有にすると、非 root にした意味がなくなる。
	if regexp.MustCompile(`(?m)^(RUN .*chown|COPY --chown)`).MatchString(runtime) {
		t.Error("Dockerfile.local の実行用ステージが、ファイルの所有者を変えています")
	}

	compose := repoFile(t, filepath.Join("deploy", "compose", "local.yml"))
	for _, needle := range []string{
		`user: "${LIMINWALL_UID:-1000}:${LIMINWALL_GID:-1000}"`,
		"cap_drop: [ALL]",
		// ping は cap_net_raw 付きのファイルで、上限の集合に無いと実行そのものが拒否される。
		"cap_add: [NET_RAW]",
		"security_opt: [no-new-privileges:true]",
	} {
		if !strings.Contains(compose, needle) {
			t.Errorf("docker-compose.local.yml に %q がありません", needle)
		}
	}

	// 起動スクリプトは、ホストの利用者の UID を渡す（data/ と jwt.key を読み書きできるように）。
	if start := repoFile(t, filepath.Join("scripts", "dev", "local-start.sh")); !strings.Contains(start, "LIMINWALL_UID") {
		t.Error("scripts/local-start.sh が LIMINWALL_UID を渡していません")
	}
}

// 上流の導入スクリプト（参考用に残してある）は、危ない既定の動きをしない。
func TestInstallScriptsHaveSafeDefaults(t *testing.T) {
	install := repoFile(t, "install.sh")
	for _, banned := range []string{
		"get.docker.com", // ダウンロードしたスクリプトを root で実行しない
		"usermod",        // 利用者を docker グループ（root 相当）へ足さない
		"-p 5432:5432",   // DB を全インターフェースに公開しない
		".env.example",   // リポジトリに無いファイルを当てにしない
	} {
		if strings.Contains(install, banned) {
			t.Errorf("install.sh に %q が残っています", banned)
		}
	}
	for _, needle := range []string{"umask 077", "-p 127.0.0.1:5432:5432", "chmod 600 config.json"} {
		if !strings.Contains(install, needle) {
			t.Errorf("install.sh に %q がありません", needle)
		}
	}

	// 第三者のイメージは、運用者が名前（とダイジェスト）を指定したときだけ取得する。
	if compose := repoFile(t, "docker-compose.yml"); strings.Contains(compose, "ghcr.io/elysia20220909/liminwall") || !strings.Contains(compose, "image: ${LIMINWALL_IMAGE:?") {
		t.Error("docker-compose.yml が、指定なしで上流のイメージを取得します")
	}
	for _, name := range []string{"install.sh", "update.sh"} {
		if script := repoFile(t, name); !strings.Contains(script, `"${LIMINWALL_IMAGE:-}"`) || strings.Contains(script, "docker compose pull || true") {
			t.Errorf("%s が、LIMINWALL_IMAGE の指定を確かめずにイメージを取得します", name)
		}
	}
}

// 外から取得するイメージと Action は、タグではなく中身（ダイジェスト、コミット）で固定する。
// タグは取得元で差し替えられる。更新は Dependabot の PR で受け取る（.github/dependabot.yml）。
func TestExternalImagesAndActionsArePinned(t *testing.T) {
	digest := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

	from := regexp.MustCompile(`(?m)^FROM (\S+)(?: AS (\S+))?$`)
	for _, name := range []string{"Dockerfile", filepath.Join("deploy", "docker", "Dockerfile.local"), filepath.Join("deploy", "docker", "Dockerfile.range-bridge")} {
		stages := map[string]bool{} // 前のステージの名前は、外のイメージではない
		for _, m := range from.FindAllStringSubmatch(repoFile(t, name), -1) {
			if !stages[m[1]] && !digest.MatchString(m[1]) {
				t.Errorf("%s: FROM %s がダイジェストで固定されていません", name, m[1])
			}
			stages[m[2]] = true
		}
	}

	image := regexp.MustCompile(`(?m)^\s*image:\s*(\S+)$`)
	for _, name := range []string{"docker-compose.yml", filepath.Join("deploy", "compose", "local.yml"), filepath.Join("deploy", "compose", "test.yml")} {
		for _, m := range image.FindAllStringSubmatch(repoFile(t, name), -1) {
			// ${…} は運用者が指定する名前か、手元でビルドするイメージである。
			if !strings.HasPrefix(m[1], "${") && !digest.MatchString(m[1]) {
				t.Errorf("%s: image %s がダイジェストで固定されていません", name, m[1])
			}
		}
	}

	workflows, err := filepath.Glob(filepath.Join("..", "..", "..", ".github", "workflows", "*.yml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("ワークフローが見つかりません: %v", err)
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S+)`)
	commit := regexp.MustCompile(`@[0-9a-f]{40}$`)
	for _, path := range workflows {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range uses.FindAllStringSubmatch(string(b), -1) {
			if !commit.MatchString(m[1]) {
				t.Errorf("%s: uses %s がコミットで固定されていません", filepath.Base(path), m[1])
			}
		}
	}
}

// ダウンロードした内容を、確かめずにシェルへ流し込まない。
func TestDockerfilesDoNotPipeDownloadsIntoAShell(t *testing.T) {
	pipe := regexp.MustCompile(`\|\s*(ba)?sh\b`)
	for _, name := range []string{"Dockerfile", filepath.Join("deploy", "docker", "Dockerfile.local")} {
		for line := range strings.SplitSeq(repoFile(t, name), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && pipe.MatchString(line) {
				t.Errorf("%s: %s", name, strings.TrimSpace(line))
			}
		}
	}
}

// extractShellIfBlock returns the exact `if ... then ... fi` block starting at startNeedle
// (counting nested if/fi pairs so the slice ends at the matching fi, not EOF).
func extractShellIfBlock(t *testing.T, script, startNeedle string) string {
	t.Helper()
	lines := strings.Split(script, "\n")
	startIdx := -1
	for i, line := range lines {
		if strings.Contains(line, startNeedle) {
			startIdx = i
			break
		}
	}
	if startIdx < 0 {
		t.Fatalf("shell block %q not found", startNeedle)
	}
	depth := 0
	for i := startIdx; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "if ") || strings.HasPrefix(trimmed, "if\t") {
			depth++
		}
		if trimmed == "fi" || strings.HasPrefix(trimmed, "fi ") || strings.HasPrefix(trimmed, "fi;") {
			depth--
			if depth == 0 {
				return strings.Join(lines[startIdx:i+1], "\n")
			}
		}
	}
	t.Fatalf("shell block %q had no matching fi", startNeedle)
	return ""
}

// extractComposeServiceBlock returns the YAML body of a top-level service under `services:`.
func extractComposeServiceBlock(t *testing.T, file, compose, service string) string {
	t.Helper()
	lines := strings.Split(compose, "\n")
	inServices := false
	startIdx := -1
	header := "  " + service + ":"
	for i, line := range lines {
		if strings.TrimSpace(line) == "services:" && !strings.HasPrefix(line, " ") {
			inServices = true
			continue
		}
		if !inServices {
			continue
		}
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") {
			break
		}
		if strings.TrimRight(line, " \t") == header {
			startIdx = i + 1
			continue
		}
		if startIdx >= 0 && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			return strings.Join(lines[startIdx:i], "\n")
		}
	}
	if startIdx < 0 {
		t.Fatalf("%s: service %q not found", file, service)
	}
	return strings.Join(lines[startIdx:], "\n")
}

// parseComposeEntrypoint extracts a JSON-array `entrypoint: [...]` line from a service block.
func parseComposeEntrypoint(t *testing.T, file, svcBlock string) []string {
	t.Helper()
	for _, line := range strings.Split(svcBlock, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "entrypoint:") {
			raw := strings.TrimSpace(strings.TrimPrefix(trimmed, "entrypoint:"))
			var out []string
			if err := json.Unmarshal([]byte(raw), &out); err != nil {
				t.Fatalf("%s: failed to parse entrypoint %q: %v", file, raw, err)
			}
			return out
		}
	}
	t.Fatalf("%s: entrypoint line not found", file)
	return nil
}

// #245 / #248: per-task runner containers join the sandbox network. Every relay listener there
// that mounts other tasks' or chats' folders must demand relay token authentication, or a command
// in one task container could drive it and reach sibling task workspaces and chat sessions.
// Moreover, because browser MCP processes inside browser-runner run without Landlock under the
// same UID as browser-runner, browser-runner must use its own dedicated token (separate from the
// shared runner token in runner-auth) so reading it cannot pivot to shared runner:8790 / data/.tools.
func TestTaskContainersRequireTokenOnBrowserRunner(t *testing.T) {
	const baseFile = "deploy/compose/browser-runner.yml"
	const overlay = "deploy/compose/launcher-browser-runner.yml"

	start := repoFile(t, filepath.Join("scripts", "dev", "local-start.sh"))
	taskBlock := extractShellIfBlock(t, start, `if [ "${LIMINWALL_TASK_CONTAINERS:-}" = 1 ]; then`)
	browserBlock := extractShellIfBlock(t, taskBlock, `if [ "${LIMINWALL_BROWSER_RUNNER:-}" = 1 ]; then`)

	launcherPos := strings.Index(taskBlock, "-f deploy/compose/launcher.yml")
	if launcherPos < 0 {
		t.Fatalf("scripts/dev/local-start.sh task-containers block is missing -f deploy/compose/launcher.yml")
	}
	overlayPos := strings.Index(taskBlock, "-f "+overlay)
	if overlayPos < 0 || !strings.Contains(browserBlock, "-f "+overlay) {
		t.Fatalf("scripts/dev/local-start.sh does not add %s inside LIMINWALL_BROWSER_RUNNER=1 within LIMINWALL_TASK_CONTAINERS=1", overlay)
	}
	if overlayPos < launcherPos {
		t.Errorf("%s must come after deploy/compose/launcher.yml so its browser-runner entrypoint wins", overlay)
	}
	for _, needle := range []string{
		".local-runtime/browser-runner-auth/token",
		"chmod 600 .local-runtime/browser-runner-auth/token",
		`chown -R "$LIMINWALL_UID:$LIMINWALL_GID" .local-runtime/browser-runner-auth`,
	} {
		if !strings.Contains(browserBlock, needle) {
			t.Errorf("scripts/dev/local-start.sh browser-runner block is missing %q", needle)
		}
	}

	baseCompose := repoFile(t, baseFile)
	baseBrowserSvc := extractComposeServiceBlock(t, baseFile, baseCompose, "browser-runner")
	baseEntrypoint := parseComposeEntrypoint(t, baseFile, baseBrowserSvc)

	overlayCompose := repoFile(t, overlay)
	overlayBrowserSvc := extractComposeServiceBlock(t, overlay, overlayCompose, "browser-runner")
	overlayEntrypoint := parseComposeEntrypoint(t, overlay, overlayBrowserSvc)
	wantEntrypoint := append(append([]string(nil), baseEntrypoint...), "-token-file", "/run/liminwall-browser-runner/token")
	if !reflect.DeepEqual(overlayEntrypoint, wantEntrypoint) {
		t.Errorf("%s browser-runner entrypoint = %q, want exact base + token-file %q", overlay, overlayEntrypoint, wantEntrypoint)
	}
	if !strings.Contains(overlayBrowserSvc, "../../.local-runtime/browser-runner-auth:/run/liminwall-browser-runner:ro") {
		t.Errorf("%s browser-runner must mount ./.local-runtime/browser-runner-auth:/run/liminwall-browser-runner:ro", overlay)
	}
	for _, forbidden := range []string{"/.local-runtime/runner-auth", "/.local-runtime/launcher-auth", "/run/liminwall-runner", "/run/liminwall-launcher"} {
		if strings.Contains(overlayBrowserSvc, forbidden) {
			t.Errorf("%s browser-runner must NOT reference %q (must keep token isolated from shared runner)", overlay, forbidden)
		}
	}

	overlayLiminwallSvc := extractComposeServiceBlock(t, overlay, overlayCompose, "liminwall")
	for _, needle := range []string{
		"LIMINWALL_BROWSER_RUNNER_TOKEN_FILE: /run/liminwall-browser-runner/token",
		"../../.local-runtime/browser-runner-auth:/run/liminwall-browser-runner:ro",
	} {
		if !strings.Contains(overlayLiminwallSvc, needle) {
			t.Errorf("%s liminwall service is missing %q", overlay, needle)
		}
	}
}
