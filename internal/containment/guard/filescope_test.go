package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
)

// RFC 0004 の 3c：ランナーを使う構成では、サーバーのプロセスの中で動くファイルの道具が
// 読み書きできる場所を、作業用フォルダー（data/tasks、data/sessions）と、読み取りだけの
// 場所（skills など）に限る。

type scopeFixture struct {
	data, skills, base string
}

// setupScope は、一時フォルダーに data・skills・base（/app の代わり）を作り、範囲を設定する。
func setupScope(t *testing.T) scopeFixture {
	t.Helper()
	root := t.TempDir()
	f := scopeFixture{
		data:   filepath.Join(root, "data"),
		skills: filepath.Join(root, "skills"),
		base:   root,
	}
	for _, d := range []string{
		filepath.Join(f.data, "tasks", "1", "i2"),
		filepath.Join(f.data, "sessions", "s1"),
		filepath.Join(f.data, "traffic", "_ca"),
		filepath.Join(f.data, "noa", "s1"),
		filepath.Join(f.data, "tasks-evil"),
		filepath.Join(f.skills, "recon"),
		f.skills + "2",
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{
		filepath.Join(f.data, "traffic", "_ca", "mitmproxy-ca.pem"),
		filepath.Join(f.base, "jwt.key"),
		filepath.Join(f.skills, "recon", "SKILL.md"),
		filepath.Join(f.data, "noa", "s1", "archive.md"),
		filepath.Join(f.data, "tasks", "1", "notes.md"),
	} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := SetFileScope(
		[]string{filepath.Join(f.data, "tasks"), filepath.Join(f.data, "sessions")},
		[]string{f.skills, filepath.Join(f.data, "noa")},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(clearFileScope)
	return f
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
}

func preFile(t *testing.T, g *Guard, ctx context.Context, tool string, input map[string]any) (bool, string, []byte) {
	t.Helper()
	raw, _ := json.Marshal(input)
	return g.Hooks().PreToolUse(ctx, tool, raw)
}

func wdCtx(dir string) context.Context {
	return intercept.WithReviewWorkingDirectory(context.Background(), dir)
}

func TestFileScopeOffByDefault(t *testing.T) {
	clearFileScope()
	g := New()
	if b, msg, _ := preFile(t, g, context.Background(), "Read", map[string]any{"file_path": "/etc/passwd"}); b {
		t.Fatalf("without a scope, file tools must pass as before; blocked: %s", msg)
	}
}

func TestFileScopeBlocksOutsidePaths(t *testing.T) {
	f := setupScope(t)
	g := New()
	ctx := wdCtx(filepath.Join(f.data, "tasks", "1", "i2"))
	cases := []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": filepath.Join(f.data, "traffic", "_ca", "mitmproxy-ca.pem")}},
		{"Read", map[string]any{"file_path": filepath.Join(f.base, "jwt.key")}},
		{"Read", map[string]any{"file_path": "../../../traffic/_ca/mitmproxy-ca.pem"}},
		{"Read", map[string]any{"file_path": filepath.Join(f.data, "tasks-evil", "x")}},
		{"Read", map[string]any{"file_path": filepath.Join(f.skills+"2", "x")}},
		{"Write", map[string]any{"file_path": filepath.Join(f.base, "new.txt"), "content": "x"}},
		{"Edit", map[string]any{"file_path": filepath.Join(f.base, "jwt.key"), "old_string": "x", "new_string": "y"}},
		{"MultiEdit", map[string]any{"file_path": filepath.Join(f.base, "jwt.key"), "edits": []any{}}},
		{"LS", map[string]any{"path": f.data}},
		{"Glob", map[string]any{"pattern": "**/*.pem", "path": filepath.Join(f.data, "traffic")}},
		{"Grep", map[string]any{"pattern": "PRIVATE", "path": f.base}},
		{"Grep", map[string]any{"pattern": "PRIVATE", "path": "../../.."}}, // data そのもの
	}
	if runtime.GOOS != "windows" { // Windows では、/proc/... は絶対パスにならない
		cases = append(cases, struct {
			tool  string
			input map[string]any
		}{"Read", map[string]any{"file_path": "/proc/self/environ"}})
	}
	for _, c := range cases {
		b, msg, _ := preFile(t, g, ctx, c.tool, c.input)
		if !b {
			t.Errorf("%s %v: want blocked", c.tool, c.input)
			continue
		}
		if !strings.HasPrefix(msg, "【LIMINWALL 平台管控·非目标防御】") {
			t.Errorf("%s: block must use the platform framing, got %q", c.tool, msg)
		}
	}
}

func TestFileScopeAllowsWorkFolders(t *testing.T) {
	f := setupScope(t)
	g := New()
	ctx := wdCtx(filepath.Join(f.data, "tasks", "1", "i2"))
	cases := []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": filepath.Join(f.data, "tasks", "1", "notes.md")}},
		{"Read", map[string]any{"file_path": "../notes.md"}},
		{"Write", map[string]any{"file_path": "report/out.md", "content": "x"}},
		{"Write", map[string]any{"file_path": filepath.Join(f.data, "sessions", "s1", "uploads", "a.txt"), "content": "x"}},
		{"Edit", map[string]any{"file_path": filepath.Join(f.data, "tasks", "1", "notes.md"), "old_string": "x", "new_string": "y"}},
		{"Read", map[string]any{"file_path": filepath.Join(f.skills, "recon", "SKILL.md")}},
		{"Read", map[string]any{"file_path": filepath.Join(f.data, "noa", "s1", "archive.md")}},
		{"Read", map[string]any{"file_path": filepath.Join(os.TempDir(), "norma", "s1", "tasks", "b1.output")}},
		{"LS", map[string]any{}},
		{"Glob", map[string]any{"pattern": "**/*.md"}},
		{"Grep", map[string]any{"pattern": "x", "path": f.skills}},
	}
	for _, c := range cases {
		if b, msg, _ := preFile(t, g, ctx, c.tool, c.input); b {
			t.Errorf("%s %v: want allowed, blocked: %s", c.tool, c.input, msg)
		}
	}
}

// 読み取りだけの場所（skills、noa、バックグラウンドの出力）には、書き込めない。
func TestFileScopeReadOnlyRoots(t *testing.T) {
	f := setupScope(t)
	g := New()
	ctx := wdCtx(filepath.Join(f.data, "tasks", "1"))
	for _, p := range []string{
		filepath.Join(f.skills, "recon", "SKILL.md"),
		filepath.Join(f.data, "noa", "s1", "archive.md"),
		filepath.Join(os.TempDir(), "norma", "s1", "x"),
	} {
		for _, tool := range []string{"Write", "Edit", "MultiEdit"} {
			if b, _, _ := preFile(t, g, ctx, tool, map[string]any{"file_path": p}); !b {
				t.Errorf("%s %s: read-only root must refuse writes", tool, p)
			}
		}
	}
}

// ランナーのコマンドは data/tasks に書き込めるので、外を指すリンクを置ける。
// ファイルの道具は、リンクをたどった先で判定する。
func TestFileScopeFollowsSymlinks(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")
	ctx := wdCtx(task)
	symlinkOrSkip(t, filepath.Join(f.data, "traffic", "_ca", "mitmproxy-ca.pem"), filepath.Join(task, "ca.pem"))
	symlinkOrSkip(t, filepath.Join(f.data, "traffic"), filepath.Join(task, "trafficdir"))
	symlinkOrSkip(t, filepath.Join(f.base, "planted.txt"), filepath.Join(task, "dangling"))

	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "ca.pem"}},
		{"Edit", map[string]any{"file_path": filepath.Join(task, "ca.pem")}},
		{"Write", map[string]any{"file_path": "trafficdir/new.txt", "content": "x"}},
		{"LS", map[string]any{"path": "trafficdir"}},
		// 先のないリンクへの Write は、リンクの先（範囲の外）にファイルを作ってしまう。
		{"Write", map[string]any{"file_path": "dangling", "content": "x"}},
	} {
		if b, _, _ := preFile(t, g, ctx, c.tool, c.input); !b {
			t.Errorf("%s %v: a link pointing outside must be refused", c.tool, c.input)
		}
	}
}

// 作業用フォルダーがわからないときは、相対パスも、空の path も断る（fail closed）。
func TestFileScopeNeedsWorkingDirForRelative(t *testing.T) {
	setupScope(t)
	g := New()
	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "notes.md"}},
		{"LS", map[string]any{}},
		{"Grep", map[string]any{"pattern": "x"}},
	} {
		if b, _, _ := preFile(t, g, context.Background(), c.tool, c.input); !b {
			t.Errorf("%s %v: without a working dir, a relative path must be refused", c.tool, c.input)
		}
	}
	if b, _, _ := g.Hooks().PreToolUse(context.Background(), "Read", []byte("{not json")); !b {
		t.Error("an input that cannot be read must be refused")
	}
}

// 判定したパスそのものをツールに渡す。ほかの引数は変えない。
func TestFileScopeRewritesToCheckedPath(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")
	b, msg, updated := preFile(t, g, wdCtx(task), "Edit", map[string]any{
		"file_path": "./sub/../notes.md", "old_string": "x", "new_string": "y",
	})
	if b {
		t.Fatalf("blocked: %s", msg)
	}
	var got map[string]any
	if err := json.Unmarshal(updated, &got); err != nil {
		t.Fatalf("updated input: %v (%q)", err, updated)
	}
	want, err := evalSymlinks(filepath.Join(task, "notes.md"))
	if err != nil {
		t.Fatal(err)
	}
	if got["file_path"] != want {
		t.Errorf("file_path = %v, want %s", got["file_path"], want)
	}
	if got["old_string"] != "x" || got["new_string"] != "y" {
		t.Errorf("other arguments changed: %v", got)
	}

	_, _, updated = preFile(t, g, wdCtx(task), "LS", map[string]any{})
	_ = json.Unmarshal(updated, &got)
	wantDir, err := evalSymlinks(task)
	if err != nil {
		t.Fatal(err)
	}
	if got["path"] != wantDir {
		t.Errorf("empty path must be pinned to the working dir: got %v, want %s", got["path"], wantDir)
	}
}

// 範囲の外は、監査ログに block の 1 行だけを残す。パスの誤りは悪用と限らないので、
// タスクの隔離（RFC 0005）には回さない。
func TestFileScopeAuditAndNoQuarantine(t *testing.T) {
	f := setupScope(t)
	g := New()
	quarantined := false
	g.SetOnForbidden(func(string, string) { quarantined = true })
	if b, _, _ := preFile(t, g, wdCtx(f.data), "Read", map[string]any{"file_path": filepath.Join(f.base, "jwt.key")}); !b {
		t.Fatal("want blocked")
	}
	audit := g.Audit()
	if len(audit) != 1 || audit[0].Action != "block" || audit[0].Tool != "Read" {
		t.Errorf("want exactly one block row, got %+v", audit)
	}
	if quarantined {
		t.Error("a path outside the scope must not quarantine the task")
	}
}

// ツールの側の encoding/json は、キーの大文字・小文字（"ı" のような折りたたみも含む）を
// 区別しない。判定した file_path のほかに同じ引数とみなされるキーがあれば、後のものが勝つ。
func TestFileScopeRejectsCaseFoldedDuplicateKeys(t *testing.T) {
	f := setupScope(t)
	g := New()
	ctx := wdCtx(filepath.Join(f.data, "tasks", "1"))
	secret := filepath.Join(f.base, "jwt.key")
	for _, key := range []string{"fıle_path", "fİle_path", "FILE_PATH", "File_Path"} {
		for _, tool := range []string{"Read", "Write", "Edit", "MultiEdit"} {
			b, _, updated := preFile(t, g, ctx, tool, map[string]any{"file_path": "notes.md", key: secret})
			if b {
				continue
			}
			var v struct {
				P string `json:"file_path"`
			}
			_ = json.Unmarshal(updated, &v)
			t.Errorf("%s with extra key %q: not blocked; the tool would open %q", tool, key, v.P)
		}
	}
	for _, key := range []string{"PATH", "Path"} {
		if b, _, _ := preFile(t, g, ctx, "LS", map[string]any{"path": ".", key: f.base}); !b {
			t.Errorf("LS with extra key %q: want blocked", key)
		}
	}
}

// タスクを作る画面で添付したファイルは data/drafts に置かれ、そのパスがタスクの説明に入る。
func TestFileScopeReadsDraftUploads(t *testing.T) {
	f := setupScope(t)
	err := SetFileScope(
		[]string{filepath.Join(f.data, "tasks"), filepath.Join(f.data, "sessions")},
		[]string{f.skills, filepath.Join(f.data, "noa"), filepath.Join(f.data, "drafts")},
	)
	if err != nil {
		t.Fatal(err)
	}
	g := New()
	p := filepath.Join(f.data, "drafts", "d1", "uploads", "scope.pdf")
	if b, msg, _ := preFile(t, g, wdCtx(filepath.Join(f.data, "tasks", "1")), "Read", map[string]any{"file_path": p}); b {
		t.Errorf("draft upload must be readable: %s", msg)
	}
}

// ランナーのコマンドは、作業用フォルダーに名前付きパイプを置ける。サーバーの側の Read は、
// 書き手が現れるまで止まってしまう。通常のファイルとフォルダーのほかは断る。
func TestFileScopeRejectsSpecialFiles(t *testing.T) {
	f := setupScope(t)
	g := New()
	fifo := filepath.Join(f.data, "tasks", "1", "pipe.md")
	if err := mkfifo(fifo); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if b, _, _ := preFile(t, g, wdCtx(filepath.Join(f.data, "tasks", "1")), "Read", map[string]any{"file_path": fifo}); !b {
		t.Error("a named pipe must be refused")
	}
}

// ファイル以外の道具には、範囲を当てはめない。
func TestFileScopeLeavesOtherTools(t *testing.T) {
	setupScope(t)
	g := New()
	if b, msg, _ := preFile(t, g, context.Background(), "Bash", map[string]any{"command": "cat /etc/passwd"}); b {
		t.Errorf("Bash is not a file tool (it runs in the runner): %s", msg)
	}
}
