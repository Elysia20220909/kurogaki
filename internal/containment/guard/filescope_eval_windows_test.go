//go:build windows

package guard

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func plantJunction(t *testing.T, target, link string) {
	t.Helper()
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /j %s -> %s: %v (%s)", link, target, err, out)
	}
}

// Windows では、Go 標準の filepath.EvalSymlinks がディレクトリジャンクション（ModeIrregular）を
// たどらず、そのまま内側のパスとして返すことがある。ジャンクションで範囲の外へ出る操作は、
// LS を含めてすべて断らなければならない。
func TestFileScopeBlocksDirectoryJunctionOut(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")
	ctx := wdCtx(task)
	plantJunction(t, filepath.Join(f.data, "traffic"), filepath.Join(task, "trafficdir"))

	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"LS", map[string]any{"path": "trafficdir"}},
		{"Read", map[string]any{"file_path": filepath.Join("trafficdir", "outside.txt")}},
		{"Write", map[string]any{"file_path": filepath.Join("trafficdir", "new.txt"), "content": "x"}},
	} {
		if b, _, _ := preFile(t, g, ctx, c.tool, c.input); !b {
			t.Errorf("%s %v: a directory junction pointing outside must be refused", c.tool, c.input)
		}
	}
}

// 先が存在しないディレクトリジャンクション（dangling junction）への書き込みも断る。
func TestFileScopeBlocksDanglingDirectoryJunction(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")
	ctx := wdCtx(task)
	plantJunction(t, filepath.Join(f.base, "planted-dir"), filepath.Join(task, "dangling"))

	for _, p := range []string{"dangling", filepath.Join("dangling", "new.txt")} {
		if b, _, _ := preFile(t, g, ctx, "Write", map[string]any{"file_path": p, "content": "x"}); !b {
			t.Errorf("Write %s: a dangling directory junction must be refused", p)
		}
	}
}

// デバイス名前空間（\\.\...、\\?\...）や DOS デバイス名（NUL 等）は、通常のディスク上の
// ファイルとして解決してはならない。
func TestResolveExistingRefusesDevicePaths(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{
		`\\.\NUL`,
		`\\.\pipe\liminwall-filescope-test`,
		`\\?\` + dir,
		filepath.Join(dir, "NUL"),
	} {
		if got, err := resolveExisting(p); err == nil {
			t.Errorf("resolveExisting(%q) = %q, want error", p, got)
		}
	}
}

// C:\Windows\Temp のように親フォルダーの一覧取得（FILE_LIST_DIRECTORY）が拒否されている
// 経路の下でも、SetFileScope とファイルの道具の判定が Access is denied で失敗してはならない。
func TestSetFileScopeWorksUnderTraverseOnlyAncestor(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	sid := "*" + u.User.Sid.String()

	parent := filepath.Join(t.TempDir(), "unlistable")
	data := filepath.Join(parent, "data")
	skills := filepath.Join(parent, "skills")
	task := filepath.Join(data, "tasks", "1")
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join(task, "notes.md")
	if err := os.WriteFile(note, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	// parent 自身だけ一覧取得（RD）を拒否し、子フォルダーへは継承させない（C:\Windows\Temp と同じ）。
	if out, err := exec.Command("icacls", parent, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls /deny: %v (%s)", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("icacls", parent, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore test directory ACL: %v (%s)", err, out)
		}
	})

	if _, err := os.ReadDir(parent); !os.IsPermission(err) {
		t.Fatalf("expected parent listing to be denied, got %v", err)
	}
	if err := SetFileScope([]string{filepath.Join(data, "tasks")}, []string{skills}); err != nil {
		t.Fatalf("SetFileScope under traverse-only ancestor: %v", err)
	}
	t.Cleanup(clearFileScope)

	g := New()
	if b, msg, _ := preFile(t, g, wdCtx(task), "Read", map[string]any{"file_path": "notes.md"}); b {
		t.Errorf("Read inside scope under traverse-only ancestor was blocked: %s", msg)
	}
	if b, _, _ := preFile(t, g, wdCtx(task), "Read", map[string]any{"file_path": filepath.Join(data, "outside.txt")}); !b {
		t.Error("Read outside scope under traverse-only ancestor must still be blocked")
	}
}
