package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// RFC 0004 の「残る限界」：ランナーは data/tasks と data/sessions に書き込めるので、その中の
// フォルダーを外を指すリンクに差し替えられる。サーバーがそこに作るフォルダーは、リンクを
// たどって外に作られてはいけない。

// plantLink stands in for a runner command that replaced a folder with a link. Windows lets only
// privileged accounts (or developer mode) create one; there the test plants a directory junction,
// which needs no privilege and which os.Root refuses to leave the root through as well.
func plantLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink(target, link)
	if err != nil && runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
		if jerr != nil {
			t.Skipf("cannot create a symbolic link (%v) or a junction (%v: %s) here", err, jerr, out)
		}
		err = nil
	}
	if err != nil {
		t.Fatal(err)
	}
}

func assertNothingIn(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("created outside the runner folder, through the planted link: %s", filepath.Join(dir, e.Name()))
	}
}

// ワーカーの作業フォルダー（tasks/<タスク>/i<意図>）は、tasks/<タスク> がリンクなら作らない。
func TestEnsureRunDirDoesNotFollowRunnerLinkOut(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	plantLink(t, outside, filepath.Join(base, "tasks", "7"))

	ensureRunDir(base, 7, 3)

	assertNothingIn(t, outside)
}

// 共通の入口は、ランナーのフォルダーの中のリンクで外へ出ることを断る。
func TestOpenRunnerDirRefusesLinkOut(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	plantLink(t, outside, filepath.Join(base, "sessions", "conv-1"))

	root, _, err := OpenRunnerDir(base, filepath.Join(base, "sessions", "conv-1", "sub"))
	if err == nil {
		root.Close()
		t.Error("a path through a link out of the runner folder must be refused")
	}
	assertNothingIn(t, outside)
}

// ランナーのフォルダーの外（データのフォルダーそのものや、ほかの場所）は、この入口では扱わない。
func TestOpenRunnerDirRefusesPathOutsideRunnerFolders(t *testing.T) {
	base := t.TempDir()
	for _, dir := range []string{
		base,
		filepath.Join(base, "traffic"),
		filepath.Join(base, "..", "elsewhere"),
		t.TempDir(),
	} {
		if root, _, err := OpenRunnerDir(base, dir); err == nil {
			root.Close()
			t.Errorf("%s is not in a runner folder of %s, but was accepted", dir, base)
		}
	}
}

// 普通の場合は、これまでどおりフォルダーを作り、その中にファイルを作れる。
func TestOpenRunnerDirCreatesAndCreateTempIn(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tasks", "7", "i3", ".tools")
	root, rel, err := OpenRunnerDir(base, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("%s must be created: %v", dir, err)
	}
	f, name, err := CreateTempIn(root, rel, "k-*.py")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if filepath.Dir(f.Name()) != dir {
		t.Errorf("file %s must be created in %s", f.Name(), dir)
	}
	if _, err := root.Stat(name); err != nil {
		t.Errorf("%s must name the file inside the root: %v", name, err)
	}
	if _, _, err := CreateTempIn(root, rel, "a/b-*"); err == nil {
		t.Error("a pattern with a path separator must be refused, as os.CreateTemp does")
	}
}
