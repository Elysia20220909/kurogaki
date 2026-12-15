package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// RFC 0004 の「残る限界」：ランナーは data/tasks に書き込めるので、実行のフォルダーを外を指す
// リンクに差し替えられる。サーバーがそこに作るファイル（スクリプト型のカスタムツールのスクリプト、
// ブラウザー MCP の設定ファイル）は、リンクをたどって外に作られてはいけない。

// plantRunnerLink stands in for a runner command that replaced a folder with a link. Windows lets
// only privileged accounts (or developer mode) create one; there the test plants a directory
// junction, which needs no privilege and which os.Root refuses to leave the root through as well.
func plantRunnerLink(t *testing.T, target, link string) {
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

func assertNothingCreatedIn(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("created outside the runner folder, through the planted link: %s", filepath.Join(dir, e.Name()))
	}
}

// スクリプトは、作業フォルダーの途中がリンクなら作らず、エラーにする。
func TestExecPythonDoesNotFollowRunnerLinkOut(t *testing.T) {
	dataDir, outside := t.TempDir(), t.TempDir()
	plantRunnerLink(t, outside, filepath.Join(dataDir, "tasks", "5"))
	workDir := filepath.Join(dataDir, "tasks", "5", "i3")

	// The interpreter is never reached when the script is refused; a missing one keeps the test
	// independent of python3.
	_, err := execPython(context.Background(), "liminwall-test-no-such-python", dataDir, "test", "print(1)", nil, workDir, nil, 5*time.Second)
	if err == nil {
		t.Error("execPython must fail when the script's folder leads out of the runner folder")
	}
	assertNothingCreatedIn(t, outside)
}

// 認証情報を含む設定ファイルは、タスクのフォルダーがリンクなら外に書かず、エラーにする。
func TestBrowserTaskMCPDoesNotFollowRunnerLinkOut(t *testing.T) {
	dataDir, outside := t.TempDir(), t.TempDir()
	dir := filepath.Join(dataDir, "tasks", "3")
	plantRunnerLink(t, outside, dir)

	_, cleanup, err := browserTaskMCP(browserRow(), "http://task-3:0123abcd@127.0.0.1:8788", dataDir, dir)
	defer cleanup()
	if err == nil {
		t.Error("browserTaskMCP must fail when the task folder leads out of the runner folder")
	}
	assertNothingCreatedIn(t, outside)
}
