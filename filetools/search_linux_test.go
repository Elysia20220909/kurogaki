//go:build linux

package filetools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// Grep は、木の中の名前付きパイプと、名前付きパイプへのリンクを読まずに飛ばし、止まらない（#230）。
// 範囲を設定した構成では rg を使わなくなったので、rg が飛ばしていたものを、Go の実装でも飛ばす。
// norma の Go の実装は、os.ReadFile で開くところで待ち続けた。
func TestGrepSkipsNamedPipesInTheTree(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "needle\n")
	pipe := filepath.Join(dir, "pipe.txt")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pipe.txt", filepath.Join(dir, "to-pipe.txt")); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}
	for _, c := range []struct {
		mode  string
		scope Scope
	}{{"by name", nil}, {"rooted", rootedAt(dir)}} {
		done := make(chan string, 1)
		go func() {
			done <- render(NewGrep(c.scope).Call(context.Background(), json.RawMessage(`{"pattern":"needle","output_mode":"content"}`), tc))
		}()
		select {
		case out := <-done:
			if out != "a.txt:1:needle\n" {
				t.Errorf("%s: Grep output %q", c.mode, out)
			}
		case <-time.After(5 * time.Second):
			// 止まった Grep を放す（Linux では、O_RDWR で開いても待たない）。
			if f, err := os.OpenFile(pipe, os.O_RDWR, 0); err == nil {
				f.Close()
			}
			t.Fatalf("%s: Grep blocked on a named pipe in the tree", c.mode)
		}
	}
}
