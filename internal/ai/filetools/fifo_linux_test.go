//go:build linux

package filetools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
)

// pipeWait は、道具が名前付きパイプで止まったとみなすまでの時間である（目標：止まらない道具は
// 一瞬で戻る）。
const pipeWait = 5 * time.Second

// 判定（guard）のあとに、根の中のファイルを名前付きパイプへ差し替えても、道具は止まらずに
// エラーで戻る（#212）。書き手や読み手のいない名前付きパイプは、開くところで待ち続けるため、
// サーバーの側の道具が止まっていた。
//
// 断るときの文は、判定が名前付きパイプを断るときの理由と同じにする（エージェントが読むため）。
// LS は、フォルダーでないものを一覧しようとしたエラーになるので、止まらないことだけを見る。
func TestNamedPipeAfterCheckDoesNotBlock(t *testing.T) {
	for _, c := range []struct {
		tool       string
		input      map[string]any
		wantReason bool
	}{
		{"Read", map[string]any{"file_path": "pipe.md"}, true},
		{"Edit", map[string]any{"file_path": "pipe.md", "old_string": "a", "new_string": "b"}, true},
		{"MultiEdit", map[string]any{"file_path": "pipe.md", "edits": []any{
			map[string]any{"old_string": "a", "new_string": "b"},
		}}, true},
		// Write は、読み手のいない名前付きパイプを、書き込みで開くところで待つ。
		{"Write", map[string]any{"file_path": "pipe.md", "content": "planted"}, true},
		{"LS", map[string]any{"path": "pipe.md"}, false},
	} {
		t.Run(c.tool, func(t *testing.T) {
			dir := t.TempDir()
			pipe := filepath.Join(dir, "pipe.md")
			if err := guard.SetFileScope([]string{dir}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := intercept.WithReviewWorkingDirectory(context.Background(), dir)
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				t.Fatal(err)
			}
			// 判定が名前付きパイプを断るときの理由。判定のあとに差し替えられた場合の道具の文と比べる。
			raw, _ := json.Marshal(map[string]any{"file_path": pipe})
			blocked, checkReason, _ := guard.New().Hooks().PreToolUse(ctx, "Read", raw)
			if !blocked {
				t.Fatal("the check must refuse a named pipe")
			}

			// 判定を通ったあとに差し替えられた場合として、道具を名前付きパイプに直接向ける。
			raw, _ = json.Marshal(c.input)
			tool := ourTools(guard.FileScope)[c.tool]
			done := make(chan string, 1)
			go func() {
				done <- render(tool.Call(ctx, raw, &actool.ToolContext{WorkingDir: dir}))
			}()

			var out string
			select {
			case out = <-done:
			case <-time.After(pipeWait):
				// 止まった道具を放すため、反対の端を開いてすぐ閉じる（Linux では、O_RDWR は待たない）。
				// 開くところで待っていた道具は進み、読む側は書き手がいないので終わりを読む。
				if f, err := os.OpenFile(pipe, os.O_RDWR, 0); err == nil {
					f.Close()
				}
				select {
				case <-done:
				case <-time.After(pipeWait):
				}
				t.Fatalf("%s blocked on a named pipe for %s", c.tool, pipeWait)
			}

			if !strings.HasPrefix(out, "Error") {
				t.Fatalf("%s must fail on a named pipe, got: %s", c.tool, out)
			}
			if !c.wantReason {
				return
			}
			// 道具の文は "Error reading pipe.md: open /abs/pipe.md: <理由>" の形になる。
			// 理由は ASCII の ": " を含まないので、最後の ": " のあとが理由になる。
			reason := ""
			if i := strings.LastIndex(out, ": "); i >= 0 {
				reason = strings.TrimSpace(out[i+2:])
			}
			if reason == "" || !strings.Contains(checkReason, reason) {
				t.Errorf("%s must refuse a named pipe with the check's reason\n got: %s\nwant the reason in: %s", c.tool, out, checkReason)
			}
		})
	}
}
