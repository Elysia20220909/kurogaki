package filetools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// manyLines は、dir/name に "a\n" を n 行書く。上限（128 MiB）の内側でも、1 行ずつの文字列に
// 分けると、ファイルの何倍もの確保になる形である。
func manyLines(t *testing.T, dir, name string, n int) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("a\n", n)), 0o600); err != nil {
		t.Fatal(err)
	}
}

const boundedLines = 4 << 20 // 8 MiB のファイル

// grepAllocBudget は、ファイルの大きさの 3 倍（目標）。読み込みそのもの（ファイルの大きさ）は
// 避けられないが、行の数に比例する確保（行ごとの文字列、一致した行の番号の一覧）はしない。
const grepAllocBudget = 3 * 2 * boundedLines

// 範囲付きの Grep の既定（files_with_matches）は、一致したかだけを答える。短い行が並ぶファイル
// でも、行ごとの文字列や一致の一覧を作らない（Codex の #293 への指摘）。
func TestScopedGrepDefaultModeDoesNotExpandLines(t *testing.T) {
	dir := t.TempDir()
	manyLines(t, dir, "big.txt", boundedLines)
	grep := NewGrep(rootedAt(dir))
	var out string
	got := allocDuring(func() { out = call(grep, `{"pattern":"a"}`, &actool.ToolContext{WorkingDir: dir}) })
	if !strings.Contains(out, "big.txt") {
		t.Fatalf("grep did not report the file: %q", out)
	}
	if got > grepAllocBudget {
		t.Fatalf("grep allocated %d bytes for a %d byte file (budget %d)", got, 2*boundedLines, grepAllocBudget)
	}
}

// content でも、head_limit の窓に入る行だけを持つ。窓の外の件数（more）は正しく数える。
func TestScopedGrepContentKeepsOnlyThePage(t *testing.T) {
	dir := t.TempDir()
	manyLines(t, dir, "big.txt", boundedLines)
	grep := NewGrep(rootedAt(dir))
	var out string
	got := allocDuring(func() {
		out = call(grep, `{"pattern":"a","output_mode":"content"}`, &actool.ToolContext{WorkingDir: dir})
	})
	if want := fmt.Sprintf("... [%d more result(s)", boundedLines-250); !strings.Contains(out, want) {
		t.Fatalf("grep output lacks %q:\n%.300s", want, out)
	}
	if got > grepAllocBudget {
		t.Fatalf("grep allocated %d bytes for a %d byte file (budget %d)", got, 2*boundedLines, grepAllocBudget)
	}
}

// multiline の一致から行を引くのは、一致ごとに全行を見直さない（一致の数 × 行の数にしない）。
func TestScopedGrepMultilineIsNotQuadratic(t *testing.T) {
	dir := t.TempDir()
	const n = 200_000
	manyLines(t, dir, "big.txt", n)
	grep := NewGrep(rootedAt(dir))
	done := make(chan string, 1)
	go func() {
		done <- call(grep, `{"pattern":"a","multiline":true,"output_mode":"count"}`, &actool.ToolContext{WorkingDir: dir})
	}()
	select {
	case out := <-done:
		if !strings.Contains(out, fmt.Sprintf("big.txt: %d", n)) {
			t.Fatalf("grep count = %q, want big.txt: %d", out, n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("multiline grep took over 10s on 200k matching lines")
	}
}
