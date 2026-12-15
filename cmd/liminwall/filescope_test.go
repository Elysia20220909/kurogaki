package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
)

// RFC 0004 の 3c：ランナーを使う構成で、ファイルの道具に許す場所。ランナーに見せている
// 作業用フォルダーと skills に合わせ、data の全体（記録した通信、CA の秘密鍵）は含めない。
func TestFileScopeRoots(t *testing.T) {
	data := filepath.FromSlash("/app/data")
	skills := filepath.FromSlash("/app/skills")
	rw, ro := fileScopeRoots(data, skills)

	wantRW := []string{filepath.Join(data, "tasks"), filepath.Join(data, "sessions")}
	if !slices.Equal(rw, wantRW) {
		t.Errorf("read-write roots = %v, want %v", rw, wantRW)
	}
	// drafts：タスクを作る画面で添付したファイル。そのパスがタスクの説明に入る。
	// cmd-output：大きい道具の出力の書き出し先。ランナーが書けない場所に置き、道具の結果がその
	// パスを示す。
	wantRO := []string{skills, filepath.Join(data, "noa"), filepath.Join(data, "drafts"), filepath.Join(data, "cmd-output")}
	if !slices.Equal(ro, wantRO) {
		t.Errorf("read-only roots = %v, want %v", ro, wantRO)
	}
	for _, r := range append(rw, ro...) {
		if r == data || r == filepath.Dir(data) {
			t.Errorf("root %s exposes the whole data or base dir", r)
		}
	}
}

// ランナーを使う構成の起動で、大きい道具の出力の書き出し先が、ランナーが書けない場所に移る。
// 移らないと、ランナーの置いたリンクを、サーバーがたどって書き込む（RFC 0004）。
// この関数が設定する範囲と書き出し先は、このテストのバイナリーの中に残るが、ほかのテストは使わない。
func TestSettleRunnerPathsMovesSpillOutOfRunnerFolders(t *testing.T) {
	data := t.TempDir()
	if err := settleRunnerPaths(data, filepath.Join(data, "skills")); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(data, "tasks", "1", "i2")
	if got, want := agent.CmdOutDir(run), filepath.Join(agent.CmdOutputRoot(data), "tasks", "1", "i2"); got != want {
		t.Errorf("spill dir = %s, want %s", got, want)
	}
}
