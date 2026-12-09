package filetools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// 範囲を設定したとき（根の中で開くとき）、Grep は rg を使わない（#230）。rg は渡したパスを名前で
// 開き、木の中のフォルダーも名前で開き直すので、判定のあとにパスの途中をリンクへ差し替えられると、
// 根の外に届く。範囲を設定していないときは、norma と同じく rg を探す。
func TestGrepAsksForRipgrepOnlyWhenOpeningByName(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "")
	prev := ripgrepPath
	t.Cleanup(func() { ripgrepPath = prev })
	asked := 0
	ripgrepPath = func() string { asked++; return "" }

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "needle\n")
	tc := &actool.ToolContext{WorkingDir: dir}
	input := json.RawMessage(`{"pattern":"needle","output_mode":"content"}`)
	for _, c := range []struct {
		mode  string
		scope Scope
		want  int
	}{
		{"by name", nil, 1},
		{"rooted", rootedAt(dir), 0},
	} {
		asked = 0
		out := render(NewGrep(c.scope).Call(context.Background(), input, tc))
		if out != "a.txt:1:needle\n" {
			t.Errorf("%s: Grep output %q", c.mode, out)
		}
		if asked != c.want {
			t.Errorf("%s: Grep asked for rg %d time(s), want %d", c.mode, asked, c.want)
		}
	}
}

// 範囲を設定していないとき、rg があれば、写した rg の経路の出力は norma の Grep と 1 バイトも
// 変わらない。rg の出力の並びは決まらない（並べて探す）ので、ファイル 1 つに向けて比べる。
// rg がない所では飛ばす（CI の go のジョブの環境には rg がない）。
func TestGrepRipgrepPathMatchesNormas(t *testing.T) {
	if _, err := exec.LookPath("rg"); err != nil {
		t.Skip("rg is not on PATH")
	}
	t.Setenv("NORMA_DISABLE_RIPGREP", "")
	t.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
	if actool.RipgrepPath() == "" {
		t.Skip("norma resolved no rg in this process")
	}
	dir := t.TempDir()
	seed(t, dir)
	if err := os.Remove(filepath.Join(dir, "big.txt")); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}
	for _, input := range []string{
		`{"pattern":"beta","path":"a.txt","output_mode":"content"}`,
		`{"pattern":"beta","path":"a.txt","output_mode":"count"}`,
		`{"pattern":"beta","path":"a.txt"}`,
		`{"pattern":"gamma","path":"a.txt","output_mode":"content","-B":1,"-A":1,"-n":false}`,
		`{"pattern":"zzz","path":"a.txt"}`,
		`{"pattern":"beta","path":"a.txt","output_mode":"content","head_limit":1}`,
	} {
		want := call(actool.NewGrep(), input, tc)
		if got := call(NewGrep(nil), input, tc); got != want {
			t.Errorf("%s: output differs from norma's\n ours: %s\nnorma: %s", input, got, want)
		}
	}
}
