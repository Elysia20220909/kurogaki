package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RFC 0004：ランナーを使う構成では、ランナーが data/tasks と data/sessions に書き込める。
// サーバーが大きい道具の出力をそこへ書き出すと、ランナーの置いたリンクをたどって、
// サーバーのファイル（skills など）を上書きしうる。書き出し先は、ランナーには読み取り専用で
// 見せる data/cmd-output の、実行のフォルダーと同じ相対位置にする。
func TestCmdOutDirKeepsSpillOutOfRunnerFolders(t *testing.T) {
	data := t.TempDir()
	run := filepath.Join(data, "tasks", "12", "i3")

	if got, want := CmdOutDir(run), filepath.Join(run, "cmd-output"); got != want {
		t.Errorf("without the runner: CmdOutDir = %s, want %s (unchanged)", got, want)
	}

	t.Cleanup(func() { cmdOutputData, cmdOutputRoot = "", "" })
	if err := SetCmdOutputRoot(data); err != nil {
		t.Fatal(err)
	}
	root := CmdOutputRoot(data)
	for run, want := range map[string]string{
		run:                                    filepath.Join(root, "tasks", "12", "i3"),
		filepath.Join(data, "tasks", "12"):     filepath.Join(root, "tasks", "12"),
		filepath.Join(data, "sessions", "c-1"): filepath.Join(root, "sessions", "c-1"),
	} {
		if got := CmdOutDir(run); got != want {
			t.Errorf("CmdOutDir(%s) = %s, want %s", run, got, want)
		}
	}
	// データの外の実行のフォルダーは、想定していない。ランナーが書ける場所へ戻さず、書き出しをやめる
	// （norma は、先頭と末尾を残して切り詰める）。
	if got := CmdOutDir(filepath.Join(filepath.Dir(data), "elsewhere")); got != "" {
		t.Errorf("a run folder outside the data dir must not spill, got %s", got)
	}
}

// 書き出し先は CmdOutDir だけが決める。実行のフォルダーに "cmd-output" を直接つなぐ書き方が
// 戻ると、ランナーを使う構成で、上の問題が戻る。
func TestSpillDirOnlyFromCmdOutDir(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "cmdoutput.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"cmd-output"`) {
			t.Errorf(`%s names "cmd-output" itself; use CmdOutDir`, f)
		}
	}
}
