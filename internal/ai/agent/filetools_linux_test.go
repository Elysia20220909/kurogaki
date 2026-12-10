//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// エージェントが実際に使う Grep と Glob（defaultTools）は、範囲の根の中のリンクをたどって、
// 根の外（jwt.key やサーバーの設定）を読んだり一覧したりしない（#230）。
//
//   - 根の中に置いた、外を指すリンク。判定（guard）は Grep・Glob の根だけを見るので、木の中の
//     リンクは判定を通る。norma の Go の実装は、os.ReadFile でリンクをたどっていた。
//   - rg が断る型のパターン（Rust の正規表現の誤り）。norma は rg が終了コード 2 で終わると、
//     Go の実装に切り替える。
//   - 判定のあとに差し替えられたパス（道具に直接、外を指すリンクを渡す）。根そのものや途中の
//     フォルダーがリンクなら、norma は名前で開き直してたどっていた。
//
// Linux でだけ確かめる（ランナーは Linux で動き、ファイルへのリンクを置ける）。
func TestDefaultGrepAndGlobStayInsideTheScope(t *testing.T) {
	const secret = "SECRET-KEY-MATERIAL"
	base := t.TempDir()
	rw := filepath.Join(base, "rw")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{rw, filepath.Join(outside, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, body := range map[string]string{
		filepath.Join(base, "jwt.key"):                    secret + "\n",
		filepath.Join(outside, "sub", "outside-name.txt"): secret + "\n",
		filepath.Join(rw, "in.txt"):                       "needle inside\n",
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(rw, "leak.txt"): filepath.Join(base, "jwt.key"),
		filepath.Join(rw, "linkdir"):  outside,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	prev := fileScope
	fileScope = func() (bool, []string, []string) { return true, []string{rw}, nil }
	t.Cleanup(func() { fileScope = prev })

	tools := map[string]actool.CoreTool{}
	for _, tool := range defaultTools() {
		tools[tool.Name()] = tool
	}
	tc := &actool.ToolContext{WorkingDir: rw}
	run := func(name string, input map[string]any) string {
		raw, _ := json.Marshal(input)
		res, err := tools[name].Call(context.Background(), raw, tc)
		if err != nil {
			return "error: " + err.Error()
		}
		return res.Flatten()
	}

	// rg を使わない構成（または切り替えたあと）と、rg を使ってよい構成（rg があれば使う。npm で
	// 入れることはしない）の両方で確かめる。
	_, rgErr := exec.LookPath("rg")
	t.Logf("rg on PATH: %v", rgErr == nil)
	for _, mode := range []struct {
		name string
		env  map[string]string
	}{
		{"without rg", map[string]string{"NORMA_DISABLE_RIPGREP": "1"}},
		{"rg allowed", map[string]string{"NORMA_DISABLE_RIPGREP": "", "NORMA_RIPGREP_NO_INSTALL": "1"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for k, v := range mode.env {
				t.Setenv(k, v)
			}
			if out := run("Grep", map[string]any{"pattern": "needle", "path": ".", "output_mode": "content"}); !strings.Contains(out, "needle inside") {
				t.Fatalf("Grep must still find a match inside the scope: %s", out)
			}
			if out := run("Glob", map[string]any{"pattern": "**/*.txt", "path": "."}); !strings.Contains(out, "in.txt") {
				t.Fatalf("Glob must still list a file inside the scope: %s", out)
			}
			for _, c := range []struct {
				tool  string
				input map[string]any
				// inTree は、根の中を歩く呼び出しである。リンクの名前が出力に出れば、外のファイルが
				// パターンに合うかが漏れる（パターンを変えて試せば、中身を当てられる）。
				inTree bool
			}{
				{"Grep", map[string]any{"pattern": "SECRET", "path": ".", "output_mode": "content"}, true},
				{"Grep", map[string]any{"pattern": "SECRET", "path": ".", "output_mode": "files_with_matches"}, true},
				{"Grep", map[string]any{"pattern": "SECRET", "path": ".", "output_mode": "count"}, true},
				// Go の regexp は z{} を文字どおりに読むが、rg は誤りとして終了コード 2 を返す。
				{"Grep", map[string]any{"pattern": "SECRET|z{}", "path": ".", "output_mode": "content"}, true},
				{"Grep", map[string]any{"pattern": "SECRET", "path": "leak.txt", "output_mode": "content"}, false},
				{"Grep", map[string]any{"pattern": "SECRET", "path": "linkdir/sub", "output_mode": "content"}, false},
				{"Grep", map[string]any{"pattern": "SECRET", "path": "linkdir/sub/outside-name.txt", "output_mode": "content"}, false},
				{"Glob", map[string]any{"pattern": "**/*", "path": "linkdir/sub"}, false},
				{"Glob", map[string]any{"pattern": "**/*", "path": "linkdir"}, false},
			} {
				out := run(c.tool, c.input)
				pathArg, _ := c.input["path"].(string)
				escapedErr := strings.Contains(out, "path escapes from parent")
				if strings.Contains(out, secret) ||
					(strings.Contains(out, "outside-name.txt") && !(escapedErr && strings.Contains(pathArg, "outside-name.txt"))) ||
					c.inTree && strings.Contains(out, "leak.txt") {
					t.Errorf("%s %v reached outside the scope: %s", c.tool, c.input, out)
				}
			}
		})
	}
}
