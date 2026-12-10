//go:build linux

package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// 判定は、リンクをたどった先のパスを JSON にして道具へ渡す。JSON の文字列は UTF-8 なので、
// UTF-8 として正しくないバイトを含むパスは、そのままでは渡せない（encoding/json は U+FFFD に
// 置き換える）。置き換えた名前は、判定したものとは別のファイルを指しうる（#230）。そこで、
// たどった先のパスが UTF-8 として正しくなければ断る。
//
// Linux でだけ確かめる。ファイルの名前に任意のバイトを使えるのは Unix で、ランナーも Linux で動く。
func TestFileScopeRejectsPathsThatAreNotUTF8(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")

	// notes -> key\xff（範囲の中の普通のファイル）。判定はここで通る。
	// key\xef\xbf\xbd（U+FFFD に置き換えたあとの名前）は、範囲の外の jwt.key へのリンク。
	judged := filepath.Join(task, "key\xff")
	if err := os.WriteFile(judged, []byte("inside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.Join(f.base, "jwt.key"), filepath.Join(task, "key�"))
	symlinkOrSkip(t, "key\xff", filepath.Join(task, "notes"))

	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "notes"}},
		{"Grep", map[string]any{"pattern": "x", "path": "notes", "output_mode": "content"}},
		{"Glob", map[string]any{"pattern": "*", "path": "notes"}},
		{"Write", map[string]any{"file_path": "notes", "content": "x"}},
	} {
		blocked, _, updated := preFile(t, g, wdCtx(task), c.tool, c.input)
		if !blocked {
			t.Errorf("%s: a path whose real name is not UTF-8 must be refused; the tool gets %s", c.tool, updated)
		}
	}
}

// 判定を通った呼び出しでは、道具が受け取るパスは、判定したパスとバイト単位で同じ（#230）。
// ファイルの名前を任意のバイトで作り、そこへのリンクを Read で開く。UTF-8 として正しい名前は、
// たどった先のパスのまま道具に渡り、正しくない名前は断られる。
func TestFileScopeRewriteKeepsTheJudgedBytes(t *testing.T) {
	f := setupScope(t)
	g := New()
	task := filepath.Join(f.data, "tasks", "1")
	realTask, err := evalSymlinks(task)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	property := func(raw []byte) bool {
		// ファイルの名前に使えない '/' と NUL だけを置き換え、ほかのバイトはそのまま使う。
		b := make([]byte, 0, len(raw))
		for _, c := range raw {
			if c == '/' || c == 0 {
				c = 'x'
			}
			b = append(b, c)
		}
		name := string(b)
		if name == "" || name == "." || name == ".." || len(name) > 200 {
			return true
		}
		n++
		dir := filepath.Join(task, "q", "d"+strconv.Itoa(n))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		linkName := "l"
		if name == "l" {
			linkName = "m"
		}
		if err := os.Symlink(name, filepath.Join(dir, linkName)); err != nil {
			t.Fatal(err)
		}
		blocked, _, updated := preFile(t, g, wdCtx(dir), "Read", map[string]any{"file_path": linkName})
		if !utf8.ValidString(name) {
			if !blocked {
				t.Logf("name %q is not UTF-8 but was allowed; the tool gets %s", name, updated)
			}
			return blocked
		}
		if blocked {
			t.Logf("name %q is UTF-8 and inside the scope but was refused", name)
			return false
		}
		var got struct {
			FilePath string `json:"file_path"`
		}
		if err := json.Unmarshal(updated, &got); err != nil {
			t.Logf("updated input %q: %v", updated, err)
			return false
		}
		want := filepath.Join(realTask, "q", "d"+strconv.Itoa(n), name)
		if got.FilePath != want {
			t.Logf("judged %q, the tool gets %q", want, got.FilePath)
			return false
		}
		return true
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 300}); err != nil {
		t.Error(err)
	}
	// 正しくないバイトを必ず含む例と、シンボリックリンク名と重なる "l" も通す（#310）。
	for _, raw := range [][]byte{{'k', 0xff}, {0xc3}, {0xed, 0xa0, 0x80}, []byte("メモ.md"), []byte("l")} {
		if !property(raw) {
			t.Errorf("property fails for %q", raw)
		}
	}
}
