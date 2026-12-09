package filetools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/quick"

	actool "github.com/Autumn-27/norma/tool"
)

// 根の中で歩く WalkDir は、filepath.WalkDir と同じパスを、同じ順に、同じ種類と大きさで fn に渡す
// （Glob と Grep の出力が norma と変わらないため）。SkipDir も同じに効く。
func TestRootedWalkDirMatchesFilepathWalkDir(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	walk := func(w func(string, fs.WalkDirFunc) error, root string) []string {
		var got []string
		err := w(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				got = append(got, fmt.Sprintf("%s error", p))
				return nil
			}
			line := fmt.Sprintf("%s %v %s", p, d.IsDir(), d.Type())
			if info, err := d.Info(); err == nil && !d.IsDir() {
				line += fmt.Sprintf(" %d %d", info.Size(), info.ModTime().UnixNano())
			}
			got = append(got, line)
			if d.IsDir() && d.Name() == "sub" {
				return filepath.SkipDir
			}
			return nil
		})
		if err != nil {
			got = append(got, "returned "+err.Error())
		}
		return got
	}
	for _, root := range []string{dir, filepath.Join(dir, "dir"), filepath.Join(dir, "a.txt"), filepath.Join(dir, "missing")} {
		want := walk(filepath.WalkDir, root)
		if got := walk(rootedAt(dir).tree().WalkDir, root); !reflect.DeepEqual(got, want) {
			t.Errorf("walking %s\n ours: %q\n want: %q", root, got, want)
		}
	}
}

// ReadFileLimit は、limit 以下のファイルを中身のとおりに返し、limit を超えるファイルは読まずに
// 断る。名前で開くときも、根の中で開くときも同じ。
func TestReadFileLimitReadsUpToTheLimit(t *testing.T) {
	dir := t.TempDir()
	n := 0
	property := func(body []byte, limit uint16) bool {
		n++
		p := filepath.Join(dir, fmt.Sprintf("f%d", n))
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, tr := range []tree{namedDisk{}, rootedAt(dir).tree()} {
			got, err := tr.ReadFileLimit(p, int64(limit))
			if len(body) > int(limit) {
				if !errors.Is(err, errWalkFileTooLarge) || got != nil {
					t.Logf("%T: %d bytes, limit %d: got %d bytes, %v", tr, len(body), limit, len(got), err)
					return false
				}
				continue
			}
			if err != nil || !bytes.Equal(got, body) {
				t.Logf("%T: %d bytes, limit %d: got %d bytes, %v", tr, len(body), limit, len(got), err)
				return false
			}
		}
		return true
	}
	if err := quick.Check(property, &quick.Config{MaxCount: 200}); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		size  int
		limit uint16
	}{{0, 0}, {1, 0}, {511, 511}, {512, 511}, {512, 512}, {513, 512}, {4096, 4095}} {
		if !property(bytes.Repeat([]byte("x"), c.size), c.limit) {
			t.Errorf("fails for %d bytes with limit %d", c.size, c.limit)
		}
	}
	// フォルダーは、通常のファイルでないので読まない。
	for _, tr := range []tree{namedDisk{}, rootedAt(dir).tree()} {
		if _, err := tr.ReadFileLimit(dir, maxFileBytes); err == nil {
			t.Errorf("%T: reading a folder must fail", tr)
		}
	}
}

// Grep は、上限（maxFileBytes）を超えるファイルを読まない（#230）。見かけの大きさだけ大きい
// ファイル（中身を書かずに伸ばしたもの）で、そのぶんを確保しないことを、確保した量で確かめる。
// norma の Grep は os.ReadFile で、見かけの大きさのぶんを一度に確保していた。
func TestGrepSkipsFilesOverTheSizeLimit(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "needle\n")
	huge := filepath.Join(dir, "huge.txt")
	writeFile(t, huge, "needle in a huge file\n")
	if err := os.Truncate(huge, maxFileBytes+1); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: dir}
	for _, c := range []struct {
		mode  string
		scope Scope
	}{{"by name", nil}, {"rooted", rootedAt(dir)}} {
		for _, input := range []string{
			`{"pattern":"needle","output_mode":"content"}`,
			`{"pattern":"needle","path":"huge.txt","output_mode":"content"}`,
		} {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			out := render(NewGrep(c.scope).Call(context.Background(), json.RawMessage(input), tc))
			runtime.ReadMemStats(&after)
			if strings.Contains(out, "huge") {
				t.Errorf("%s %s: a file over the limit was read: %s", c.mode, input, out)
			}
			if !strings.Contains(input, "huge") && out != "a.txt:1:needle\n" {
				t.Errorf("%s %s: files under the limit must still be searched: %q", c.mode, input, out)
			}
			// 目標：上限ちょうどの大きさ（128 MiB）より十分に小さい。
			if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
				t.Errorf("%s %s: allocated %d bytes for a file over the limit", c.mode, input, grew)
			}
		}
	}
}
