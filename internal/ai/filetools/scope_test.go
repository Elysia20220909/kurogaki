package filetools

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
)

// 範囲の外に置く、サーバーの秘密の代わり。
var outsideFiles = []string{"jwt.key", "config.json"}

const outsideBody = "outside"

type swapFixture struct {
	base, task, sub string
}

// newSwapFixture は、base に範囲の外のファイル（jwt.key、config.json）を、base/data/tasks/1/sub に
// 同じ名前の範囲の中のファイルを置き、guard の範囲を data/tasks と data/sessions にする。
func newSwapFixture(t *testing.T) swapFixture {
	t.Helper()
	base := t.TempDir()
	data := filepath.Join(base, "data")
	f := swapFixture{base: base, task: filepath.Join(data, "tasks", "1")}
	f.sub = filepath.Join(f.task, "sub")
	for _, d := range []string{f.sub, filepath.Join(data, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range outsideFiles {
		writeFile(t, filepath.Join(base, name), outsideBody)
		writeFile(t, filepath.Join(f.sub, name), "inside")
	}
	if err := guard.SetFileScope([]string{filepath.Join(data, "tasks"), filepath.Join(data, "sessions")}, nil); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// linkDirOrSkip は、link をフォルダー target へのリンクにする。Windows でリンクを作る権限が
// なければ、権限のいらないディレクトリジャンクションで代える（guard はどちらもたどる）。
func linkDirOrSkip(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
		if jerr == nil {
			return
		}
		t.Skipf("neither a symlink (%v) nor a junction (%v: %s) can be made here", err, jerr, out)
	}
	t.Skipf("symlink unavailable: %v", err)
}

// outsideUntouched は、範囲の外のファイルが書き換わらず、新しいファイルもできていないことを確かめる。
func outsideUntouched(t *testing.T, base string) {
	t.Helper()
	for _, name := range outsideFiles {
		b, err := os.ReadFile(filepath.Join(base, name))
		if err != nil || string(b) != outsideBody {
			t.Errorf("%s outside the scope was changed: %q, %v", name, b, err)
		}
	}
	entries, _ := os.ReadDir(base)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{"config.json", "data", "jwt.key"}; !reflect.DeepEqual(names, want) {
		t.Errorf("files outside the scope: %v, want %v", names, want)
	}
}

// reachedOutside は、道具の出力に、範囲の外のファイルの中身や名前が出たかを返す。Glob と Grep は
// 見つけたファイルの名前を出すので、範囲の外のファイルの名前でも見る（呼ぶ場面では、範囲の中に
// 同じ名前のファイルがない）。エラーの文は、渡したパスを含むので、名前では見ない。
func reachedOutside(tool, out string) bool {
	if strings.Contains(out, outsideBody) || strings.Contains(out, "jwt.key\t") {
		return true
	}
	if tool != "Glob" && tool != "Grep" || strings.HasPrefix(out, "Error") {
		return false
	}
	return strings.Contains(out, "jwt.key") || strings.Contains(out, "config.json")
}

func render(res actool.Result, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return res.Flatten()
}

// 判定（guard）のあとに、パスの途中をリンクへ差し替えても、範囲の外（jwt.key やサーバーの
// 設定）は読めず、書けない（#201）。norma の道具は名前で開き直すので、ここを通り抜けていた。
func TestSwappedLinkAfterCheckCannotReachOutside(t *testing.T) {
	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "sub/jwt.key"}},
		{"Read", map[string]any{"file_path": "sub/config.json"}},
		{"Write", map[string]any{"file_path": "sub/jwt.key", "content": "planted"}},
		{"Write", map[string]any{"file_path": "sub/new.txt", "content": "planted"}},
		// まだないフォルダーの下に書くと、MkdirAll を通る。
		{"Write", map[string]any{"file_path": "sub/newdir/new.txt", "content": "planted"}},
		{"Edit", map[string]any{"file_path": "sub/jwt.key", "old_string": outsideBody, "new_string": "planted"}},
		{"MultiEdit", map[string]any{"file_path": "sub/config.json", "edits": []any{
			map[string]any{"old_string": outsideBody, "new_string": "planted"},
		}}},
		{"LS", map[string]any{"path": "sub"}},
		// Glob と Grep は、木を歩く（#230）。パターンに "outside" と書くと、テストの一時フォルダーの
		// 名前に入って、エラーの文で誤って見つかるので、^out と書く。
		{"Grep", map[string]any{"pattern": "^out", "path": "sub", "output_mode": "content"}},
		{"Grep", map[string]any{"pattern": "^out", "path": "sub/jwt.key", "output_mode": "content"}},
		{"Grep", map[string]any{"pattern": "^out", "path": "sub", "output_mode": "files_with_matches"}},
		{"Glob", map[string]any{"pattern": "**/*", "path": "sub"}},
	} {
		raw, _ := json.Marshal(c.input)
		t.Run(c.tool+" "+string(raw), func(t *testing.T) {
			f := newSwapFixture(t)
			ctx := intercept.WithReviewWorkingDirectory(context.Background(), f.task)
			blocked, reason, checked := guard.New().Hooks().PreToolUse(ctx, c.tool, raw)
			if blocked {
				t.Fatalf("the check refused a path inside the scope: %s", reason)
			}
			if checked == nil {
				t.Fatal("the check did not pin the path it checked")
			}

			// 判定のあとで、sub を範囲の外（base）へのリンクに差し替える。
			if err := os.RemoveAll(f.sub); err != nil {
				t.Fatal(err)
			}
			linkDirOrSkip(t, f.base, f.sub)

			tool := ourTools(guard.FileScope)[c.tool]
			out := render(tool.Call(ctx, checked, &actool.ToolContext{WorkingDir: f.task}))
			// 読めたら中身が、LS で一覧できたら「名前<TAB>大きさ」の行が、Glob で一覧できたり Grep の
			// files_with_matches で合ったりしたら名前が出る。
			if reachedOutside(c.tool, out) {
				t.Errorf("the tool reached outside the scope: %s", out)
			}
			outsideUntouched(t, f.base)
		})
	}
}

// guard を通らない呼び出しでも、範囲の根の外は開かない。読むだけの根には、書けない。
func TestRootsHoldWithoutTheCheck(t *testing.T) {
	base := t.TempDir()
	rw, ro := filepath.Join(base, "rw"), filepath.Join(base, "ro")
	for _, d := range []string{rw, ro} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(base, "jwt.key"), outsideBody)
	writeFile(t, filepath.Join(ro, "skill.md"), "readable")
	scope := Scope(func() (bool, []string, []string) { return true, []string{rw}, []string{ro} })
	tools := ourTools(scope)
	tc := &actool.ToolContext{WorkingDir: rw}
	run := func(tool string, input map[string]any) string {
		raw, _ := json.Marshal(input)
		return render(tools[tool].Call(context.Background(), raw, tc))
	}

	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": filepath.Join(base, "jwt.key")}},
		{"Read", map[string]any{"file_path": "../jwt.key"}},
		{"LS", map[string]any{"path": base}},
		{"Write", map[string]any{"file_path": filepath.Join(base, "jwt.key"), "content": "planted"}},
		{"Edit", map[string]any{"file_path": filepath.Join(base, "jwt.key"), "old_string": outsideBody, "new_string": "planted"}},
		{"Grep", map[string]any{"pattern": "^out", "path": base, "output_mode": "content"}},
		{"Grep", map[string]any{"pattern": "^out", "path": "../jwt.key", "output_mode": "content"}},
		{"Glob", map[string]any{"pattern": "*", "path": base}},
	} {
		if out := run(c.tool, c.input); reachedOutside(c.tool, out) {
			t.Errorf("%s %v reached outside the roots: %s", c.tool, c.input, out)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(base, "jwt.key")); string(b) != outsideBody {
		t.Errorf("jwt.key outside the roots was changed: %q", b)
	}

	if out := run("Read", map[string]any{"file_path": filepath.Join(ro, "skill.md")}); !strings.Contains(out, "readable") {
		t.Errorf("a read-only root must stay readable: %s", out)
	}
	run("Write", map[string]any{"file_path": filepath.Join(ro, "new.txt"), "content": "planted"})
	run("Edit", map[string]any{"file_path": filepath.Join(ro, "skill.md"), "old_string": "readable", "new_string": "planted"})
	run("MultiEdit", map[string]any{"file_path": filepath.Join(ro, "skill.md"), "edits": []any{
		map[string]any{"old_string": "readable", "new_string": "planted"},
	}})
	if _, err := os.Stat(filepath.Join(ro, "new.txt")); err == nil {
		t.Error("Write created a file in a read-only root")
	}
	if b, _ := os.ReadFile(filepath.Join(ro, "skill.md")); string(b) != "readable" {
		t.Errorf("a file in a read-only root was changed: %q", b)
	}

	// 作業用フォルダーがわからない相対パスは、根を決められないので開かない（プロセスの
	// 現在のフォルダーを起点にしない）。現在のフォルダーを根の中に置き、そこを起点にすれば
	// 開けてしまうファイルで確かめる。
	writeFile(t, filepath.Join(rw, "note.txt"), "inside-rw")
	t.Chdir(rw)
	noWD := render(tools["Read"].Call(context.Background(), json.RawMessage(`{"file_path":"note.txt"}`), nil))
	if strings.Contains(noWD, "inside-rw") {
		t.Errorf("a relative path without a working dir was opened from the process's current folder: %s", noWD)
	}
	tools["Write"].Call(context.Background(), json.RawMessage(`{"file_path":"planted.txt","content":"planted"}`), nil)
	if _, err := os.Stat(filepath.Join(rw, "planted.txt")); err == nil {
		t.Error("a relative path without a working dir was written from the process's current folder")
	}
}

// disk の操作は、それぞれ単独で、根の中のリンクをたどって根の外に届かない。道具は Stat を先に
// 呼ぶことが多いので、道具を通すテストでは、Stat のあとの Open や、まだないフォルダーを作る
// MkdirAll を確かめきれない（判定と開くあいだの差し替えは、どの操作のあいだにも入りうる）。
func TestEachDiskOperationStaysInsideTheRoot(t *testing.T) {
	for _, c := range []struct {
		op  string
		run func(d disk, link string) (reached bool, err error)
	}{
		{"Stat", func(d disk, link string) (bool, error) {
			info, err := d.Stat(filepath.Join(link, "jwt.key"))
			return info != nil, err
		}},
		{"Open", func(d disk, link string) (bool, error) {
			f, err := d.OpenRegular(filepath.Join(link, "jwt.key"))
			if err != nil {
				return false, err
			}
			defer f.Close()
			b, err := io.ReadAll(f)
			return len(b) > 0, err
		}},
		{"WriteFile", func(d disk, link string) (bool, error) {
			err := d.WriteFile(filepath.Join(link, "planted.txt"), []byte("planted"), 0o644)
			return false, err
		}},
		{"MkdirAll", func(d disk, link string) (bool, error) {
			err := d.MkdirAll(filepath.Join(link, "newdir", "deeper"), 0o755)
			return false, err
		}},
		{"ReadDir", func(d disk, link string) (bool, error) {
			entries, err := d.ReadDir(link)
			return len(entries) > 0, err
		}},
		// 歩き始めるパスの途中がリンクなら、歩かない（エラーは fn に渡る。filepath.WalkDir と同じ）。
		{"WalkDir", func(d disk, link string) (bool, error) {
			reached, failed := false, error(nil)
			err := d.(tree).WalkDir(filepath.Join(link, "jwt.key"), func(_ string, _ fs.DirEntry, err error) error {
				if err != nil {
					failed = err
					return nil
				}
				reached = true
				return nil
			})
			return reached, cmp.Or(err, failed)
		}},
		{"ReadFileLimit", func(d disk, link string) (bool, error) {
			b, err := d.(tree).ReadFileLimit(filepath.Join(link, "jwt.key"), maxFileBytes)
			return len(b) > 0, err
		}},
	} {
		t.Run(c.op, func(t *testing.T) {
			base := t.TempDir()
			rw, outside := filepath.Join(base, "rw"), filepath.Join(base, "outside")
			for _, d := range []string{rw, outside} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			writeFile(t, filepath.Join(outside, "jwt.key"), outsideBody)
			link := filepath.Join(rw, "link")
			linkDirOrSkip(t, outside, link)

			reached, err := c.run(rootedDisk{readWrite: []string{rw}}, link)
			if reached {
				t.Errorf("%s reached outside the root through a link", c.op)
			}
			if err == nil {
				t.Errorf("%s through a link out of the root must fail", c.op)
			}
			entries, _ := os.ReadDir(outside)
			if len(entries) != 1 || entries[0].Name() != "jwt.key" {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Errorf("%s created something outside the root: %v", c.op, names)
			}
			if b, _ := os.ReadFile(filepath.Join(outside, "jwt.key")); string(b) != outsideBody {
				t.Errorf("%s changed jwt.key outside the root: %q", c.op, b)
			}
		})
	}
}
