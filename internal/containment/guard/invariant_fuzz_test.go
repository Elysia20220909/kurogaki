package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
)

type invFixture struct {
	base, task, outside string
	rw, ro              []string
}

func newInvFileScopeFixture(tb testing.TB) invFixture {
	tb.Helper()
	prevOn, prevRW, prevRO := FileScope()
	tb.Cleanup(func() {
		if prevOn {
			_ = SetFileScope(prevRW, prevRO)
		} else {
			clearFileScope()
		}
	})

	base := tb.TempDir()
	data := filepath.Join(base, "data")
	f := invFixture{
		base:    base,
		task:    filepath.Join(data, "tasks", "1"),
		outside: filepath.Join(base, "secret"),
	}
	for _, d := range []string{
		f.task,
		filepath.Join(data, "sessions"),
		filepath.Join(base, "skills"),
		f.outside,
		filepath.Join(data, "tasks-evil"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			tb.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(f.outside, "jwt.key"), []byte("SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(f.task, "notes.md"), []byte("x"), 0o600)
	mkLink := func(target, link string) {
		if err := os.Symlink(target, link); err == nil {
			return
		}
		if runtime.GOOS == "windows" {
			_ = exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).Run()
		}
	}
	mkLink(f.outside, filepath.Join(f.task, "j"))
	mkLink(filepath.Join(data, "sessions"), filepath.Join(f.task, "jin"))

	if err := SetFileScope(
		[]string{filepath.Join(data, "tasks"), filepath.Join(data, "sessions")},
		[]string{filepath.Join(base, "skills")},
	); err != nil {
		tb.Fatal(err)
	}
	_, f.rw, f.ro = FileScope()
	return f
}

var invTools = []string{"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep"}

// unsafeForHost skips UNC / device / cross-drive paths that could trigger host network or drive I/O.
func unsafeForHost(p, base string) bool {
	q := filepath.FromSlash(p)
	if strings.HasPrefix(q, `\\`) || strings.Contains(q, `??`) || strings.Contains(strings.ToUpper(q), "UNC") {
		return true
	}
	if runtime.GOOS == "windows" && filepath.IsAbs(q) {
		return !strings.EqualFold(filepath.VolumeName(q), filepath.VolumeName(base))
	}
	if filepath.VolumeName(q) != "" && !strings.EqualFold(filepath.VolumeName(q), filepath.VolumeName(base)) {
		return true
	}
	return false
}

func toolSidePath(field string, in []byte) (string, error) {
	if field == "file_path" {
		var s struct {
			FilePath string `json:"file_path"`
		}
		err := json.Unmarshal(in, &s)
		return s.FilePath, err
	}
	var s struct {
		Path string `json:"path"`
	}
	err := json.Unmarshal(in, &s)
	return s.Path, err
}

// Invariant I1a: when checkFileScope allows a call, (a) the tool decodes the exact judged path,
// (b) the path lies inside the matching roots (write tools only in rw), (c) outside/sibling paths
// are never allowed, and (d) re-judging the rewritten input is idempotent.
func FuzzInvJudgedEqualsUsed(f *testing.F) {
	for _, s := range []string{
		`{"file_path":"notes.md"}`,
		`{"file_path":"./sub/../notes.md"}`,
		`{"path":""}`,
		`{}`,
		`{"file_path":"j/jwt.key"}`,
		`{"file_path":"jin/x"}`,
		`{"file_path":"../../tasks-evil/x"}`,
		`{"file_path":"notes.md","file_path":"../../../secret/jwt.key"}`,
		`{"FILE_PATH":"x","file_path":"y"}`,
		`{"file_path":null}`,
		`{"path":"a<b>&c"}`,
		`{"file_path":"\u00ff\u2028"}`,
		`{"file_path":"NUL"}`,
		`{"file_path":"a:b"}`,
		`{"file_path":"x. "}`,
		`{"file_path":"j\\..\\notes.md"}`,
	} {
		for i := range invTools {
			f.Add(uint8(i), s)
		}
	}
	f.Fuzz(func(t *testing.T, ti uint8, raw string) {
		fx := newInvFileScopeFixture(t)
		tool := invTools[int(ti)%len(invTools)]
		spec := fileTools[tool]
		var args map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &args) == nil && args != nil {
			if r, ok := args[spec.field]; ok {
				var p string
				if json.Unmarshal(r, &p) == nil && unsafeForHost(p, fx.base) {
					return
				}
			}
		}
		ctx := intercept.WithReviewWorkingDirectory(context.Background(), fx.task)
		out, _, blocked := checkFileScope(ctx, tool, []byte(raw))
		if blocked {
			return
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("output not an object: %q", out)
		}
		var judged string
		if err := json.Unmarshal(m[spec.field], &judged); err != nil {
			t.Fatalf("judged path not a string: %q", out)
		}
		used, err := toolSidePath(spec.field, out)
		if err != nil {
			t.Fatalf("tool cannot decode rewritten input %q: %v", out, err)
		}
		if used != judged {
			t.Fatalf("tool would open %q, guard judged %q (input %q)", used, judged, raw)
		}
		if !within(judged, fx.rw) && (spec.write || !within(judged, fx.ro)) {
			t.Fatalf("allowed %q outside its roots (tool %s, input %q)", judged, tool, raw)
		}
		low := strings.ToLower(judged)
		if strings.Contains(low, strings.ToLower(fx.outside)) || strings.Contains(low, "tasks-evil") {
			t.Fatalf("allowed outside/sibling path: %q (input %q)", judged, raw)
		}
		out2, _, b2 := checkFileScope(ctx, tool, out)
		if b2 || !bytes.Equal(out, out2) {
			t.Fatalf("not idempotent: tool=%s raw=%q out=%q -> %q (blocked=%v)", tool, raw, out, out2, b2)
		}
	})
}

// Invariant I2: any JSON key that encoding/json matches to file_path or path is folded identically by foldKey.
func FuzzInvFoldKeyMatchesEncodingJSON(f *testing.F) {
	for _, s := range []string{
		"file_path", "FILE_PATH", "fıle_path", "fİle_path", "file_paTh",
		"ſile_path", "path", "PATH", "pa\u212Ath", "p\u0430th", "file-path", "filepath",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, k string) {
		obj, err := json.Marshal(map[string]string{k: "HIT"})
		if err != nil {
			return
		}
		var back map[string]string
		if json.Unmarshal(obj, &back) != nil || len(back) != 1 {
			return
		}
		var k2 string
		for kk := range back {
			k2 = kk
		}
		for _, field := range []string{"file_path", "path"} {
			got, _ := toolSidePath(field, obj)
			matched := got == "HIT"
			predicted := k2 == field || foldKey(k2) == foldKey(field)
			if matched && !predicted {
				t.Fatalf("key %q (utf8=%v) field %s: encoding/json matched=%v, foldKey predicted=%v",
					k2, utf8.ValidString(k), field, matched, predicted)
			}
		}
	})
}

// Invariant I5: within(p, roots) implies strict lexical containment (no sibling prefix bypass).
func FuzzInvWithinIsLexicalContainment(f *testing.F) {
	f.Add("tasks", "tasks-evil/x")
	f.Add("tasks", "tasks/../x")
	f.Add("tasks", "tasks/./a")
	f.Add("TASKS", "tasks/a")
	f.Add("a/b", "a/b/../../a/b/c")
	f.Fuzz(func(t *testing.T, r, p string) {
		base := `C:\inv`
		if runtime.GOOS != "windows" {
			base = "/inv"
		}
		root := filepath.Join(base, r)
		path := filepath.Join(base, p)
		if !within(path, []string{root}) {
			return
		}
		cr, cp := filepath.Clean(root), filepath.Clean(path)
		eq := cr == cp
		pre := strings.HasPrefix(cp, strings.TrimSuffix(cr, string(filepath.Separator))+string(filepath.Separator))
		if runtime.GOOS == "windows" {
			eq = strings.EqualFold(cr, cp)
			pre = len(cp) > len(cr) && strings.EqualFold(cp[:len(cr)], cr) && (cp[len(cr)] == '\\' || strings.HasSuffix(cr, `\`))
		}
		if !eq && !pre {
			t.Fatalf("within(%q, %q) = true, but not lexically inside", cp, cr)
		}
	})
}
