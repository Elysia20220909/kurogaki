package agent

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
)

// PR #133: OpenRunnerDir と CreateTempIn の性質。
// - ランナーフォルダー途中の任意要素を外向きリンク（Windows ではジャンクション）に差し替えても外に何も作らない
// - 成功したときは作ったものがランナーフォルダーの中にある
// - dir が RunnerWritableDirs の外または .. を含むなら拒否する
// - CreateTempIn はパス区切り文字を含む pattern を拒否し、生成ファイル名は互いに重複しない

func pbtPlantRunnerDirLink(t *testing.T, relTarget, absTarget, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	symTarget := relTarget
	if symTarget == "" {
		symTarget = absTarget
	}
	err := os.Symlink(symTarget, link)
	if err != nil && runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, absTarget).CombinedOutput()
		if jerr != nil {
			t.Skipf("cannot create symlink (%v) or junction (%v: %s)", err, jerr, out)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

type pbtRunDirLinkCase struct {
	RunnerDir     string
	Segments      []string
	LinkDepth     int
	TargetSibling bool // false => external outside dir, true => sibling dataDir/traffic
}

func (pbtRunDirLinkCase) Generate(r *rand.Rand, _ int) reflect.Value {
	runner := RunnerWritableDirs[r.Intn(len(RunnerWritableDirs))]
	depth := 2 + r.Intn(3) // 2..4 segments
	segs := make([]string, depth)
	for i := range segs {
		segs[i] = fmt.Sprintf("seg%d_%d", i, r.Intn(900)+100)
	}
	return reflect.ValueOf(pbtRunDirLinkCase{
		RunnerDir:     runner,
		Segments:      segs,
		LinkDepth:     r.Intn(depth), // 0..depth-1 (both intermediate and leaf)
		TargetSibling: r.Intn(2) == 1,
	})
}

func TestOpenRunnerDirAndCreateTempInLinkEscapePBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 25,
		Rand:     rand.New(rand.NewSource(13301)),
	}
	prop := func(tc pbtRunDirLinkCase) bool {
		dataDir := t.TempDir()
		outside := t.TempDir()
		sibling := filepath.Join(dataDir, "traffic")
		if err := os.MkdirAll(sibling, 0o755); err != nil {
			t.Fatal(err)
		}

		targetDir := outside
		if tc.TargetSibling {
			targetDir = sibling
		}

		runnerRoot := filepath.Join(dataDir, tc.RunnerDir)
		linkParts := append([]string{runnerRoot}, tc.Segments[:tc.LinkDepth+1]...)
		linkPath := filepath.Join(linkParts...)
		relTarget, err := filepath.Rel(filepath.Dir(linkPath), targetDir)
		if err != nil {
			relTarget = ""
		}
		pbtPlantRunnerDirLink(t, relTarget, targetDir, linkPath)

		fullDir := filepath.Join(append([]string{runnerRoot}, tc.Segments...)...)
		root, rel, openErr := OpenRunnerDir(dataDir, fullDir)
		if openErr == nil {
			// Even if somehow opened, try CreateTempIn and fail immediately because link escaped.
			f, _, cerr := CreateTempIn(root, rel, "pbt-*.tmp")
			if cerr == nil {
				f.Close()
			}
			root.Close()
			t.Errorf("OpenRunnerDir accepted path through outside link (runner=%q depth=%d/%d): %s",
				tc.RunnerDir, tc.LinkDepth, len(tc.Segments), fullDir)
			return false
		}

		for _, dir := range []string{outside, sibling} {
			ents, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 0 {
				t.Errorf("entry created outside runner folder in %s: %v", dir, ents[0].Name())
				return false
			}
		}

		// Also verify CreateTempIn on a valid runner root refuses to write into a planted link subdir.
		cleanDir := filepath.Join(runnerRoot, "clean_base")
		croot, _, err := OpenRunnerDir(dataDir, cleanDir)
		if err != nil {
			t.Errorf("OpenRunnerDir failed on clean dir %s: %v", cleanDir, err)
			return false
		}
		defer croot.Close()
		subLink := filepath.Join(cleanDir, "escape_leaf")
		relSubTarget, _ := filepath.Rel(cleanDir, targetDir)
		pbtPlantRunnerDirLink(t, relSubTarget, targetDir, subLink)
		if f, name, err := CreateTempIn(croot, filepath.Join("clean_base", "escape_leaf"), "leak-*.py"); err == nil {
			f.Close()
			t.Errorf("CreateTempIn followed planted link and created %s", name)
			return false
		}
		for _, dir := range []string{outside, sibling} {
			ents, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 0 {
				t.Errorf("CreateTempIn created entry outside runner folder in %s: %v", dir, ents[0].Name())
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

type pbtInvalidRunnerDirCase struct {
	Mode int
	Name string
}

func (pbtInvalidRunnerDirCase) Generate(r *rand.Rand, _ int) reflect.Value {
	nonRunners := []string{"traffic", "archives", "cmd-output", "transcripts", "tasks2", "session", ".tool", "other"}
	return reflect.ValueOf(pbtInvalidRunnerDirCase{
		Mode: r.Intn(6),
		Name: nonRunners[r.Intn(len(nonRunners))] + fmt.Sprintf("_%d", r.Intn(100)),
	})
}

func TestOpenRunnerDirRejectsOutsideAndDotDotPBT(t *testing.T) {
	dataDir := t.TempDir()
	unrelatedDir := t.TempDir()

	cfg := &quick.Config{
		MaxCount: 150,
		Rand:     rand.New(rand.NewSource(13302)),
	}
	prop := func(tc pbtInvalidRunnerDirCase) bool {
		var dir string
		switch tc.Mode {
		case 0:
			dir = dataDir
		case 1:
			dir = filepath.Join(dataDir, tc.Name)
		case 2:
			dir = filepath.Join(dataDir, tc.Name, "sub")
		case 3:
			// Explicit .. leaving runner folder to sibling
			dir = filepath.Join(dataDir, "tasks") + string(filepath.Separator) + ".." + string(filepath.Separator) + tc.Name
		case 4:
			// Explicit .. leaving dataDir
			dir = dataDir + string(filepath.Separator) + ".." + string(filepath.Separator) + tc.Name
		case 5:
			dir = filepath.Join(unrelatedDir, "tasks", tc.Name)
		}
		root, rel, err := OpenRunnerDir(dataDir, dir)
		if err == nil {
			root.Close()
			t.Errorf("OpenRunnerDir(%q, %q) unexpectedly succeeded (rel=%q)", dataDir, dir, rel)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

type pbtTempPatternCase struct {
	Prefix    string
	Suffix    string
	HasStar   bool
	SepChar   byte
	SepPos    int
	RunnerIdx int
}

func (pbtTempPatternCase) Generate(r *rand.Rand, _ int) reflect.Value {
	const safeChars = "abcdefghijklmnopqrstuvwxyz0123456789._-"
	genSafe := func(maxLen int) string {
		n := r.Intn(maxLen + 1)
		b := make([]byte, n)
		for i := range b {
			b[i] = safeChars[r.Intn(len(safeChars))]
		}
		return string(b)
	}
	seps := []byte{'/'}
	if runtime.GOOS == "windows" {
		seps = append(seps, '\\')
	}
	return reflect.ValueOf(pbtTempPatternCase{
		Prefix:    "p" + genSafe(6),
		Suffix:    genSafe(5),
		HasStar:   r.Intn(4) != 0,
		SepChar:   seps[r.Intn(len(seps))],
		SepPos:    r.Intn(3), // 0=leading, 1=middle, 2=trailing
		RunnerIdx: r.Intn(len(RunnerWritableDirs)),
	})
}

func TestCreateTempInSeparatorRejectionAndUniqueNamesPBT(t *testing.T) {
	dataDir := t.TempDir()

	cfg := &quick.Config{
		MaxCount: 80,
		Rand:     rand.New(rand.NewSource(13303)),
	}
	prop := func(tc pbtTempPatternCase) bool {
		runner := RunnerWritableDirs[tc.RunnerIdx]
		targetDir := filepath.Join(dataDir, runner, "pbt_temp_case")
		root, rel, err := OpenRunnerDir(dataDir, targetDir)
		if err != nil {
			t.Errorf("OpenRunnerDir(%q) failed: %v", targetDir, err)
			return false
		}
		defer root.Close()

		// 1) Any pattern containing a path separator MUST be rejected.
		sep := string(tc.SepChar)
		var badPat string
		switch tc.SepPos {
		case 0:
			badPat = sep + tc.Prefix + "*"
		case 1:
			badPat = tc.Prefix + sep + "sub-*" + tc.Suffix
		default:
			badPat = tc.Prefix + "*" + sep
		}
		if f, name, err := CreateTempIn(root, rel, badPat); err == nil {
			f.Close()
			t.Errorf("CreateTempIn accepted pattern with separator %q (created %q)", badPat, name)
			return false
		}

		// 2) Valid pattern creates unique files strictly inside the runner folder.
		pat := tc.Prefix
		if tc.HasStar {
			pat += "*" + tc.Suffix
		}
		seen := make(map[string]bool)
		fiTarget, err := os.Stat(targetDir)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			f, relName, err := CreateTempIn(root, rel, pat)
			if err != nil {
				t.Errorf("CreateTempIn(%q) failed: %v", pat, err)
				return false
			}
			fullName := f.Name()
			_ = f.Close()
			if seen[relName] {
				t.Errorf("CreateTempIn produced duplicate name %q", relName)
				return false
			}
			seen[relName] = true
			if _, err := root.Stat(relName); err != nil {
				t.Errorf("root.Stat(%q) failed: %v", relName, err)
				return false
			}
			base := filepath.Base(relName)
			if !strings.HasPrefix(base, tc.Prefix) {
				t.Errorf("created file %q missing prefix %q", base, tc.Prefix)
				return false
			}
			if tc.HasStar && !strings.HasSuffix(base, tc.Suffix) {
				t.Errorf("created file %q missing suffix %q", base, tc.Suffix)
				return false
			}
			fiParent, err := os.Stat(filepath.Dir(fullName))
			if err != nil || !os.SameFile(fiParent, fiTarget) {
				t.Errorf("created file %q not in expected runner dir %q (%v)", fullName, targetDir, err)
				return false
			}
			_ = root.Remove(relName)
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
