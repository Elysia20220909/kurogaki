package agent

import (
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"testing/quick"
)

// PR #133 (pre-existing ensureRunDir PBT):
// tasks/<taskID> が外向きのリンク（Windows ではジャンクション）に差し替えられているとき、
// ensureRunDir は任意の taskID / intentID について外にフォルダーを作らない。

func pbtPlantEnsureLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	err := os.Symlink(target, link)
	if err != nil && runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
		if jerr != nil {
			t.Skipf("cannot create symlink (%v) or junction (%v: %s)", err, jerr, out)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnsureRunDirNeverEscapesThroughLinkPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 20,
		Rand:     rand.New(rand.NewSource(13304)),
	}
	prop := func(rawTask uint16, rawIntent uint16) bool {
		taskID := int64(rawTask) + 1
		intentID := int64(rawIntent) + 1

		base := t.TempDir()
		outside := t.TempDir()
		pbtPlantEnsureLink(t, outside, filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10)))

		ensureRunDir(base, taskID, intentID)

		ents, err := os.ReadDir(outside)
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) != 0 {
			t.Errorf("ensureRunDir(task=%d, intent=%d) created %q outside runner folder", taskID, intentID, ents[0].Name())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
