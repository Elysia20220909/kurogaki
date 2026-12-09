package agent

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
)

// PR #89 (cmdoutput): After SetCmdOutputRoot(dataDir), CmdOutDir(dir) is either ""
// (for any dir outside dataDir) or filepath.Join(cmdOutputRoot, rel) matching dir's
// relative path under dataDir, and never lies under dataDir/tasks or dataDir/sessions.

func isUnderDir(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel == "." || filepath.IsLocal(rel)
}

func TestCmdOutDirProperty(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	outsideDir := filepath.Join(base, "outside")

	prevData, prevRoot := cmdOutputData, cmdOutputRoot
	t.Cleanup(func() { cmdOutputData, cmdOutputRoot = prevData, prevRoot })

	if err := SetCmdOutputRoot(dataDir); err != nil {
		t.Fatalf("SetCmdOutputRoot: %v", err)
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot := CmdOutputRoot(absData)
	tasksDir := filepath.Join(absData, "tasks")
	sessionsDir := filepath.Join(absData, "sessions")

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(8901)),
	}
	prop := func(seed int64, kind uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		seg := func() string { return fmt.Sprintf("n%d", rng.Intn(1000)) }

		var dir string
		expectInside := false
		switch kind % 7 {
		case 0: // data/tasks/<id>/<sub...>
			dir = filepath.Join(dataDir, "tasks", seg(), seg())
			expectInside = true
		case 1: // data/sessions/<id>
			dir = filepath.Join(dataDir, "sessions", seg())
			expectInside = true
		case 2: // arbitrary nested path inside dataDir
			dir = filepath.Join(dataDir, seg(), seg(), seg())
			expectInside = true
		case 3: // dataDir itself
			dir = dataDir
			expectInside = true
		case 4: // traversal with .. that stays inside dataDir
			dir = filepath.Join(dataDir, "tasks", seg(), "..", "sessions", seg())
			expectInside = true
		case 5: // traversal with .. that escapes dataDir
			dir = filepath.Join(dataDir, "tasks", "..", "..", "outside", seg())
			expectInside = false
		default: // completely outside dataDir
			dir = filepath.Join(outsideDir, seg(), seg())
			expectInside = false
		}

		got := CmdOutDir(dir)
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return false
		}

		if !expectInside {
			if got != "" {
				t.Logf("outside dir %q produced non-empty CmdOutDir %q", dir, got)
				return false
			}
			return true
		}

		rel, err := filepath.Rel(absData, absDir)
		if err != nil || !filepath.IsLocal(rel) {
			t.Logf("unexpected rel for inside dir %q: rel=%q err=%v", dir, rel, err)
			return false
		}
		want := filepath.Join(wantRoot, rel)
		if got != want {
			t.Logf("CmdOutDir(%q) = %q, want %q", dir, got, want)
			return false
		}
		if !isUnderDir(wantRoot, got) {
			t.Logf("CmdOutDir(%q) = %q escaped cmdOutputRoot %q", dir, got, wantRoot)
			return false
		}
		if isUnderDir(tasksDir, got) || isUnderDir(sessionsDir, got) {
			t.Logf("CmdOutDir(%q) = %q landed inside runner-writable tasks/sessions", dir, got)
			return false
		}
		if strings.Contains(rel, "..") {
			t.Logf("rel %q unexpectedly contained ..", rel)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
