package selfupdate

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/egresstest"
)

const exchangeTestChildEnv = "LIMINWALL_EXCHANGE_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(smokeEnv) == "1" && len(os.Args) == 2 && os.Args[1] == "-h" {
		os.Exit(0)
	}
	if os.Getenv(exchangeTestChildEnv) == "1" {
		if err := Rollback(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(egresstest.Run(m))
}

func exchangePaths(t *testing.T) Paths {
	p := testPaths(t)
	if runtime.GOOS == "windows" {
		p.Current += ".exe"
		p.New += ".exe"
		p.Old += ".exe"
		p.Sum = p.New + ".sha256"
	}
	return p
}

func writeExchangeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
}

func copyExchangeExecutable(t *testing.T, path string) os.FileInfo {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	writeExchangeFile(t, path, content)
	return exchangeFileInfo(t, path)
}

func exchangeFileInfo(t *testing.T, path string) os.FileInfo {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestSwapRestoresCurrentAndPreviousBackupOnFailure(t *testing.T) {
	p := exchangePaths(t)
	writeExchangeFile(t, p.Current, []byte("current"))
	writeExchangeFile(t, p.Old, []byte("previous backup"))
	if err := swap(p); err == nil {
		t.Fatal("swap with missing staged binary succeeded")
	}
	if readAll(t, p.Current) != "current" || readAll(t, p.Old) != "previous backup" {
		t.Fatal("swap failure changed the current executable or its previous backup")
	}
}

func TestApplyStagedExecutableAndAutomaticRollback(t *testing.T) {
	p := exchangePaths(t)
	current := copyExchangeExecutable(t, p.Current)
	staged := copyExchangeExecutable(t, p.New)
	copyExchangeExecutable(t, p.New+".part")
	if err := smokeTest(p.New + ".part"); err != nil {
		t.Fatalf("staging smoke test: %v", err)
	}
	sum, err := fileSHA256(p.New)
	if err != nil {
		t.Fatal(err)
	}
	writeExchangeFile(t, p.Sum, []byte(sum))
	if err := writeMarker(p.Marker, marker{From: "1.0.0", To: "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	if action, state := applyStaged(p); action != Restart || !state.Pending {
		t.Fatalf("apply staged: action %v, state %+v", action, state)
	}
	if !os.SameFile(staged, exchangeFileInfo(t, p.Current)) || !os.SameFile(current, exchangeFileInfo(t, p.Old)) {
		t.Fatal("the new executable or its backup is in the wrong location")
	}
	if action, state := confirmOrRollback(p, marker{From: "1.0.0", Attempts: maxAttempts}); action != Restart || !state.RolledBack {
		t.Fatalf("automatic rollback: action %v, state %+v", action, state)
	}
	if !os.SameFile(current, exchangeFileInfo(t, p.Current)) ||
		!os.SameFile(staged, exchangeFileInfo(t, p.Current+".failed")) {
		t.Fatal("automatic rollback did not restore the backup or preserve the failed executable")
	}
}

func TestManualRollbackExchangesRunningExecutable(t *testing.T) {
	p := exchangePaths(t)
	current := copyExchangeExecutable(t, p.Current)
	old := copyExchangeExecutable(t, p.Old)
	writeExchangeFile(t, p.Current+".swap", []byte("existing recovery file"))
	cmd := exec.CommandContext(t.Context(), p.Current)
	cmd.Env = append(os.Environ(), exchangeTestChildEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("manual rollback in fixture process: %v: %s", err, out)
	}
	if !os.SameFile(old, exchangeFileInfo(t, p.Current)) || !os.SameFile(current, exchangeFileInfo(t, p.Old)) {
		t.Fatal("manual rollback did not exchange the current executable and its backup")
	}
	if readAll(t, p.Current+".swap") != "existing recovery file" {
		t.Fatal("manual rollback changed an existing recovery file")
	}
}

func TestManualRollbackRejectsInvalidBackup(t *testing.T) {
	p := exchangePaths(t)
	writeExchangeFile(t, p.Current, []byte("current"))
	writeExchangeFile(t, p.Old, []byte("not an executable"))
	if err := rollbackToBackup(p); err == nil {
		t.Fatal("manual rollback accepted an invalid backup")
	}
	if readAll(t, p.Current) != "current" || readAll(t, p.Old) != "not an executable" {
		t.Fatal("invalid backup changed the current or previous version")
	}
}
