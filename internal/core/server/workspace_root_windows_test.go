package server

import (
	"os/exec"
	"syscall"
	"testing"
)

func TestWorkspaceRootRejectsOutsideJunction(t *testing.T) {
	testWorkspaceOutsideDir(t, func(target, link string) {
		cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("create test junction: %v: %s", err, out)
		}
	})
}
