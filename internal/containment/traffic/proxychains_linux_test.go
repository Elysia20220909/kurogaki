package traffic

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The wrapper hands proxychains4 a configuration that holds the task's credential. The runner
// stops a command by killing its process group with SIGKILL (runner/runner_linux.go), and then no
// trap of the wrapper runs. So no file under TMPDIR may hold the credential while the command
// runs: whatever is there when the group is killed stays in the task's folder and its archive
// (#195). This runs the real proxychains4, where it is installed (CI).
func TestProxychainsWrapperLeavesNoCredentialAfterSIGKILL(t *testing.T) {
	if _, err := os.Stat("/usr/bin/proxychains4"); err != nil {
		t.Skip("proxychains4 is not installed here")
	}
	tmp := t.TempDir()
	marker := filepath.Join(t.TempDir(), "started")
	// The command stands for one the runner kills: it notes that it started, then kills its whole
	// process group, as the runner does when the connection drops.
	cmd := exec.Command("sh", "../../../scripts/dev/proxychains-task.sh", "sh", "-c", `: > "$1"; kill -KILL 0`, "sh", marker)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "HTTP_PROXY=http://task-7:fakepass@127.0.0.1:8788")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err == nil {
		t.Fatal("the command was not killed")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the wrapper did not start the command: %v", err)
	}
	filepath.WalkDir(tmp, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), "fakepass") {
			t.Errorf("%s holds the task's credential after the command was killed", path)
		}
		return nil
	})
}
