//go:build linux

package traffic

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// #204, the parts the existing test checks at one point: for any task credential (task-N:secret,
// the secret may itself hold ':' and '@'-free printable characters) and any moment of a SIGKILL of
// the process group (right away or while the command runs), no file under TMPDIR holds the
// credential afterwards. The config's socks5 user and password are the credential split at its
// first ':', it stays readable through /proc/<wrapper>/fd/9 for a child that closed its own
// descriptors, and the wrapper's exit status is the command's. Runs the real proxychains4 (CI).
func TestPBTP204ProxychainsWrapperProperties(t *testing.T) {
	if _, err := os.Stat("/usr/bin/proxychains4"); err != nil {
		t.Skip("proxychains4 is not installed here")
	}
	rng := rand.New(rand.NewPCG(204, 1))
	secretChars := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.~:"
	for iter := range 12 {
		var b strings.Builder
		for range 8 + rng.IntN(24) {
			b.WriteByte(secretChars[rng.IntN(len(secretChars))])
		}
		user := fmt.Sprintf("task-%d", 1+rng.IntN(100000))
		secret := b.String()
		cred := user + ":" + secret
		env := func(tmp string) []string {
			return append(os.Environ(), "TMPDIR="+tmp, "HTTP_PROXY=http://"+cred+"@127.0.0.1:8788")
		}

		// Kill the group at a random moment: before the command starts, or while it runs.
		tmp := t.TempDir()
		delay := []string{"0", "0.05", "0.2"}[rng.IntN(3)]
		kill := exec.Command("sh", "../../../scripts/dev/proxychains-task.sh", "sh", "-c", "sleep "+delay+"; kill -KILL 0")
		kill.Env = env(tmp)
		kill.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := kill.Run(); err == nil {
			t.Fatalf("iter %d: the command was not killed", iter)
		}
		filepath.WalkDir(tmp, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), secret) {
				t.Errorf("iter %d: %s holds the credential after SIGKILL", iter, path)
			}
			return nil
		})

		// The config a child reads after closing every descriptor it inherited.
		read := exec.Command("sh", "../../../scripts/dev/proxychains-task.sh", "sh", "-c",
			`for fd in 3 4 5 6 7 8 9; do eval "exec $fd<&-"; done; cat "$PROXYCHAINS_CONF_FILE"`)
		read.Env = env(t.TempDir())
		out, err := read.Output()
		if err != nil {
			t.Fatalf("iter %d: reading the config: %v", iter, err)
		}
		var socks string
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "socks5 ") {
				socks = sc.Text()
			}
		}
		fields := strings.Fields(socks)
		wantPass := secret
		if len(fields) != 5 || fields[3] != user || fields[4] != wantPass {
			t.Fatalf("iter %d: socks5 line %q, want user %q and password %q", iter, socks, user, wantPass)
		}

		// The exit status is the command's.
		status := rng.IntN(126)
		code := exec.Command("sh", "../../../scripts/dev/proxychains-task.sh", "sh", "-c", fmt.Sprintf("exit %d", status))
		code.Env = env(t.TempDir())
		err = code.Run()
		got := 0
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			got = exitErr.ExitCode()
		} else if err != nil {
			t.Fatalf("iter %d: %v", iter, err)
		}
		if got != status {
			t.Fatalf("iter %d: wrapper exited %d, command exited %d", iter, got, status)
		}
	}
}
