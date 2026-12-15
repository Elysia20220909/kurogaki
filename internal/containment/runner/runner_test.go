//go:build linux

package runner

import (
	"bytes"
	"encoding/gob"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

// startRunner serves the runner on a loopback port for one test and returns its address.
func startRunner(t *testing.T) string { return startRunnerIn(t, "") }

// startRunnerIn is startRunner for a runner that knows its data dir.
func startRunnerIn(t *testing.T, dataDir string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go Serve(ln, dataDir)
	return ln.Addr().String()
}

// run relays one command with the given input and returns what came back.
func run(t *testing.T, addr, dir string, env []string, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	go func() { w.WriteString(stdin); w.Close() }()
	var out, errOut bytes.Buffer
	code = relay(addr, args, dir, env, r, &out, &errOut)
	return out.String(), errOut.String(), code
}

// The command's input, both outputs, exit code and working directory cross the relay intact.
func TestRelayCarriesStdioExitCodeAndDir(t *testing.T) {
	addr := startRunner(t)
	dir := t.TempDir()
	stdout, stderr, code := run(t, addr, dir, nil, "from stdin\n", "bash", "-c", "cat; pwd; echo to-stderr >&2; exit 7")
	if want := "from stdin\n" + dir + "\n"; stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	if stderr != "to-stderr\n" {
		t.Errorf("stderr = %q", stderr)
	}
	if code != 7 {
		t.Errorf("exit code = %d, want 7", code)
	}
}

// The server's environment stays behind. Only the recording proxy, the CA and a custom tool's
// parameters reach the command; an operator's own proxy (with its password) does not.
func TestRelayDoesNotSendServerEnvironment(t *testing.T) {
	addr := startRunner(t)
	env := []string{
		"LIMINWALL_PG_DSN=postgres://liminwall:hunter2@postgres/liminwall",
		"OPENAI_API_KEY=sk-secret",
		"SOME_UNRELATED=value",
		"HTTPS_PROXY=http://corp:pw@proxy.example.test:3128",
		"HTTP_PROXY=http://task-7:abc@127.0.0.1:8788",
		"SSL_CERT_FILE=/app/data/runner-ca/ca-cert.pem",
		"TOOL_TARGET=example.test",
	}
	stdout, _, code := run(t, addr, t.TempDir(), env, "", "bash", "-c", "env")
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	for _, secret := range []string{"hunter2", "sk-secret", "SOME_UNRELATED", "proxy.example.test"} {
		if strings.Contains(stdout, secret) {
			t.Errorf("the command's environment contains %q", secret)
		}
	}
	for _, want := range []string{"HTTP_PROXY=http://task-7:abc@127.0.0.1:8788", "SSL_CERT_FILE=/app/data/runner-ca/ca-cert.pem", "TOOL_TARGET=example.test"} {
		if !strings.Contains(stdout, want+"\n") {
			t.Errorf("the command's environment lacks %q", want)
		}
	}
}

// When the server side goes away (the framework killed the relay on a timeout or an abort), the
// runner stops the command and what it started.
func TestRunnerKillsCommandWhenConnectionDrops(t *testing.T) {
	conn, err := net.Dial("tcp", startRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := gob.NewEncoder(conn).Encode(msg{Kind: kStart, Args: []string{"bash", "-c", "sleep 60 & echo $!; wait"}, Dir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	var m msg
	if err := gob.NewDecoder(conn).Decode(&m); err != nil || m.Kind != kStdout {
		t.Fatalf("first frame = %+v, %v; want the child's pid on stdout", m, err)
	}
	child, err := strconv.Atoi(strings.TrimSpace(string(m.Data)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// The background sleep is not bash itself: it dies only if the whole group is killed.
	for i := 0; syscall.Kill(child, 0) == nil; i++ {
		if i > 100 {
			syscall.Kill(child, syscall.SIGKILL)
			t.Fatal("the command's child is still running 2s after the connection dropped")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A file one task's command leaves in its HOME or its TMPDIR is there for the same task's later
// commands, and is not there for another task's (RFC 0004, #175).
func TestRunnerGivesEachRunItsOwnHome(t *testing.T) {
	dataDir := t.TempDir()
	taskA, workerA, taskB := filepath.Join(dataDir, "tasks", "7"), filepath.Join(dataDir, "tasks", "7", "i3"), filepath.Join(dataDir, "tasks", "8")
	for _, dir := range []string{workerA, taskB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	addr := startRunnerIn(t, dataDir)

	stdout, stderr, code := run(t, addr, taskA, nil, "", "bash", "-c", `echo planted > "$HOME/.marker" && echo planted > "$TMPDIR/marker" && printf '%s\n%s\n' "$HOME" "$TMPDIR"`)
	home := filepath.Join(taskA, HomeDirName)
	if want := home + "\n" + filepath.Join(home, "tmp") + "\n"; stdout != want || code != 0 {
		t.Fatalf("HOME and TMPDIR of task 7's command = %q (exit code %d, stderr %q), want %q", stdout, code, stderr, want)
	}
	// The baseline: without it, "another task does not see the file" would pass with no file at all.
	if _, stderr, code := run(t, addr, workerA, nil, "", "bash", "-c", `grep -q planted "$HOME/.marker" && grep -q planted "$TMPDIR/marker"`); code != 0 {
		t.Errorf("a later command of the same task does not see its own HOME and TMPDIR (exit code %d, stderr %q)", code, stderr)
	}
	stdout, stderr, code = run(t, addr, taskB, nil, "", "bash", "-c", `ls -A "$HOME" "$TMPDIR"; printf '%s\n' "$HOME"`)
	if want := filepath.Join(taskB, HomeDirName) + ":\ntmp\n\n" + filepath.Join(taskB, HomeDirName, "tmp") + ":\n" + filepath.Join(taskB, HomeDirName) + "\n"; stdout != want || code != 0 {
		t.Errorf("task 8's command sees %q in its HOME and TMPDIR (exit code %d, stderr %q), want only its own empty folders: %q", stdout, code, stderr, want)
	}
}

// When the run's HOME cannot be used (a command planted a link in its place), the command is not
// run at all: it does not fall back to the HOME every run shares.
func TestRunnerDoesNotRunACommandWhoseHomeIsALink(t *testing.T) {
	dataDir, shared := t.TempDir(), t.TempDir()
	task := filepath.Join(dataDir, "tasks", "7")
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(shared, filepath.Join(task, HomeDirName)); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := run(t, startRunnerIn(t, dataDir), task, nil, "", "bash", "-c", `touch ran; echo "$HOME"`)
	if code == 0 || !strings.Contains(stderr, "Liminwall") {
		t.Errorf("exit code = %d, stdout = %q, stderr = %q; want a failure that says why", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(task, "ran")); err == nil {
		t.Error("the command ran although its HOME could not be used")
	}
}

// A command of the runner can put a link where a run's folder is expected: to the shared HOME's
// folder, or to another task's folder. The server names the folder it meant (DirVar); the relay
// sends that name, not the place the link led its own working directory to, and the runner refuses
// to run the command. Without the name, the runner would see only the link's target: a folder
// outside the data dir (the command gets the shared HOME), or another task's folder (its HOME).
func TestRelayedCommandIsNotRunThroughALinkedRunFolder(t *testing.T) {
	for name, target := range map[string]func(dataDir string) string{
		"an absolute link out of the data dir": func(string) string { return t.TempDir() },
		"a relative link to another task":      func(string) string { return "8" },
	} {
		t.Run(name, func(t *testing.T) {
			dataDir := t.TempDir()
			other := filepath.Join(dataDir, "tasks", "8")
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dataDir, "tasks", "9")
			if err := os.Symlink(target(dataDir), link); err != nil {
				t.Fatal(err)
			}
			// As the agent framework starts the relay: in the folder (the kernel follows the link),
			// with an environment that names the folder the server meant.
			t.Chdir(link)
			t.Setenv("PWD", "/stale")
			t.Setenv(DirVar, link)
			t.Setenv("HOME", "/home/of-the-runner")

			stdout, stderr, code := run(t, startRunnerIn(t, dataDir), workDir(), nil, "", "bash", "-c", `touch ran; printf '%s' "$HOME"`)
			if code == 0 || !strings.Contains(stderr, "Liminwall") {
				t.Errorf("exit code = %d, HOME = %q, stderr = %q; want the command refused", code, stdout, stderr)
			}
			for _, dir := range []string{other, link} {
				if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
					t.Errorf("the command ran in %s", dir)
				}
			}
		})
	}
}

// What is started outside a run's folder (a stdio MCP server, from the server's own directory)
// keeps the runner's HOME.
func TestRunnerKeepsItsOwnHomeOutsideARunsFolder(t *testing.T) {
	t.Setenv("HOME", "/home/of-the-runner")
	dataDir := t.TempDir()
	stdout, stderr, code := run(t, startRunnerIn(t, dataDir), t.TempDir(), nil, "", "bash", "-c", `printf %s "$HOME"`)
	if stdout != "/home/of-the-runner" || code != 0 {
		t.Errorf("HOME = %q (exit code %d, stderr %q), want the runner's own", stdout, code, stderr)
	}
}

// With no runner to reach, the command fails and runs nowhere — not next to the server either.
func TestRelayFailsWithoutRunner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	for name, addr := range map[string]string{"runner not configured": "", "runner unreachable": closed} {
		dir := t.TempDir()
		_, stderr, code := run(t, addr, dir, nil, "", "bash", "-c", "touch ran")
		if code == 0 {
			t.Errorf("%s: exit code 0, want a failure", name)
		}
		if stderr == "" {
			t.Errorf("%s: no reason on stderr", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
			t.Errorf("%s: the command ran locally", name)
		}
	}
}

// An interactive shell gets a terminal in the runner, with the size of the one the relay has.
func TestRelayGivesInteractiveCommandsATerminal(t *testing.T) {
	addr := startRunner(t)
	master, slave, err := pty.Open()
	if err != nil {
		t.Skipf("no pty here: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	if err := pty.Setsize(master, &pty.Winsize{Rows: 31, Cols: 97}); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		done <- relay(addr, []string{"bash", "-c", "test -t 0 && stty size"}, t.TempDir(), nil, slave, slave, slave)
	}()
	var got []byte
	buf := make([]byte, 256)
	master.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !bytes.Contains(got, []byte("31 97")) {
		n, err := master.Read(buf)
		if err != nil {
			t.Fatalf("terminal output = %q, want the size 31 97 (%v)", got, err)
		}
		got = append(got, buf[:n]...)
	}
	if code := <-done; code != 0 {
		t.Errorf("exit code = %d", code)
	}
}

// What the server starts itself (a stdio MCP server, a script tool) goes through the same relay.
func TestWrap(t *testing.T) {
	name, args := Wrap("npx", []string{"-y", "pkg"}, map[string]string{"K": "v w"})
	if name != "npx" || len(args) != 2 {
		t.Errorf("without the relay installed: %q %q, want the command unchanged", name, args)
	}
	Installed = true
	defer func() { Installed = false }()
	addr := startRunner(t)
	name, args = Wrap("sh", []string{"-c", `echo "$K|$1"`, "sh", "an arg"}, map[string]string{"K": "v w"})
	if name != "bash" {
		t.Fatalf("with the relay installed the command is %q, want bash (the relay)", name)
	}
	stdout, stderr, code := run(t, addr, t.TempDir(), nil, "", append([]string{name}, args...)...)
	if stdout != "v w|an arg\n" || code != 0 {
		t.Errorf("stdout = %q, stderr = %q, exit code = %d", stdout, stderr, code)
	}
}
