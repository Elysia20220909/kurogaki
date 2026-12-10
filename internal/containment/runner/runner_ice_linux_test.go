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
)

func TestRunnerICEKillTaskAndLockdown(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	task2 := filepath.Join(dataDir, "tasks", "2")
	for _, d := range []string{task1, task2, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = Serve(ln, dataDir) }()
	addr := ln.Addr().String()

	// Start a long-running process in task1 and a separate one in task2.
	done1 := make(chan int, 1)
	done2 := make(chan int, 1)
	runSleep := func(dir string, done chan int) {
		r, w, err := os.Pipe()
		if err != nil {
			done <- -1
			return
		}
		defer r.Close()
		defer w.Close()
		var out, errBuf bytes.Buffer
		code := relay(addr, []string{"bash", "-c", "echo ready; sleep 60"}, dir, nil, r, &out, &errBuf)
		done <- code
	}

	go runSleep(task1, done1)
	go runSleep(task2, done2)

	// Wait briefly until both processes are registered in the runner.
	deadline := time.Now().Add(3 * time.Second)
	var killed int
	for time.Now().Before(deadline) {
		n, err := KillTaskProcesses(addr, task1)
		if err != nil {
			t.Fatalf("KillTaskProcesses: %v", err)
		}
		if n > 0 {
			killed = n
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if killed != 1 {
		t.Fatalf("expected 1 killed PGID in task1, got %d", killed)
	}

	// task1 must exit rapidly with SIGKILL (137), while task2 remains alive.
	select {
	case code := <-done1:
		if code != 137 {
			t.Fatalf("task1 exit code = %d, want 137 (128+SIGKILL)", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task1 did not terminate after KillTaskProcesses")
	}
	select {
	case code := <-done2:
		t.Fatalf("unrelated task2 exited prematurely with code %d", code)
	case <-time.After(150 * time.Millisecond):
		// expected: task2 still running
	}

	// Now engage ABSOLUTE ICE LockdownAll: task2 must be killed immediately.
	n, err := LockdownAll(addr)
	if err != nil {
		t.Fatalf("LockdownAll: %v", err)
	}
	if n != 1 {
		t.Fatalf("LockdownAll killed %d, want 1", n)
	}
	select {
	case code := <-done2:
		if code != 137 {
			t.Fatalf("task2 exit code after LockdownAll = %d, want 137", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task2 did not terminate after LockdownAll")
	}

	// New spawns must be refused while locked down.
	r, w, _ := os.Pipe()
	w.Close()
	var out, errBuf bytes.Buffer
	code := relay(addr, []string{"bash", "-c", "echo should-not-run"}, task1, nil, r, &out, &errBuf)
	r.Close()
	if code != exitNoRunner || out.Len() != 0 || !strings.Contains(errBuf.String(), "ABSOLUTE ICE") {
		t.Fatalf("expected lockdown refusal, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Unlock lifts lockdown and allows normal commands again.
	if err := Unlock(addr); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	r2, w2, _ := os.Pipe()
	w2.Close()
	out.Reset()
	errBuf.Reset()
	code = relay(addr, []string{"bash", "-c", "echo recovered-ok"}, task1, nil, r2, &out, &errBuf)
	r2.Close()
	if code != 0 || strings.TrimSpace(out.String()) != "recovered-ok" {
		t.Fatalf("post-unlock command failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestRunnerICELockdownPersistsAcrossRestart(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	for _, d := range []string{task1, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	markerPath := filepath.Join(t.TempDir(), "runner-ice-lockdown.json")
	t.Setenv(LockdownFileVar, markerPath)

	// Instance 1: activate lockdown, verify marker is written, then shut down.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 1: %v", err)
	}
	go func() { _ = Serve(ln1, dataDir) }()
	if _, err := LockdownAll(ln1.Addr().String()); err != nil {
		t.Fatalf("LockdownAll: %v", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("expected persistent marker at %s: %v", markerPath, err)
	}
	ln1.Close()

	// Instance 2 (simulates runner container/process restart): must start locked down immediately!
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 2: %v", err)
	}
	defer ln2.Close()
	go func() { _ = Serve(ln2, dataDir) }()
	addr2 := ln2.Addr().String()

	locked, err := QueryLockdown(addr2)
	if err != nil || !locked {
		t.Fatalf("restarted runner QueryLockdown = (%v, %v), want (true, nil)", locked, err)
	}
	r, w, _ := os.Pipe()
	w.Close()
	var out, errBuf bytes.Buffer
	code := relay(addr2, []string{"bash", "-c", "echo should-not-run"}, task1, nil, r, &out, &errBuf)
	r.Close()
	if code != exitNoRunner || out.Len() != 0 {
		t.Fatalf("restarted locked runner allowed command: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Unlock clears marker and restores execution.
	if err := Unlock(addr2); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("expected marker removed after Unlock, stat err=%v", err)
	}
	locked, err = QueryLockdown(addr2)
	if err != nil || locked {
		t.Fatalf("post-unlock QueryLockdown = (%v, %v), want (false, nil)", locked, err)
	}
}

func TestRunnerICELockdownReadOnlyMirrorZeroWindow(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	for _, d := range []string{task1, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	mirrorDir := t.TempDir()
	mirrorPath := filepath.Join(mirrorDir, "ice-lockdown.json")

	// Start runner pointing at server-managed mirror path (initially unlocked).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = ServeWithLockdownFile(ln, dataDir, mirrorPath) }()
	addr := ln.Addr().String()

	// Server writes the mirror file directly (simulating shared :ro mount):
	// runner MUST refuse commands immediately with zero RPC/resync delay.
	if err := os.WriteFile(mirrorPath, []byte(`{"active":true}`), 0o600); err != nil {
		t.Fatalf("write mirror: %v", err)
	}
	locked, err := QueryLockdown(addr)
	if err != nil || !locked {
		t.Fatalf("QueryLockdown with mirror present = (%v, %v), want (true, nil)", locked, err)
	}
	r, w, _ := os.Pipe()
	w.Close()
	var out, errBuf bytes.Buffer
	code := relay(addr, []string{"bash", "-c", "echo blocked"}, task1, nil, r, &out, &errBuf)
	r.Close()
	if code != exitNoRunner || out.Len() != 0 {
		t.Fatalf("expected immediate mirror lockdown refusal, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Server removes mirror and calls Unlock -> commands resume immediately.
	if err := os.Remove(mirrorPath); err != nil {
		t.Fatalf("remove mirror: %v", err)
	}
	if err := Unlock(addr); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	r2, w2, _ := os.Pipe()
	w2.Close()
	out.Reset()
	errBuf.Reset()
	code = relay(addr, []string{"bash", "-c", "echo unblocked"}, task1, nil, r2, &out, &errBuf)
	r2.Close()
	if code != 0 || strings.TrimSpace(out.String()) != "unblocked" {
		t.Fatalf("post-mirror-unlock failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestRunnerSubreaperKillsSetsidEscapedChild(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	task2 := filepath.Join(dataDir, "tasks", "2")
	for _, d := range []string{task1, task2, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = Serve(ln, dataDir) }()
	addr := ln.Addr().String()

	// Start an unrelated process in task2 that must survive task1 cleanup.
	done2 := make(chan int, 1)
	go func() {
		r, w, err := os.Pipe()
		if err != nil {
			done2 <- -1
			return
		}
		defer r.Close()
		defer w.Close()
		var out, errBuf bytes.Buffer
		done2 <- relay(addr, []string{"bash", "-c", "sleep 60"}, task2, nil, r, &out, &errBuf)
	}()

	// Spawn a setsid-detached background sleep in task1 whose parent bash exits immediately.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	w.Close()
	var out, errBuf bytes.Buffer
	code := relay(addr, []string{"bash", "-c", "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $!"}, task1, nil, r, &out, &errBuf)
	r.Close()
	if code != 0 {
		t.Fatalf("spawn escaped child failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	escapedPID, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || escapedPID <= 0 {
		t.Fatalf("unexpected escaped PID output %q: %v", out.String(), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(escapedPID, syscall.SIGKILL) })

	// Give task2 a moment to register and confirm the setsid child survived parent exit.
	time.Sleep(150 * time.Millisecond)
	if err := syscall.Kill(escapedPID, 0); err != nil {
		t.Fatalf("escaped child pid=%d is not alive before KillTaskProcesses: %v", escapedPID, err)
	}

	killed, err := KillTaskProcesses(addr, task1)
	if err != nil {
		t.Fatalf("KillTaskProcesses(task1): %v", err)
	}
	if killed < 1 {
		t.Fatalf("KillTaskProcesses(task1) killed = %d, want >= 1 for setsid-escaped child", killed)
	}

	// The escaped child must die and be reaped promptly.
	dead := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(escapedPID, 0); err == syscall.ESRCH {
			dead = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !dead {
		t.Fatalf("setsid-escaped child pid=%d still alive after KillTaskProcesses", escapedPID)
	}

	// Unrelated task2 must remain alive until LockdownAll.
	select {
	case c := <-done2:
		t.Fatalf("unrelated task2 exited prematurely with code %d", c)
	case <-time.After(150 * time.Millisecond):
	}

	if _, err := LockdownAll(addr); err != nil {
		t.Fatalf("LockdownAll: %v", err)
	}
	select {
	case c := <-done2:
		if c != 137 {
			t.Fatalf("task2 exit code after LockdownAll = %d, want 137", c)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task2 did not exit after LockdownAll")
	}
}

// gone reports whether pid has left the process table: dead and reaped, not a zombie.
func gone(pid int) bool { return syscall.Kill(pid, 0) == syscall.ESRCH }

func waitGone(t *testing.T, pid int, within time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if gone(pid) {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return gone(pid)
}

// An orphan that reparented to the runner (a child subreaper) and then exited must be reaped, or
// every such process stays a zombie in the runner and holds its pid (#249).
func TestRunnerReapsExitedOrphans(t *testing.T) {
	dataDir := t.TempDir()
	task := filepath.Join(dataDir, "tasks", "1")
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = Serve(ln, dataDir) }()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer r.Close()
	var out, errBuf bytes.Buffer
	code := relay(ln.Addr().String(), []string{"bash", "-c", "setsid sh -c 'sleep 0.3' </dev/null >/dev/null 2>&1 & echo $!"}, task, nil, r, &out, &errBuf)
	if code != 0 {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	orphan, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || orphan <= 0 {
		t.Fatalf("unexpected orphan pid %q: %v", out.String(), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(orphan, syscall.SIGKILL) })
	if !waitGone(t, orphan, 5*time.Second) {
		raw, _ := os.ReadFile("/proc/" + strconv.Itoa(orphan) + "/stat")
		t.Fatalf("orphan pid=%d was not reaped after it exited: %q", orphan, raw)
	}
}

// When the server side of a command goes away, the runner stops the command's group and also the
// descendants that left that group with setsid while the command still runs (#249).
func TestRunnerDisconnectKillsDescendantsOutsideTheGroup(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	task2 := filepath.Join(dataDir, "tasks", "2")
	for _, d := range []string{task1, task2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = Serve(ln, dataDir) }()
	addr := ln.Addr().String()

	// start runs a command on a raw connection and returns it with the pid the command prints.
	start := func(dir, script string) (net.Conn, int) {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := gob.NewEncoder(conn).Encode(msg{Kind: kStart, Args: []string{"bash", "-c", script}, Dir: dir}); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		dec := gob.NewDecoder(conn)
		var got string
		for !strings.Contains(got, "\n") {
			var m msg
			if err := dec.Decode(&m); err != nil {
				t.Fatalf("reading the pid: %v (so far %q)", err, got)
			}
			if m.Kind == kStdout {
				got += string(m.Data)
			}
		}
		pid, err := strconv.Atoi(strings.TrimSpace(got))
		if err != nil {
			t.Fatalf("unexpected pid output %q", got)
		}
		t.Cleanup(func() { conn.Close(); _ = syscall.Kill(pid, syscall.SIGKILL) })
		return conn, pid
	}

	conn1, escaped := start(task1, "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $!; sleep 60")
	_, other := start(task2, "setsid sleep 60 </dev/null >/dev/null 2>&1 & echo $!; sleep 60")
	if gone(escaped) || gone(other) {
		t.Fatal("the setsid children are not running")
	}

	conn1.Close() // the server side of task 1 is gone
	if !waitGone(t, escaped, 3*time.Second) {
		t.Fatalf("setsid child pid=%d of the disconnected command is still alive", escaped)
	}
	time.Sleep(200 * time.Millisecond)
	if gone(other) {
		t.Fatalf("setsid child pid=%d of another, still connected command was killed", other)
	}
}

// liveSleeps returns the pids of the processes running "sleep <arg>" that are not zombies. Only
// the tests read command lines; the runner itself never does.
func liveSleeps(arg string) []int {
	want := "sleep\x00" + arg + "\x00"
	dirs, _ := os.ReadDir("/proc")
	var out []int
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + d.Name() + "/cmdline")
		if err != nil || string(cmdline) != want {
			continue
		}
		raw, err := os.ReadFile("/proc/" + d.Name() + "/stat")
		if e, ok := parseProcStat(string(raw)); err == nil && ok && e.state != 'Z' {
			out = append(out, pid)
		}
	}
	return out
}

// A command that keeps forking setsid children while it is stopped must leave none behind: a
// child forked between the runner's /proc read and its signals would otherwise reparent to the
// runner and escape (#249). The runner freezes the tree before it kills, for BLACK ICE, for a lost
// connection (where adopted orphans are not attributed) and for ABSOLUTE ICE.
func TestRunnerKillsCommandThatKeepsForkingSetsidChildren(t *testing.T) {
	dataDir := t.TempDir()
	task := filepath.Join(dataDir, "tasks", "1")
	if err := os.MkdirAll(task, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = ServeWithLockdownFile(ln, dataDir, "") }()
	addr := ln.Addr().String()

	loop := func(arg string) string {
		return "while :; do setsid sleep " + arg + " </dev/null >/dev/null 2>&1 & sleep 0.005; done"
	}
	killLeft := func(arg string) {
		for _, pid := range liveSleeps(arg) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	// waitForking waits until the loop has left some setsid children running.
	waitForking := func(arg string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(liveSleeps(arg)) < 5 {
			if time.Now().After(deadline) {
				t.Fatalf("the loop started only %d setsid children", len(liveSleeps(arg)))
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond) // keep it forking while the runner acts
	}
	// expectNoneLeft fails if any child is still running, or a survivor of the loop starts one.
	expectNoneLeft := func(how, arg string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for len(liveSleeps(arg)) > 0 && time.Now().Before(deadline) {
			time.Sleep(25 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		if left := liveSleeps(arg); len(left) > 0 {
			t.Fatalf("%s left %d setsid children running: %v", how, len(left), left)
		}
	}
	runRelay := func(arg string) chan int {
		done := make(chan int, 1)
		go func() {
			r, w, err := os.Pipe()
			if err != nil {
				done <- -1
				return
			}
			defer r.Close()
			defer w.Close()
			var out, errBuf bytes.Buffer
			done <- relay(addr, []string{"bash", "-c", loop(arg)}, task, nil, r, &out, &errBuf)
		}()
		return done
	}

	// BLACK ICE, a few times: a miss depends on timing.
	for i, arg := range []string{"1001", "1002", "1003"} {
		t.Cleanup(func() { killLeft(arg) })
		done := runRelay(arg)
		waitForking(arg)
		if _, err := KillTaskProcesses(addr, task); err != nil {
			t.Fatalf("KillTaskProcesses: %v", err)
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: the loop did not end after KillTaskProcesses", i)
		}
		expectNoneLeft("BLACK ICE", arg)
	}

	// A lost connection.
	t.Cleanup(func() { killLeft("1004") })
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := gob.NewEncoder(conn).Encode(msg{Kind: kStart, Args: []string{"bash", "-c", loop("1004")}, Dir: task}); err != nil {
		t.Fatal(err)
	}
	waitForking("1004")
	conn.Close()
	expectNoneLeft("a lost connection", "1004")

	// ABSOLUTE ICE.
	t.Cleanup(func() { killLeft("1005") })
	done := runRelay("1005")
	waitForking("1005")
	if _, err := LockdownAll(addr); err != nil {
		t.Fatalf("LockdownAll: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the loop did not end after LockdownAll")
	}
	expectNoneLeft("ABSOLUTE ICE", "1005")
	if err := Unlock(addr); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
}
