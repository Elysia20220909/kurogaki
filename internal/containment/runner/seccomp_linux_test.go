//go:build linux

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunnerSeccompObserverCatchesShortLivedConnectWithoutProcPolling(t *testing.T) {
	if !SeccompNotifySupported() {
		t.Skip("kernel does not support SECCOMP_RET_USER_NOTIF")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dataDir := t.TempDir()
	taskDir := filepath.Join(dataDir, "tasks", "88")
	for _, d := range []string{taskDir, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		// Deliberately set /proc polling interval to 30 seconds so ONLY the
		// real-time SECCOMP_RET_USER_NOTIF observer can catch a <20ms connect().
		_ = ServeWithOptions(ln, dataDir, ServeOptions{
			Token:           "seccomp-obs-tok",
			ObserveInterval: 30 * time.Second,
		})
	}()
	addr := ln.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan ObserveEvent, 16)
	var statusMu sync.Mutex
	connected := false
	go WatchEvents(ctx, addr, "seccomp-obs-tok", func(ev ObserveEvent) {
		gotCh <- ev
	}, func(active bool, _ string) {
		statusMu.Lock()
		connected = active
		statusMu.Unlock()
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		statusMu.Lock()
		ok := connected
		statusMu.Unlock()
		if ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Trigger a single ultra-short connect() to 127.0.0.1:8790 (expected to fail fast
	// with ECONNREFUSED in <5ms, far faster than the 30s /proc poll interval).
	r, w, _ := os.Pipe()
	w.Close()
	defer r.Close()
	var out, errBuf bytes.Buffer
	env := []string{
		TokenVar + "=seccomp-obs-tok",
		"HTTP_PROXY=http://task-88:SECRET_SECCOMP_PROXY_PASS@127.0.0.1:8788",
	}
	script := `python3 -c "import socket; s=socket.socket(); s.settimeout(0.2);
try: s.connect(('127.0.0.1', 8790))
except OSError: pass
finally: s.close()" --secret-arg=SECCOMP_DO_NOT_LEAK`
	code := relay(addr, []string{"bash", "-c", script}, taskDir, env, r, &out, &errBuf)
	if code != 0 {
		t.Fatalf("short-lived connect command failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	select {
	case ev := <-gotCh:
		if ev.TaskID != 88 || ev.Kind != ObserveRelayProbe || ev.Target != "127.0.0.1:8790" {
			t.Fatalf("unexpected ObserveEvent: %+v, want TaskID=88 Kind=relay_probe Target=127.0.0.1:8790", ev)
		}
		raw, _ := json.Marshal(ev)
		s := string(raw)
		for _, secret := range []string{"SECRET_SECCOMP_PROXY_PASS", "SECCOMP_DO_NOT_LEAK", "seccomp-obs-tok"} {
			if strings.Contains(s, secret) {
				t.Fatalf("seccomp ObserveEvent leaked sensitive string %q: %s", secret, s)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for real-time SECCOMP_RET_USER_NOTIF ObserveRelayProbe event")
	}
}
