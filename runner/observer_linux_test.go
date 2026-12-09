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

func TestRunnerObserverDetectsUnexpectedListenerAndMinimizesInfo(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dataDir := t.TempDir()
	taskDir := filepath.Join(dataDir, "tasks", "77")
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
		_ = ServeWithOptions(ln, dataDir, ServeOptions{
			Token:           "obs-token-123",
			ObserveInterval: 100 * time.Millisecond,
		})
	}()
	addr := ln.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan ObserveEvent, 8)
	var statusMu sync.Mutex
	connected := false
	go WatchEvents(ctx, addr, "obs-token-123", func(ev ObserveEvent) {
		gotCh <- ev
	}, func(active bool, _ string) {
		statusMu.Lock()
		connected = active
		statusMu.Unlock()
	})

	// Wait for kWatch subscription to become active.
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

	// Start a task command with a canary secret in its env and cmdline that binds a TCP listener.
	done := make(chan int, 1)
	go func() {
		r, w, _ := os.Pipe()
		defer r.Close()
		w.Close()
		var out, errBuf bytes.Buffer
		env := []string{
			TokenVar + "=obs-token-123",
			"HTTP_PROXY=http://task-77:SUPER_SECRET_PROXY_PASS@127.0.0.1:8788",
		}
		script := `python3 -c "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(1); time.sleep(5)" --secret-arg=DO_NOT_LEAK`
		done <- relay(addr, []string{"bash", "-c", script}, taskDir, env, r, &out, &errBuf)
	}()
	t.Cleanup(func() {
		_, _ = KillTaskProcessesWithToken(addr, "obs-token-123", taskDir)
	})

	select {
	case ev := <-gotCh:
		if ev.TaskID != 77 || ev.Kind != ObserveListener {
			t.Fatalf("unexpected ObserveEvent: %+v, want TaskID=77 Kind=listener", ev)
		}
		raw, _ := json.Marshal(ev)
		s := string(raw)
		for _, secret := range []string{"SUPER_SECRET_PROXY_PASS", "DO_NOT_LEAK", "obs-token-123"} {
			if strings.Contains(s, secret) {
				t.Fatalf("ObserveEvent leaked sensitive string %q: %s", secret, s)
			}
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for ObserveListener event via kWatch")
	}
	_, _ = KillTaskProcessesWithToken(addr, "obs-token-123", taskDir)
	<-done
}

func TestRunnerObserverKWatchRejectsSelfPeerAndBadToken(t *testing.T) {
	dataDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = ServeWithOptions(ln, dataDir, ServeOptions{
			RejectSelfPeer: true,
			Token:          "right-tok",
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := watchOnce(ctx, ln.Addr().String(), "right-tok", nil, nil); err == nil {
		t.Fatal("RejectSelfPeer allowed loopback kWatch connection")
	}

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		_ = ServeWithOptions(ln2, dataDir, ServeOptions{Token: "right-tok"})
	}()
	if err := watchOnce(ctx, ln2.Addr().String(), "wrong-tok", nil, nil); err == nil {
		t.Fatal("wrong token allowed kWatch connection")
	}
}
