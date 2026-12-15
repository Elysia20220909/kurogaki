//go:build linux

package runner

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if MaybeExecLandlock(os.Args) {
		os.Exit(exitNoRunner)
	}
	LandlockExecSupported = true
	os.Exit(m.Run())
}

func TestRunnerLandlockConfinesTaskToOwnDirectory(t *testing.T) {
	if LandlockABI() < 1 {
		t.Skip("kernel does not expose Landlock ABI >= 1")
	}
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	task2 := filepath.Join(dataDir, "tasks", "2")
	for _, d := range []string{
		task1,
		task2,
		filepath.Join(dataDir, "sessions"),
		filepath.Join(dataDir, "runner-ca"),
		filepath.Join(dataDir, "cmd-output"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	secret2 := filepath.Join(task2, "secret.txt")
	if err := os.WriteFile(secret2, []byte("task2-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dataDir, "runner-ca", "ca.pem")
	if err := os.WriteFile(caFile, []byte("cert-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = Serve(ln, dataDir) }()
	addr := ln.Addr().String()

	runCmd := func(dir, script string) (int, string, string) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.Close()
		defer r.Close()
		var out, errBuf bytes.Buffer
		code := relay(addr, []string{"bash", "-c", script}, dir, nil, r, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// 1. Own directory write/read + /dev/null + read-only runner-ca succeed.
	code, out, errOut := runCmd(task1, `echo ok > own.txt && cat own.txt && cat ../../runner-ca/ca.pem && echo ignored > /dev/null`)
	if code != 0 || !strings.Contains(out, "ok") || !strings.Contains(out, "cert-ok") {
		t.Fatalf("own task dir & /dev/null & runner-ca failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Reading sibling task2 must be denied by Landlock (EACCES).
	code, out, _ = runCmd(task1, `cat `+secret2)
	if code == 0 || strings.Contains(out, "task2-secret") {
		t.Fatalf("Landlock failed to block reading sibling task2: code=%d out=%q", code, out)
	}

	// 3. Writing sibling task2 must be denied by Landlock (EACCES).
	code, _, _ = runCmd(task1, `echo pwned >> `+secret2)
	if code == 0 {
		t.Fatalf("Landlock failed to block writing sibling task2")
	}
	got2, err := os.ReadFile(secret2)
	if err != nil || string(got2) != "task2-secret\n" {
		t.Fatalf("task2 secret was modified: %q (err=%v)", string(got2), err)
	}

	// 4. Writing read-only runner-ca must be denied.
	code, _, _ = runCmd(task1, `echo bad >> `+caFile)
	if code == 0 {
		t.Fatalf("Landlock failed to block writing read-only runner-ca")
	}
}

func TestRunnerRejectSelfPeerAndTokenAuth(t *testing.T) {
	dataDir := t.TempDir()
	task1 := filepath.Join(dataDir, "tasks", "1")
	for _, d := range []string{task1, filepath.Join(dataDir, "sessions")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Part A: RejectSelfPeer drops loopback relay connections (#202 :8790 protection).
	lnSelf, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnSelf.Close()
	go func() {
		_ = ServeWithOptions(lnSelf, dataDir, ServeOptions{RejectSelfPeer: true})
	}()
	r, w, _ := os.Pipe()
	w.Close()
	var out, errBuf bytes.Buffer
	code := relay(lnSelf.Addr().String(), []string{"bash", "-c", "echo escaped"}, task1, nil, r, &out, &errBuf)
	r.Close()
	if code == 0 || strings.Contains(out.String(), "escaped") {
		t.Fatalf("RejectSelfPeer allowed loopback connection: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Part B: Token authentication rejects missing/wrong token and accepts matching token.
	lnTok, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnTok.Close()
	go func() {
		_ = ServeWithOptions(lnTok, dataDir, ServeOptions{Token: "secret-runner-tok-123"})
	}()
	addrTok := lnTok.Addr().String()

	// Missing token -> refused.
	r2, w2, _ := os.Pipe()
	w2.Close()
	out.Reset()
	errBuf.Reset()
	code = relay(addrTok, []string{"bash", "-c", "echo no-token"}, task1, nil, r2, &out, &errBuf)
	r2.Close()
	if code == 0 || strings.Contains(out.String(), "no-token") {
		t.Fatalf("missing token should be refused: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Wrong token -> refused.
	r3, w3, _ := os.Pipe()
	w3.Close()
	out.Reset()
	errBuf.Reset()
	code = relay(addrTok, []string{"bash", "-c", "echo wrong-token"}, task1, []string{TokenVar + "=wrong"}, r3, &out, &errBuf)
	r3.Close()
	if code == 0 || strings.Contains(out.String(), "wrong-token") {
		t.Fatalf("wrong token should be refused: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Correct token -> succeeds AND token is NOT leaked into command's environment.
	r4, w4, _ := os.Pipe()
	w4.Close()
	out.Reset()
	errBuf.Reset()
	code = relay(addrTok, []string{"bash", "-c", `echo ok-token; env | grep -c LIMINWALL_RUNNER_TOKEN || true`}, task1, []string{TokenVar + "=secret-runner-tok-123"}, r4, &out, &errBuf)
	r4.Close()
	if code != 0 || !strings.Contains(out.String(), "ok-token") || !strings.Contains(out.String(), "\n0") {
		t.Fatalf("valid token failed or leaked env: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
