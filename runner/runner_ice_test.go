package runner

import (
	"bufio"
	"encoding/gob"
	"net"
	"path/filepath"
	"testing"
)

func TestDirMatchesTarget(t *testing.T) {
	base := filepath.Join(t.TempDir(), "data")
	task1 := filepath.Join(base, "tasks", "1")
	task1Sub := filepath.Join(task1, "subdir", "nested")
	task10 := filepath.Join(base, "tasks", "10")
	other := filepath.Join(base, "sessions", "1")

	cases := []struct {
		name   string
		cmdDir string
		target string
		want   bool
	}{
		{"exact match", task1, task1, true},
		{"subdirectory match", task1Sub, task1, true},
		{"sibling prefix must not match", task10, task1, false},
		{"parent dir must not match", filepath.Join(base, "tasks"), task1, false},
		{"different folder", other, task1, false},
		{"empty cmdDir", "", task1, false},
		{"empty target", task1, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DirMatchesTarget(tc.cmdDir, tc.target); got != tc.want {
				t.Fatalf("DirMatchesTarget(%q, %q) = %v, want %v", tc.cmdDir, tc.target, got, tc.want)
			}
		})
	}
}

func TestControlNoOpWithoutAddr(t *testing.T) {
	if n, err := KillTaskProcesses("", "/tmp/tasks/1"); err != nil || n != 0 {
		t.Fatalf("KillTaskProcesses empty addr = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := KillTaskProcesses("127.0.0.1:9999", ""); err != nil || n != 0 {
		t.Fatalf("KillTaskProcesses empty dir = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := LockdownAll(""); err != nil || n != 0 {
		t.Fatalf("LockdownAll empty addr = (%d, %v), want (0, nil)", n, err)
	}
	if err := Unlock(""); err != nil {
		t.Fatalf("Unlock empty addr = %v, want nil", err)
	}
}

func TestControlProtocolRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	seen := make(chan msg, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req msg
				if err := gob.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				seen <- req
				code := 0
				switch req.Kind {
				case kKillDir:
					code = 2
				case kKillAll:
					code = 5
				case kUnlock:
					code = 0
				case kStatus:
					code = 1
				}
				bw := bufio.NewWriter(conn)
				if err := gob.NewEncoder(bw).Encode(msg{Kind: kAck, Code: code}); err == nil {
					_ = bw.Flush()
				}
			}(c)
		}
	}()

	addr := ln.Addr().String()
	n, err := KillTaskProcesses(addr, "/data/tasks/42")
	if err != nil || n != 2 {
		t.Fatalf("KillTaskProcesses = (%d, %v), want (2, nil)", n, err)
	}
	req1 := <-seen
	if req1.Kind != kKillDir || req1.Dir != filepath.Clean("/data/tasks/42") {
		t.Fatalf("unexpected kKillDir req: %+v", req1)
	}

	n, err = LockdownAll(addr)
	if err != nil || n != 5 {
		t.Fatalf("LockdownAll = (%d, %v), want (5, nil)", n, err)
	}
	if req2 := <-seen; req2.Kind != kKillAll {
		t.Fatalf("unexpected kKillAll req: %+v", req2)
	}

	if err := Unlock(addr); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if req3 := <-seen; req3.Kind != kUnlock {
		t.Fatalf("unexpected kUnlock req: %+v", req3)
	}

	locked, err := QueryLockdown(addr)
	if err != nil || !locked {
		t.Fatalf("QueryLockdown = (%v, %v), want (true, nil)", locked, err)
	}
	if req4 := <-seen; req4.Kind != kStatus {
		t.Fatalf("unexpected kStatus req: %+v", req4)
	}
}
