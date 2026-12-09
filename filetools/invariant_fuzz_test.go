package filetools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type invDiskFixture struct {
	root, out string
	d         rootedDisk
}

func newInvDiskFixture(tb testing.TB) invDiskFixture {
	tb.Helper()
	base := tb.TempDir()
	f := invDiskFixture{root: filepath.Join(base, "root"), out: filepath.Join(base, "out")}
	for _, d := range []string{filepath.Join(f.root, "sub"), filepath.Join(f.out, "omarker")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			tb.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.out, "outside-only.txt"), []byte("SECRET"), 0o644); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "in.txt"), []byte("INSIDE"), 0o644); err != nil {
		tb.Fatal(err)
	}
	mk := func(target, link string) error {
		if err := os.Symlink(target, link); err == nil {
			return nil
		}
		if runtime.GOOS == "windows" {
			out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target).CombinedOutput()
			if err != nil {
				return fmt.Errorf("mklink: %v %s", err, out)
			}
			return nil
		}
		return fmt.Errorf("symlink unavailable")
	}
	if err := mk(f.out, filepath.Join(f.root, "j")); err != nil {
		tb.Skip(err)
	}
	if err := mk(filepath.Join(f.root, "sub"), filepath.Join(f.root, "jin")); err != nil {
		tb.Skip(err)
	}
	f.d = rootedDisk{readWrite: []string{f.root}}
	return f
}

var invComps = []string{"j", "jin", "sub", "..", ".", "outside-only.txt", "in.txt", "new.txt", "x", "j/..", "jin/../j"}

// Invariant I6: rootedDisk operations (Stat, ReadFile, WriteFile, MkdirAll, ReadDir)
// never read, write, or list outside the configured root even through symlinks or junctions.
func FuzzInvRootedDiskStaysInside(f *testing.F) {
	f.Add(uint8(0), []byte{0, 5})
	f.Add(uint8(1), []byte{0, 5})
	f.Add(uint8(2), []byte{0, 7})
	f.Add(uint8(3), []byte{0, 9})
	f.Add(uint8(4), []byte{0})
	f.Add(uint8(4), []byte{1, 3, 0})
	f.Add(uint8(1), []byte{11, 5})
	f.Fuzz(func(t *testing.T, op uint8, sel []byte) {
		fx := newInvDiskFixture(t)
		if len(sel) > 6 {
			sel = sel[:6]
		}
		parts := []string{fx.root}
		for _, b := range sel {
			parts = append(parts, invComps[int(b)%len(invComps)])
		}
		name := filepath.Join(parts...)
		switch op % 5 {
		case 0:
			if info, err := fx.d.Stat(name); err == nil && info.Name() == "outside-only.txt" && info.Size() == int64(len("SECRET")) {
				t.Fatalf("Stat reached outside file via %q", name)
			}
		case 1:
			if b, err := readFile(fx.d, name); err == nil && string(b) == "SECRET" {
				t.Fatalf("readFile read outside file via %q", name)
			}
		case 2:
			_ = fx.d.WriteFile(name, []byte("W"), 0o644)
		case 3:
			_ = fx.d.MkdirAll(name, 0o755)
		case 4:
			if es, err := fx.d.ReadDir(name); err == nil {
				for _, e := range es {
					if e.Name() == "omarker" {
						t.Fatalf("ReadDir listed outside directory via %q", name)
					}
				}
			}
		}
		es, _ := os.ReadDir(fx.out)
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		if strings.Join(names, ",") != "omarker,outside-only.txt" {
			t.Fatalf("outside changed after op %d on %q: %v", op%5, name, names)
		}
		if b, _ := os.ReadFile(filepath.Join(fx.out, "outside-only.txt")); string(b) != "SECRET" {
			t.Fatalf("outside file overwritten after op %d on %q", op%5, name)
		}
		if es, _ := os.ReadDir(filepath.Join(fx.out, "omarker")); len(es) != 0 {
			t.Fatalf("created entry in outside folder after op %d on %q", op%5, name)
		}
	})
}
