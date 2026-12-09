//go:build unix

package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 一覧のあとで差し替えられた項目を、開く段階で見分ける（RFC 0004）。ここでの状態は、
// 一覧では普通のファイルやフォルダーだった項目が、開く前に差し替えられたあとのもの。

func openArchiveEntryIn(t *testing.T, dir, name string) (bool, bool) {
	t.Helper()
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	type res struct {
		opened, isDir bool
		err           error
	}
	done := make(chan res, 1)
	go func() {
		f, info, err := openArchiveEntry(d, name)
		if f == nil {
			done <- res{err: err}
			return
		}
		f.Close()
		done <- res{true, info.IsDir(), err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("openArchiveEntry(%s): %v", name, r.err)
		}
		return r.opened, r.isDir
	case <-time.After(10 * time.Second):
		t.Fatalf("openArchiveEntry(%s) stalled", name)
		return false, false
	}
}

// リンクは、外を指しても、作業用フォルダーの中（記録した通信など、隣のデータ）を指しても、
// たどらない。
func TestOpenArchiveEntryNeverFollowsLinks(t *testing.T) {
	payload, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "jwt.key")
	if err := os.WriteFile(secret, []byte("SECRET-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "traffic.json"), []byte("recorded"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, secret, filepath.Join(payload, "outside.txt"))
	symlinkOrSkip(t, "traffic.json", filepath.Join(payload, "inside.txt"))
	symlinkOrSkip(t, outside, filepath.Join(payload, "outside-dir"))

	for _, name := range []string{"outside.txt", "inside.txt", "outside-dir"} {
		if opened, _ := openArchiveEntryIn(t, payload, name); opened {
			t.Errorf("%s: a link was opened (followed)", name)
		}
	}
}

// 名前付きパイプは、ファイルの名前でも、フォルダーの名前でも、止まらずに飛ばす。
func TestOpenArchiveEntryDoesNotBlockOnPipe(t *testing.T) {
	payload := t.TempDir()
	if err := mkfifo(filepath.Join(payload, "pipe")); err != nil {
		t.Skipf("named pipes unsupported on this platform: %v", err)
	}
	if opened, _ := openArchiveEntryIn(t, payload, "pipe"); opened {
		t.Error("a named pipe was opened for packing")
	}
}

// フォルダーと普通のファイルは、開いたものの種類（fstat）で返す。
func TestOpenArchiveEntryReportsWhatWasOpened(t *testing.T) {
	payload := t.TempDir()
	if err := os.Mkdir(filepath.Join(payload, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if opened, isDir := openArchiveEntryIn(t, payload, "sub"); !opened || !isDir {
		t.Errorf("sub: opened=%v isDir=%v, want a directory", opened, isDir)
	}
	if opened, isDir := openArchiveEntryIn(t, payload, "a.txt"); !opened || isDir {
		t.Errorf("a.txt: opened=%v isDir=%v, want a regular file", opened, isDir)
	}
}
