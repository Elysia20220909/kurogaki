package server

import (
	"archive/tar"
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0004：アーカイブを作るあいだも、移した作業用フォルダーの中にランナーのプロセスが
// 残りうる。そのプロセスは、一覧に載ったあとの項目を、リンクや名前付きパイプに差し替えられる。
// サーバーは、それをたどって外のファイルを詰めても、パイプで止まってもいけない。
// 差し替えたあとの状態での開き方は task_archive_walk_unix_test.go で確かめる。

// 作業用フォルダーの名前付きパイプ。開くと、書き手が現れるまで止まる。
func TestTaskArchivePackageSkipsPipe(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(filepath.Join(payload, "sub"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "keep.txt"), []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(filepath.Join(payload, "pipe")); err != nil {
		t.Skipf("named pipes unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	type result struct {
		checksum string
		err      error
	}
	done := make(chan result, 1)
	go func() {
		_, _, checksum, err := writeTaskArchivePackage(archivePath, payload, snapshot)
		done <- result{checksum, err}
	}()
	var got result
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("packaging stalled on a named pipe")
	}
	if got.err != nil {
		t.Fatalf("archive should skip the pipe, not fail: %v", got.err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, got.checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(extracted, "keep.txt")); err != nil || string(b) != "keep me" {
		t.Fatalf("regular file not archived: got=%q err=%v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(extracted, "sub")); err != nil || !fi.IsDir() {
		t.Fatalf("directory not archived: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "pipe")); !os.IsNotExist(err) {
		t.Fatalf("the pipe should have been skipped: %v", err)
	}
}

// 復元が断る項目（数と大きさの上限）と、復元のフォルダーにつなぐと PATH_MAX を超えるパスは、
// 詰める側でも断る。詰めたあとで元を消すので、戻せないアーカイブだけが残ってしまう。
func TestArchivePackerRefusesWhatRestoreCannotExtract(t *testing.T) {
	archivePath := filepath.FromSlash("/app/data/archives/tasks/task-42-7.tar.zst")
	limit := archiveNameLimit(archivePath)
	restoreDir := filepath.Join(filepath.Dir(archivePath), ".restore", "9223372036854775807-4294967295")
	if got := len(restoreDir) + 1 + limit; got != 4095 {
		t.Errorf("restore dir + name at the limit = %d bytes, want 4095 (PATH_MAX without NUL)", got)
	}
	// maxBytes is unbounded here, so that the byte case below meets restore's ceiling
	// (maxArchiveBytes) and not the pack limit (#98), which TestArchivePackerByteLimit covers.
	newPacker := func() *archivePacker {
		return &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: limit, maxBytes: math.MaxInt64}
	}

	if err := newPacker().admit(strings.Repeat("a", limit), 0); err != nil {
		t.Errorf("a path at the limit was refused: %v", err)
	}
	if err := newPacker().admit(strings.Repeat("a", limit+1), 0); err == nil {
		t.Error("a path too long to restore was admitted")
	}
	p := newPacker()
	p.entries = maxArchiveFiles
	if err := p.admit("files/tasks/1/b.txt", 0); err == nil {
		t.Errorf("entry %d was admitted; restore refuses more than %d", maxArchiveFiles+1, maxArchiveFiles)
	}
	p = newPacker()
	p.size = maxArchiveBytes - 10
	if err := p.admit("files/tasks/1/big", 11); err == nil {
		t.Error("bytes beyond restore's ceiling were admitted")
	}
}

// 飛ばす項目も、一覧で見た数に入れる。ランナーは、飛ばされるだけの項目でフォルダーを埋めたり、
// 同じフォルダーを何度も名前を変えて差し込んだりして、詰める処理を止めずに回し続けられるため。
func TestArchivePackerBoundsTheWalk(t *testing.T) {
	p := &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), listed: maxArchiveFiles}
	if err := p.list(); err == nil {
		t.Errorf("entry %d was listed; the walk must stop at %d", maxArchiveFiles+1, maxArchiveFiles)
	}
	for i := 0; i < 12; i++ {
		p.skip("x")
	}
	if p.skippedCount != 12 || len(p.skipped) != 10 {
		t.Errorf("skipped = %d names kept of %d; want 10 of 12 (one log line, bounded)", len(p.skipped), p.skippedCount)
	}
}
