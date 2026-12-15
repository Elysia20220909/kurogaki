package server

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
)

// #98：ランナーを使う構成（RFC 0004）では、ランナーが data/tasks/<id> に、ディスクをほとんど使わない
// 大きな疎なファイルや、同じファイルへのハードリンクを置ける。アーカイブは、詰める内容を見かけの大きさ
// （開いたファイルの fstat）で数えて上限（maxArchivePackBytes）に入れ、超えたらアーカイブ全体を断る。
// 本物の上限（64 GiB）のファイルはテストで作れないので、上限を 1 MiB に下げて同じ道を通す。
const testArchivePackLimit = int64(1 << 20)

func testArchiveSnapshot() *pgdb.TaskArchiveSnapshot {
	return &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
}

// assertNoArchivePackage は、断ったアーカイブが、完成したパッケージも途中のファイル（.partial）も
// 残していないことを確かめる。
func assertNoArchivePackage(t *testing.T, archivePath string) {
	t.Helper()
	for _, path := range []string{archivePath, archivePath + ".partial"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("a refused archive left %s behind: %v", path, err)
		}
	}
}

// assertArchivePackLimitError は、err が、上限 limit を超えたことによる日本語の断り（admit）であって、
// ほかの理由（復元の安全の上限、パスの長さ、読み書きの失敗）ではないことを確かめる。
func assertArchivePackLimitError(t *testing.T, label string, err error, limit int64) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: the archive was not refused", label)
	}
	assertJapaneseError(t, label, err.Error())
	if want := fmt.Sprintf("上限（%g GiB）", float64(limit)/(1<<30)); !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: the error is not the size-limit refusal (want it to name %q): %v", label, want, err)
	}
}

// 作業用フォルダーの疎なファイル。中身を書かずに大きさだけを伸ばす（Linux では、ディスクを使わない）。
// 上限を超えたら、アーカイブ全体を断り、移したファイルは元に戻せる（archiveTask と同じ流れ）。
func TestTaskArchiveRefusesSparseFileOverLimit(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	workspace := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(workspace, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	sparse := filepath.Join(workspace, "sparse.bin")
	file, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	truncateErr := file.Truncate(testArchivePackLimit + 1)
	if err := errors.Join(truncateErr, file.Close()); err != nil {
		t.Fatal(err)
	}

	stage, err := stageTaskArchiveFiles(dataDir, 7, taskID, 73)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(dataDir, 7, taskID)
	_, _, _, err = writeTaskArchivePackageWithin(archivePath, stage.payload, testArchiveSnapshot(), testArchivePackLimit)
	if err == nil {
		t.Fatal("a sparse file over the limit was packed; it must fail the whole archive")
	}
	assertArchivePackLimitError(t, "archive_pack_limit", err, testArchivePackLimit)
	assertNoArchivePackage(t, archivePath)

	if err := stage.rollback(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(sparse); err != nil || info.Size() != testArchivePackLimit+1 {
		t.Fatalf("the workspace file was not put back after the refused archive: %v", err)
	}
}

// 同じファイルへのハードリンク。名前ごとに中身を詰めるので、名前ごとに大きさを数える。
// 二つの名前を合わせて上限を超えたら断り、合わせても収まるなら詰める。
func TestTaskArchiveCountsEveryHardLinkName(t *testing.T) {
	pack := func(t *testing.T, size int64) error {
		t.Helper()
		dir := t.TempDir()
		payload := filepath.Join(dir, "payload")
		if err := os.MkdirAll(payload, archiveDirMode); err != nil {
			t.Fatal(err)
		}
		first := filepath.Join(payload, "a.bin")
		if err := os.WriteFile(first, make([]byte, size), archiveFileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(first, filepath.Join(payload, "b.bin")); err != nil {
			t.Skipf("hard links unsupported on this platform: %v", err)
		}
		archivePath := filepath.Join(dir, "archive.tar.zst")
		_, _, _, err := writeTaskArchivePackageWithin(archivePath, payload, testArchiveSnapshot(), testArchivePackLimit)
		if err != nil {
			assertNoArchivePackage(t, archivePath)
		}
		return err
	}

	if err := pack(t, testArchivePackLimit/2+1); err == nil {
		t.Fatal("two names of one file were packed past the limit; a hard link must count again")
	} else {
		assertArchivePackLimitError(t, "archive_pack_limit_hard_link", err, testArchivePackLimit)
	}
	if err := pack(t, testArchivePackLimit/4); err != nil {
		t.Fatalf("two names well under the limit were refused: %v", err)
	}
}

// 本番の入口（writeTaskArchivePackage）は、64 GiB の上限（maxArchivePackBytes）を渡す。上限を 1 バイト
// 超える疎なファイルを断ることで、渡す値が復元の上限（maxArchiveBytes）などにずれていないことを確かめる。
// NTFS などでは、大きさを伸ばすとディスクを実際に確保するので、Linux でだけ動かす。Linux でも、ファイル
// システムが 64 GiB の疎なファイルを作れなければ skip する（-v なしの go test では、skip は出力に出ない）。
func TestWriteTaskArchivePackageUsesPackLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a sparse 64 GiB file, which only Linux file systems (ext4, tmpfs) make without using the disk")
	}
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(payload, "sparse.bin"))
	if err != nil {
		t.Fatal(err)
	}
	truncateErr := file.Truncate(maxArchivePackBytes + 1)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if truncateErr != nil {
		t.Skipf("this file system cannot make a sparse file of %d bytes: %v", maxArchivePackBytes+1, truncateErr)
	}

	archivePath := filepath.Join(dir, "archive.tar.zst")
	_, _, _, err = writeTaskArchivePackage(archivePath, payload, testArchiveSnapshot())
	if err == nil {
		t.Fatal("a file one byte past 64 GiB was packed; production must pass maxArchivePackBytes")
	}
	assertArchivePackLimitError(t, "archive_pack_limit_production", err, maxArchivePackBytes)
	assertNoArchivePackage(t, archivePath)
}

// newBytePacker は、詰めた量が size まで進んだ、本番の上限（maxArchivePackBytes）の packer を返す。
func newBytePacker(size int64) *archivePacker {
	return &archivePacker{tw: tar.NewWriter(&bytes.Buffer{}), maxName: 4096, maxBytes: maxArchivePackBytes, size: size}
}

// 上限ちょうどまでは詰め、1 バイトでも超えたら断る。
func TestArchivePackerByteLimit(t *testing.T) {
	if err := newBytePacker(maxArchivePackBytes-10).admit("files/tasks/1/fits", 10); err != nil {
		t.Errorf("a file that fills the limit exactly was refused: %v", err)
	}
	err := newBytePacker(maxArchivePackBytes-10).admit("files/tasks/1/big", 11)
	assertArchivePackLimitError(t, "archive_pack_limit_one_byte_over", err, maxArchivePackBytes)
}

// 合計に足すと int64 があふれる大きさ（XFS などでは、8 EiB 近い疎なファイルを作れる）でも、あふれて
// 上限の確認をすり抜けない。
func TestArchivePackerByteLimitSurvivesOverflow(t *testing.T) {
	err := newBytePacker(1).admit("files/tasks/1/huge", math.MaxInt64)
	assertArchivePackLimitError(t, "archive_pack_limit_overflow", err, maxArchivePackBytes)
}

// 負の大きさは断る。fstat が負を返すことは普通ないが、残りとの比較（size > limit-p.size）では
// 負の大きさが必ず収まってしまい、上限の確認では止まらない。
func TestArchivePackerRefusesNegativeSize(t *testing.T) {
	if err := newBytePacker(0).admit("files/tasks/1/negative", -1); err == nil {
		t.Fatal("an entry with a negative size was admitted")
	}
}

// 詰める側の上限は、復元が受け付ける大きさ（maxArchiveBytes）を超えない。超えると、詰めたあとで元を
// 消してから、戻せないパッケージだけが残る。
func TestArchivePackLimitFitsRestore(t *testing.T) {
	if maxArchivePackBytes <= 0 || maxArchivePackBytes > maxArchiveBytes {
		t.Errorf("maxArchivePackBytes = %d; want 0 < it <= maxArchiveBytes (%d)", maxArchivePackBytes, maxArchiveBytes)
	}
}
