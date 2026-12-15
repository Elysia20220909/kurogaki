package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/klauspost/compress/zstd"
)

func TestTaskArchivePackageFilesRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "42"
	explorationID := int64(73)
	taskFile := filepath.Join(dataDir, "tasks", taskID, "uploads", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl")
	unrelatedTranscript := filepath.Join(dataDir, "transcripts", "exp74-worker-1.jsonl")
	// ランナーを使う構成で、大きい道具の出力を書き出した先（RFC 0004）。タスクと一緒に移す。
	spillFile := filepath.Join(dataDir, "cmd-output", "tasks", taskID, "i3", "output-1-1.txt")
	for path, body := range map[string]string{
		taskFile:            "task evidence",
		transcriptFile:      "transcript",
		unrelatedTranscript: "leave me hot",
		spillFile:           "large output",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskFile); !os.IsNotExist(err) {
		t.Fatalf("task file still hot after staging: %v", err)
	}
	if _, err := os.Stat(transcriptFile); !os.IsNotExist(err) {
		t.Fatalf("task transcript still hot after staging: %v", err)
	}
	if _, err := os.Stat(spillFile); !os.IsNotExist(err) {
		t.Fatalf("task tool output still hot after staging: %v", err)
	}
	if _, err := os.Stat(unrelatedTranscript); err != nil {
		t.Fatalf("unrelated transcript was staged: %v", err)
	}

	archivePath := taskArchivePath(dataDir, 1, taskID)
	streamPath := filepath.Join(stage.payload, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))
	if err := os.MkdirAll(filepath.Dir(streamPath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	streamBody := []byte("{\"id\":1,\"raw_request\":\"large\"}\n")
	if err := os.WriteFile(streamPath, streamBody, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	snapshot := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: explorationID,
		StreamedTables: map[string]string{"llm_records": pgdb.TaskArchiveLLMRecordsPath},
	}
	original, compressed, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if original == 0 || compressed == 0 || checksum == "" {
		t.Fatalf("invalid package metrics original=%d compressed=%d checksum=%q", original, compressed, checksum)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, filepath.FromSlash(pgdb.TaskArchiveLLMRecordsPath))); err != nil || !bytes.Equal(got, streamBody) {
		t.Fatalf("streamed LLM archive payload=%q err=%v", got, err)
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.commit(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{taskFile: "task evidence", transcriptFile: "transcript", spillFile: "large output"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, err, want)
		}
	}
	if err := extractTaskArchivePackage(archivePath, "deadbeef", filepath.Join(dataDir, "bad-checksum")); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

func TestTaskArchivePackageSkipsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(dataDir, "payload")
	if err := os.MkdirAll(payload, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(payload, "keep.txt")
	if err := os.WriteFile(regular, []byte("keep me"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	// 工作目录里出现的符号链接应被跳过，而不是让整个归档失败。
	if err := os.Symlink(regular, filepath.Join(payload, "link.txt")); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	archivePath := filepath.Join(dataDir, "archive.tar.zst")
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, payload, snapshot)
	if err != nil {
		t.Fatalf("archive should skip symlink, not fail: %v", err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(extracted, "keep.txt")); err != nil || string(got) != "keep me" {
		t.Fatalf("regular file not archived: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(extracted, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink should have been skipped, but link.txt exists: %v", err)
	}
}

func TestTaskArchiveStageJournalRollsBackInterruptedMoves(t *testing.T) {
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	for _, path := range []string{taskFile, transcriptFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 9, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(stage.root, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveStageJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Moves) != 2 {
		t.Fatalf("journal moves=%d, want 2", len(journal.Moves))
	}
	recovered := &taskArchiveFileStage{root: stage.root, payload: stage.payload, journal: journal}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{taskFile, transcriptFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("interrupted archive did not restore %s: %v", path, err)
		}
	}
}

func TestTaskArchiveRestoreJournalRollsBackInterruptedInstall(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := installTaskArchiveFiles(dataDir, extracted, "42", 11)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	if _, err := os.Stat(destination); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(extracted, "restore-journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var journal archiveRestoreJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if journal.ArchiveID != 11 || len(journal.Moves) != 1 {
		t.Fatalf("unexpected restore journal: %+v", journal)
	}
	recovered := &taskArchiveRestoreFiles{extracted: extracted, moves: journal.Moves}
	if err := recovered.rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("hot destination remains after restore rollback: %v", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("restore source=%q err=%v", got, err)
	}
}

func TestTaskArchiveDeletePackageCanResumeFromStagedPath(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	got, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err != nil || !moved || got != staged {
		t.Fatalf("resume staged package path=%q moved=%v err=%v", got, moved, err)
	}
}

func TestTaskArchivePackageRejectsTraversal(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "malicious.tar.zst")
	if err := os.WriteFile(path, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := extractTaskArchivePackage(path, "", root); err == nil {
		t.Fatal("path traversal archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal wrote outside destination: %v", err)
	}
}

// writeRestoreFile writes one file of an extracted package, or of the data directory, for the restore tests.
func writeRestoreFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The runner shares data/tasks across tasks (docker-compose.runner.yml), so a command can create an
// archived task's workspace before the task is restored (#99). The restore moves it aside and goes on.
func TestTaskArchiveRestoreMovesAsideOccupiedWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "11-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	writeRestoreFile(t, source, "evidence")
	writeRestoreFile(t, filepath.Join(dataDir, "tasks", "42", "planted.txt"), "planted")

	installed, err := installTaskArchiveFiles(dataDir, extracted, "42", 11)
	if err != nil {
		t.Fatalf("restore with an occupied workspace: %v", err)
	}
	workspace := filepath.Join(dataDir, "tasks", "42")
	if got, err := os.ReadFile(filepath.Join(workspace, "evidence.txt")); err != nil || string(got) != "evidence" {
		t.Fatalf("restored evidence=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(workspace, "planted.txt")); !os.IsNotExist(err) {
		t.Fatalf("planted file stayed in the restored workspace: %v", err)
	}
	displaced := installed.displaced
	relative, err := filepath.Rel(taskArchiveDisplacedRoot(dataDir), displaced)
	if displaced == "" || err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatalf("displaced=%q is not under %s (rel=%q err=%v)", displaced, taskArchiveDisplacedRoot(dataDir), relative, err)
	}
	if got, err := os.ReadFile(filepath.Join(displaced, "planted.txt")); err != nil || string(got) != "planted" {
		t.Fatalf("moved-aside file=%q err=%v", got, err)
	}

	// A failed restore puts the task's files back, but not what was moved aside: putting it back
	// would block the next attempt again.
	if err := installed.rollback(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "evidence" {
		t.Fatalf("rolled-back source=%q err=%v", got, err)
	}
	if _, err := os.Lstat(workspace); !os.IsNotExist(err) {
		t.Fatalf("workspace after rollback: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(displaced, "planted.txt")); err != nil || string(got) != "planted" {
		t.Fatalf("moved-aside file after rollback=%q err=%v", got, err)
	}
}

// A symbolic link in the workspace's place is moved aside as a link. Where it points is left alone.
func TestTaskArchiveRestoreMovesAsideWorkspaceLink(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "12-test")
	writeRestoreFile(t, filepath.Join(extracted, "files", "tasks", "42", "evidence.txt"), "evidence")
	outside := filepath.Join(t.TempDir(), "outside")
	writeRestoreFile(t, filepath.Join(outside, "secret.txt"), "secret")
	workspace := filepath.Join(dataDir, "tasks", "42")
	if err := os.MkdirAll(filepath.Dir(workspace), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, workspace); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}

	installed, err := installTaskArchiveFiles(dataDir, extracted, "42", 12)
	if err != nil {
		t.Fatalf("restore with a linked workspace: %v", err)
	}
	if info, err := os.Lstat(workspace); err != nil || !info.IsDir() {
		t.Fatalf("restored workspace is not a plain folder: info=%v err=%v", info, err)
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 1 || entries[0].Name() != "secret.txt" {
		t.Fatalf("link target changed: entries=%v err=%v", entries, err)
	}
	if target, err := os.Readlink(installed.displaced); err != nil || target != outside {
		t.Fatalf("moved-aside link points to %q (err=%v), want %q", target, err, outside)
	}
}

// Only the workspace is the runner's to write. Any other destination that exists still stops the restore,
// before anything is moved aside.
func TestTaskArchiveRestoreRefusesExistingTranscript(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", "13-test")
	source := filepath.Join(extracted, "files", "tasks", "42", "evidence.txt")
	writeRestoreFile(t, source, "evidence")
	writeRestoreFile(t, filepath.Join(extracted, "files", "transcripts", "exp73-worker-1.jsonl"), "packed")
	writeRestoreFile(t, filepath.Join(dataDir, "transcripts", "exp73-worker-1.jsonl"), "hot")
	planted := filepath.Join(dataDir, "tasks", "42", "planted.txt")
	writeRestoreFile(t, planted, "planted")

	_, err := installTaskArchiveFiles(dataDir, extracted, "42", 13)
	if err == nil || !strings.Contains(err.Error(), "restore destination already exists") {
		t.Fatalf("restore over an existing transcript: err=%v", err)
	}
	if got, err := os.ReadFile(planted); err != nil || string(got) != "planted" {
		t.Fatalf("workspace was moved aside before the refusal: %q err=%v", got, err)
	}
	if _, err := os.Lstat(taskArchiveDisplacedRoot(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("moved-aside folder exists after the refusal: %v", err)
	}
	if _, err := os.Stat(source); err != nil {
		t.Fatalf("package file moved after the refusal: %v", err)
	}
}

// Regression (#254): if the runner recreates tasks/<id> while archiving is staged,
// rollback must displace the recreated directory and restore the real staged workspace
// instead of failing and halting archive startup recovery.
func TestTaskArchiveStagingRollbackWithRecreatedWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	origFile := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
	writeRestoreFile(t, origFile, "real-task-evidence")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp73-worker.jsonl")
	writeRestoreFile(t, transcriptFile, "transcript-data")

	stage, err := stageTaskArchiveFiles(dataDir, 15, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate runner recreating tasks/42 with new content after staging moved the real workspace out.
	writeRestoreFile(t, filepath.Join(dataDir, "tasks", "42", "recreated.txt"), "runner-artifact")

	if err := stage.rollback(); err != nil {
		t.Fatalf("staging rollback blocked by recreated workspace: %v", err)
	}
	if got, err := os.ReadFile(origFile); err != nil || string(got) != "real-task-evidence" {
		t.Fatalf("real workspace file not restored: got=%q err=%v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dataDir, "tasks", "42", "recreated.txt")); !os.IsNotExist(err) {
		t.Fatalf("recreated runner file remained in restored workspace: %v", err)
	}
	if got, err := os.ReadFile(transcriptFile); err != nil || string(got) != "transcript-data" {
		t.Fatalf("transcript not restored: got=%q err=%v", got, err)
	}
	// Displaced runner content must be preserved under .displaced.
	displacedEntries, err := os.ReadDir(taskArchiveDisplacedRoot(dataDir))
	if err != nil || len(displacedEntries) != 1 {
		t.Fatalf("expected 1 displaced entry, got entries=%v err=%v", displacedEntries, err)
	}
	displacedFile := filepath.Join(taskArchiveDisplacedRoot(dataDir), displacedEntries[0].Name(), "tasks", "42", "recreated.txt")
	if got, err := os.ReadFile(displacedFile); err != nil || string(got) != "runner-artifact" {
		t.Fatalf("displaced runner file missing: got=%q err=%v", got, err)
	}

	// Non-workspace collisions (transcripts) must still fail conservatively.
	stage2, err := stageTaskArchiveFiles(dataDir, 16, "42", 73)
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreFile(t, transcriptFile, "conflicting-transcript")
	if err := stage2.rollback(); err == nil || !strings.Contains(err.Error(), "archive rollback destination exists") {
		t.Fatalf("expected refusal for existing transcript during rollback, got %v", err)
	}
}

// Regression (#254): if restore crashed after writing restore-journal.json and before moving
// the workspace, and the runner recreated tasks/<id>, restore rollback must displace the
// recreated workspace instead of failing startup recovery.
func TestTaskArchiveRestoreRollbackWithRecreatedWorkspace(t *testing.T) {
	dataDir := t.TempDir()
	extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "17-test")
	srcWorkspace := filepath.Join(extracted, "files", "tasks", "42")
	srcFile := filepath.Join(srcWorkspace, "evidence.txt")
	writeRestoreFile(t, srcFile, "archived-evidence")
	dstWorkspace := filepath.Join(dataDir, "tasks", "42")
	writeRestoreFile(t, filepath.Join(dstWorkspace, "recreated.txt"), "runner-artifact")

	stage := &taskArchiveRestoreFiles{
		dataDir:   dataDir,
		archiveID: 17,
		taskID:    "42",
		extracted: extracted,
		moves: []restoredArchivePath{
			{Source: srcWorkspace, Destination: dstWorkspace},
		},
	}
	if err := stage.rollback(); err != nil {
		t.Fatalf("restore rollback blocked by recreated workspace: %v", err)
	}
	if _, err := os.Lstat(dstWorkspace); !os.IsNotExist(err) {
		t.Fatalf("recreated workspace was not cleared: %v", err)
	}
	if got, err := os.ReadFile(srcFile); err != nil || string(got) != "archived-evidence" {
		t.Fatalf("extracted source lost: got=%q err=%v", got, err)
	}
	displacedEntries, err := os.ReadDir(taskArchiveDisplacedRoot(dataDir))
	if err != nil || len(displacedEntries) != 1 {
		t.Fatalf("expected 1 displaced entry, got entries=%v err=%v", displacedEntries, err)
	}

	// Non-workspace collisions (transcript existing at both source and destination) must still fail.
	srcTranscript := filepath.Join(extracted, "files", "transcripts", "exp73.jsonl")
	dstTranscript := filepath.Join(dataDir, "transcripts", "exp73.jsonl")
	writeRestoreFile(t, srcTranscript, "archived")
	writeRestoreFile(t, dstTranscript, "hot")
	stage2 := &taskArchiveRestoreFiles{
		dataDir:   dataDir,
		archiveID: 18,
		taskID:    "42",
		extracted: extracted,
		moves:     []restoredArchivePath{{Source: srcTranscript, Destination: dstTranscript}},
	}
	if err := stage2.rollback(); err == nil || !strings.Contains(err.Error(), "restore rollback source exists") {
		t.Fatalf("expected refusal for non-workspace restore collision, got %v", err)
	}
}

// Regression (#254): writeArchiveJournal must atomically replace via temp+rename, and a 0-byte
// journal left before any rename must not block startup recovery.
func TestWriteArchiveJournalAtomicAndEmptyRecovery(t *testing.T) {
	dataDir := t.TempDir()
	journalPath := filepath.Join(dataDir, "journal.json")
	if err := writeArchiveJournal(journalPath, archiveStageJournal{ArchiveID: 1, TaskID: "42"}); err != nil {
		t.Fatal(err)
	}
	if err := writeArchiveJournal(journalPath, archiveStageJournal{ArchiveID: 2, TaskID: "43"}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "journal.json" {
		t.Fatalf("unexpected leftover temp files after writeArchiveJournal: %v", entries)
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	var got archiveStageJournal
	if err := json.Unmarshal(raw, &got); err != nil || got.ArchiveID != 2 || got.TaskID != "43" {
		t.Fatalf("unexpected journal content: %+v err=%v", got, err)
	}

	// Empty staging journal with empty payload/files must be discarded cleanly by recovery.
	stagingRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "99")
	if err := os.MkdirAll(filepath.Join(stagingRoot, "payload", "files"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagingRoot, "journal.json"), nil, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := recoverTaskArchiveStages(dataDir, nil); err != nil {
		t.Fatalf("empty staging journal blocked recovery: %v", err)
	}
	if _, err := os.Stat(stagingRoot); !os.IsNotExist(err) {
		t.Fatalf("empty staging directory was not cleaned up: %v", err)
	}

	// Empty staging journal WITH real staged files must NOT be silently discarded.
	if err := os.MkdirAll(filepath.Join(stagingRoot, "payload", "files", "tasks", "42"), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagingRoot, "payload", "files", "tasks", "42", "keep.txt"), []byte("keep"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagingRoot, "journal.json"), nil, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := recoverTaskArchiveStages(dataDir, nil); err == nil {
		t.Fatal("empty staging journal with real staged files should fail recovery instead of deleting files")
	}
	_ = os.RemoveAll(stagingRoot)

	// Empty restore journal must be discarded cleanly by recovery.
	restoreRoot := filepath.Join(taskArchiveRoot(dataDir), ".restore", "99-empty")
	if err := os.MkdirAll(restoreRoot, archiveDirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreRoot, "restore-journal.json"), nil, archiveFileMode); err != nil {
		t.Fatal(err)
	}
	if err := recoverTaskArchiveRestoreStages(dataDir, nil); err != nil {
		t.Fatalf("empty restore journal blocked recovery: %v", err)
	}
	if _, err := os.Stat(restoreRoot); !os.IsNotExist(err) {
		t.Fatalf("empty restore directory was not cleaned up: %v", err)
	}
}

// Regression (#254): header.Size == math.MaxInt64 after a prior entry (total > 0) must not
// wrap int64 addition past the extraction ceiling.
func TestTaskArchiveExtractRejectsSizeOverflow(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	first := []byte("hello")
	if err := tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: int64(len(first)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(first); err != nil {
		t.Fatal(err)
	}
	// Write only the PAX/tar header for a huge entry claiming math.MaxInt64 bytes, then close zstd.
	if err := tw.WriteHeader(&tar.Header{Name: "huge.bin", Mode: 0o600, Size: math.MaxInt64, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "overflow.tar.zst")
	if err := os.WriteFile(archivePath, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	err = extractTaskArchivePackage(archivePath, "", filepath.Join(t.TempDir(), "out"))
	if err == nil || !strings.Contains(err.Error(), "exceeds extraction safety limits") {
		t.Fatalf("expected size safety limit error, got %v", err)
	}
}

// Regression (#254): archive extraction must reject Windows reserved device names and
// non-local/backslash paths on every OS.
func TestTaskArchiveExtractRejectsWindowsReservedNames(t *testing.T) {
	hostile := []string{
		"NUL",
		"nul.txt",
		"sub/CON",
		"sub/PRN.log",
		"AUX",
		"COM1",
		"sub/com9.txt",
		"LPT1",
		"lpt9.dat",
		`a\b.txt`,
		"C:evil.txt",
	}
	for _, name := range hostile {
		t.Run(name, func(t *testing.T) {
			var compressed bytes.Buffer
			encoder, err := zstd.NewWriter(&compressed)
			if err != nil {
				t.Fatal(err)
			}
			tw := tar.NewWriter(encoder)
			body := []byte("payload")
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := encoder.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "hostile.tar.zst")
			if err := os.WriteFile(archivePath, compressed.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			err = extractTaskArchivePackage(archivePath, "", filepath.Join(t.TempDir(), "out"))
			if err == nil || !strings.Contains(err.Error(), "unsafe task archive path") {
				t.Fatalf("hostile entry %q was not rejected: err=%v", name, err)
			}
		})
	}
}
