package server

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/klauspost/compress/zstd"
)

const (
	archiveDirMode  = 0o700
	archiveFileMode = 0o600
	maxArchiveFiles = 1_000_000
	maxArchiveBytes = int64(1 << 47) // 128 TiB safety ceiling for corrupt headers.
)

// maxArchivePackBytes is the most a new package may carry (#98). It counts the bytes packed: each
// regular file at the size its fstat gives, so a sparse file counts at its apparent size and each
// name of a hard-linked file counts again. In the runner setup (RFC 0004) the runner can write such
// files into the workspace almost without using the disk; packing them past this would take hours,
// and restoring them would write them out for real. The limit covers the whole payload, not only
// the workspace: transcripts, command output, the traffic export, evidence snapshots, the LLM
// records and the manifest all count. Going over it fails the whole archive; the task stays
// unarchived and its moved files are put back. Restore keeps the far larger maxArchiveBytes, so
// packages made before this limit still restore. 64 GiB is a target, not a measurement: far above
// a typical task's payload, and a bound on how long packing and restoring can take.
const maxArchivePackBytes = int64(64 << 30) // 64 GiB

// errArchiveStagedAndOriginalCoexist は、アーカイブパッケージを削除しようと一時ファイルへ移す過程で
// 元のファイルと削除用一時ファイル（.deleting-N）が同時に存在する矛盾状態をユーザーに知らせる。
//
// 呼び出しグラフの判定（ユーザー露出専用）: stageTaskArchivePackageDelete（下の 506 行）→
// deleteTaskArchive（task_archives.go:400）→ バックグラウンドのアーカイブワーカー runOneTaskArchiveJob
// （task_archives.go:102）→ FailTaskArchiveJob が task_archives.error カラムに保存
// （db/task_archives.go:435）→ API が TaskArchive.Error（"error" JSON）で露出 →
// tasks/page.tsx の TaskArchivesPanel が {archive.error} で画面に直接表示する。
// actool・planner のフィードバック経路は 0（頭脳への入力ではない）なので日本語化する。同じ伝播経路の兄弟エラー
// （archiveTask の task_archives.go:120・132・173、validateArchivePath の 421・433）もすでに日本語である。
var errArchiveStagedAndOriginalCoexist = locale.T("アーカイブパッケージの元のファイルと削除用の一時ファイルが同時に存在します")

type archiveFileMove struct {
	Source   string `json:"source"`
	Relative string `json:"relative"`
}

type archiveStageJournal struct {
	ArchiveID int64             `json:"archive_id"`
	TaskID    string            `json:"task_id"`
	Moves     []archiveFileMove `json:"moves"`
}

type archiveRestoreJournal struct {
	ArchiveID int64                 `json:"archive_id"`
	TaskID    int64                 `json:"task_id"`
	Moves     []restoredArchivePath `json:"moves"`
}

type taskArchiveFileStage struct {
	dataDir string
	root    string
	payload string
	journal archiveStageJournal
	done    bool
}

type restoredArchivePath struct {
	Source      string
	Destination string
}

type taskArchiveRestoreFiles struct {
	dataDir   string
	archiveID int64
	taskID    string
	extracted string
	moves     []restoredArchivePath
	// displaced is where whatever sat in the task's workspace was moved aside to, or empty.
	displaced string
	done      bool
}

func writeArchiveJournal(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(archiveFileMode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func dirHasNonDirEntries(dir string) (bool, error) {
	found := false
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found, err
}

func taskArchiveRoot(dataDir string) string {
	return filepath.Join(dataDir, "archives", "tasks")
}

// taskArchiveDisplacedRoot keeps what sat in an archived task's workspace when the task was restored.
func taskArchiveDisplacedRoot(dataDir string) string {
	return filepath.Join(taskArchiveRoot(dataDir), ".displaced")
}

func taskArchivePath(dataDir string, archiveID int64, taskID string) string {
	return filepath.Join(taskArchiveRoot(dataDir), fmt.Sprintf("task-%s-%d.tar.zst", taskID, archiveID))
}

// taskArchiveDirs are the task's folders an archive carries, and where each sits in the package:
// the workspace and, in the runner setup, the spilled tool output kept outside it (agent.CmdOutDir).
// Packages made before the second existed simply lack it.
func taskArchiveDirs(dataDir, taskID string) []archiveFileMove {
	return []archiveFileMove{
		{Source: filepath.Join(dataDir, "tasks", taskID), Relative: filepath.Join("files", "tasks", taskID)},
		{Source: filepath.Join(agent.CmdOutputRoot(dataDir), "tasks", taskID), Relative: filepath.Join("files", "cmd-output", "tasks", taskID)},
	}
}

func stageTaskArchiveFiles(dataDir string, archiveID int64, taskID string, explorationID int64) (*taskArchiveFileStage, error) {
	root := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archiveID, 10))
	stage := &taskArchiveFileStage{dataDir: dataDir, root: root, payload: filepath.Join(root, "payload")}
	journalPath := filepath.Join(root, "journal.json")
	if raw, err := os.ReadFile(journalPath); err == nil {
		if len(bytes.TrimSpace(raw)) == 0 {
			hasFiles, checkErr := dirHasNonDirEntries(stage.payload)
			if checkErr != nil {
				return nil, checkErr
			}
			if !hasFiles {
				if err := os.RemoveAll(root); err != nil {
					return nil, err
				}
			} else {
				return nil, fmt.Errorf("read task archive staging journal: unexpected empty journal with staged files")
			}
		} else {
			if err := json.Unmarshal(raw, &stage.journal); err != nil {
				return nil, fmt.Errorf("read task archive staging journal: %w", err)
			}
			// The journal is written before the first rename, so its presence does not mean
			// the payload is complete: a previous round may have failed mid-loop with a
			// rollback that itself errored, which leaves the root in place. Replay the moves
			// rather than packaging a payload that is missing transcripts or workspace files.
			if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
				return nil, err
			}
			if err := stage.applyMoves(); err != nil {
				_ = stage.rollback()
				return nil, err
			}
			return stage, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
		return nil, err
	}
	stage.journal = archiveStageJournal{ArchiveID: archiveID, TaskID: taskID}
	targets := []archiveFileMove{}
	for _, move := range taskArchiveDirs(dataDir, taskID) {
		if _, err := os.Lstat(move.Source); err == nil {
			targets = append(targets, move)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, archiveFileMove{
			Source: filepath.Join(transcriptDir, name), Relative: filepath.Join("files", "transcripts", name),
		})
	}
	// Persist the complete plan before the first rename. Recovery can therefore
	// roll back any prefix of the moves after an abrupt process termination.
	stage.journal.Moves = targets
	if err := writeArchiveJournal(journalPath, stage.journal); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	if err := stage.applyMoves(); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	return stage, nil
}

// applyMoves performs the renames recorded in the journal. Entries already sitting
// in the payload are skipped, so an interrupted staging round can be resumed in
// place without moving anything twice.
func (s *taskArchiveFileStage) applyMoves() error {
	for _, move := range s.journal.Moves {
		destination := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(destination); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Lstat(move.Source); err != nil {
			if os.IsNotExist(err) {
				// Neither side exists: the path was removed outside the archive flow
				// after the journal was written. Nothing can be staged for it.
				continue
			}
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destination), archiveDirMode); err != nil {
			return err
		}
		if err := os.Rename(move.Source, destination); err != nil {
			return fmt.Errorf("stage task archive path %s: %w", move.Source, err)
		}
	}
	return nil
}

func (s *taskArchiveFileStage) resolvedDataDir() string {
	if s.dataDir != "" {
		return s.dataDir
	}
	if filepath.Base(filepath.Dir(s.root)) == ".staging" {
		tasksRoot := filepath.Dir(filepath.Dir(s.root))
		archivesRoot := filepath.Dir(tasksRoot)
		if filepath.Base(tasksRoot) == "tasks" && filepath.Base(archivesRoot) == "archives" {
			return filepath.Dir(archivesRoot)
		}
	}
	return ""
}

func (s *taskArchiveFileStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	dataDir := s.resolvedDataDir()
	workspace := ""
	if dataDir != "" && s.journal.TaskID != "" {
		workspace = filepath.Clean(taskArchiveDirs(dataDir, s.journal.TaskID)[0].Source)
	}
	var errs []error
	for i := len(s.journal.Moves) - 1; i >= 0; i-- {
		move := s.journal.Moves[i]
		staged := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(staged); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			if workspace != "" && filepath.Clean(move.Source) == workspace {
				displaced, moveErr := moveAsideTaskWorkspace(dataDir, move.Source, s.journal.ArchiveID)
				if moveErr != nil {
					errs = append(errs, moveErr)
					continue
				}
				log.Printf("[task-archive] rollback of task %s moved aside recreated workspace: %s", s.journal.TaskID, displaced)
			} else {
				errs = append(errs, fmt.Errorf("archive rollback destination exists: %s", move.Source))
				continue
			}
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.RemoveAll(s.root); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveFileStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.root)
}

func installTaskArchiveFiles(dataDir, extractedDir, taskID string, archiveID int64) (*taskArchiveRestoreFiles, error) {
	stage := &taskArchiveRestoreFiles{dataDir: dataDir, archiveID: archiveID, taskID: taskID, extracted: extractedDir}
	numericTaskID, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || numericTaskID <= 0 {
		return nil, fmt.Errorf("invalid restore task id %q", taskID)
	}
	sources := []restoredArchivePath{}
	for _, dir := range taskArchiveDirs(dataDir, taskID) {
		packed := filepath.Join(extractedDir, dir.Relative)
		if _, err := os.Lstat(packed); err == nil {
			sources = append(sources, restoredArchivePath{Source: packed, Destination: dir.Source})
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	transcripts := filepath.Join(extractedDir, "files", "transcripts")
	entries, err := os.ReadDir(transcripts)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		sources = append(sources, restoredArchivePath{
			Source: filepath.Join(transcripts, entry.Name()), Destination: filepath.Join(dataDir, "transcripts", entry.Name()),
		})
	}
	// The workspace is the one destination the runner can write; see moveAsideTaskWorkspace.
	workspace := taskArchiveDirs(dataDir, taskID)[0].Source
	workspaceOccupied := false
	for _, move := range sources {
		if _, err := os.Lstat(move.Destination); err == nil {
			if move.Destination == workspace {
				workspaceOccupied = true
				continue
			}
			return nil, fmt.Errorf("restore destination already exists: %s", move.Destination)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if workspaceOccupied {
		displaced, err := moveAsideTaskWorkspace(dataDir, workspace, archiveID)
		if err != nil {
			return nil, err
		}
		log.Printf("[task-archive] restore of task %s moved aside what sat in its workspace: %s", taskID, displaced)
		stage.displaced = displaced
	}
	stage.moves = sources
	journal := archiveRestoreJournal{ArchiveID: archiveID, TaskID: numericTaskID, Moves: sources}
	if err := writeArchiveJournal(filepath.Join(extractedDir, "restore-journal.json"), journal); err != nil {
		return nil, err
	}
	for _, move := range sources {
		if err := os.MkdirAll(filepath.Dir(move.Destination), 0o755); err != nil {
			_ = stage.rollback()
			return nil, err
		}
		if err := os.Rename(move.Source, move.Destination); err != nil {
			_ = stage.rollback()
			return nil, err
		}
	}
	return stage, nil
}

// moveAsideTaskWorkspace clears an archived task's workspace before the task is restored.
// In the runner setup, data/tasks is shared by every task (deploy/compose/runner.yml), so a
// command can create another task's workspace while that task sits in an archive (#99).
// Nothing there belongs to the task, since archiving moved its files out. It is moved, not
// deleted, out of the runner's reach so a person can look at it. A symbolic link is moved as a
// link. If the move fails (another file system, say), the restore stops as it did before.
func moveAsideTaskWorkspace(dataDir, workspace string, archiveID int64) (string, error) {
	displacedRoot := taskArchiveDisplacedRoot(dataDir)
	if err := os.MkdirAll(displacedRoot, archiveDirMode); err != nil {
		return "", err
	}
	root, err := os.MkdirTemp(displacedRoot, fmt.Sprintf("%d-", archiveID))
	if err != nil {
		return "", err
	}
	target := filepath.Join(root, "tasks", filepath.Base(workspace))
	if err := os.MkdirAll(filepath.Dir(target), archiveDirMode); err != nil {
		_ = os.Remove(root)
		return "", err
	}
	if err := os.Rename(workspace, target); err != nil {
		// Only the two folders made just above; never anything that was already there.
		_ = os.Remove(filepath.Dir(target))
		_ = os.Remove(root)
		return "", fmt.Errorf("restore destination already exists and could not be moved aside: %s: %w", workspace, err)
	}
	return target, nil
}

func (s *taskArchiveRestoreFiles) resolvedDataDir() string {
	if s.dataDir != "" {
		return s.dataDir
	}
	if filepath.Base(filepath.Dir(s.extracted)) == ".restore" {
		tasksRoot := filepath.Dir(filepath.Dir(s.extracted))
		archivesRoot := filepath.Dir(tasksRoot)
		if filepath.Base(tasksRoot) == "tasks" && filepath.Base(archivesRoot) == "archives" {
			return filepath.Dir(archivesRoot)
		}
	}
	return ""
}

func (s *taskArchiveRestoreFiles) isWorkspaceMove(dataDir string, move restoredArchivePath) bool {
	if dataDir == "" {
		return false
	}
	if s.taskID != "" {
		return filepath.Clean(move.Destination) == filepath.Clean(taskArchiveDirs(dataDir, s.taskID)[0].Source)
	}
	taskID := filepath.Base(move.Destination)
	if taskID == "" || taskID == "." || taskID == string(filepath.Separator) {
		return false
	}
	return filepath.Clean(move.Destination) == filepath.Clean(taskArchiveDirs(dataDir, taskID)[0].Source) &&
		filepath.Clean(move.Source) == filepath.Clean(filepath.Join(s.extracted, "files", "tasks", taskID))
}

func (s *taskArchiveRestoreFiles) rollback() error {
	if s == nil || s.done {
		return nil
	}
	dataDir := s.resolvedDataDir()
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.Destination); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			if s.isWorkspaceMove(dataDir, move) {
				displaced, moveErr := moveAsideTaskWorkspace(dataDir, move.Destination, s.archiveID)
				if moveErr != nil {
					errs = append(errs, moveErr)
					continue
				}
				log.Printf("[task-archive] restore rollback moved aside recreated workspace: %s", displaced)
				continue
			}
			errs = append(errs, fmt.Errorf("restore rollback source exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), archiveDirMode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(move.Destination, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveRestoreFiles) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.extracted)
}

// recoverTaskArchiveRestoreStages resolves file installs left by an interrupted
// restore. If PostgreSQL committed, installed files are authoritative and only
// the extraction directory is stale. Otherwise all completed renames are moved
// back so the persistent restore job can retry from a clean destination.
func recoverTaskArchiveRestoreStages(dataDir string, pg *pgdb.DB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".restore")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(root, "restore-journal.json"))
		if os.IsNotExist(err) || (err == nil && len(bytes.TrimSpace(raw)) == 0) {
			// Extraction was interrupted before any destination rename.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal archiveRestoreJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		restored, err := pg.IsTaskArchiveRestored(journal.ArchiveID)
		if errors.Is(err, pgdb.ErrTaskArchiveNotFound) && journal.TaskID > 0 {
			task, taskErr := pg.GetTask(journal.TaskID)
			if taskErr != nil {
				errs = append(errs, taskErr)
				continue
			}
			restored = task != nil
			err = nil
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if restored {
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		taskID := ""
		if journal.TaskID > 0 {
			taskID = strconv.FormatInt(journal.TaskID, 10)
		}
		stage := &taskArchiveRestoreFiles{dataDir: dataDir, archiveID: journal.ArchiveID, taskID: taskID, extracted: root, moves: journal.Moves}
		if err := stage.rollback(); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(root); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveStages resolves file renames left by an interrupted archive.
// A committed cold task already has a verified package, so stale staging can be
// discarded; otherwise files are moved back before the persistent job retries.
func recoverTaskArchiveStages(dataDir string, pg *pgdb.DB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := os.ReadFile(filepath.Join(root, "journal.json"))
		if os.IsNotExist(err) {
			// Either staging died between creating the directory tree and writing the
			// journal — no rename had run, so payload holds nothing — or commit/rollback
			// failed part-way through removing the root, in which case payload only holds
			// copies already inside the package. Without a journal there is nothing to
			// roll back, and reporting an error here keeps the archive worker from ever
			// starting, so discard the directory instead.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			hasFiles, checkErr := dirHasNonDirEntries(filepath.Join(root, "payload"))
			if checkErr != nil {
				errs = append(errs, checkErr)
				continue
			}
			if !hasFiles {
				if err := os.RemoveAll(root); err != nil {
					errs = append(errs, err)
				}
				continue
			}
		}
		var journal archiveStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		archive, getErr := pg.GetTaskArchive(journal.ArchiveID)
		if getErr != nil {
			errs = append(errs, getErr)
			continue
		}
		if archive != nil && archive.State == pgdb.ArchiveReady {
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		stage := &taskArchiveFileStage{dataDir: dataDir, root: root, payload: filepath.Join(root, "payload"), journal: journal}
		if err := stage.rollback(); err != nil {
			errs = append(errs, err)
		}
		if archive != nil && archive.ArchivePath != "" {
			_ = os.Remove(archive.ArchivePath)
		}
	}
	return errors.Join(errs...)
}

func recoverTaskArchiveDeletePackages(dataDir string, pg *pgdb.DB) error {
	root := taskArchiveRoot(dataDir)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		marker := strings.LastIndex(name, ".deleting-")
		if marker < 0 {
			continue
		}
		archiveID, err := strconv.ParseInt(name[marker+len(".deleting-"):], 10, 64)
		if err != nil || archiveID <= 0 {
			continue
		}
		staged := filepath.Join(root, name)
		original := filepath.Join(root, name[:marker])
		archive, err := pg.GetTaskArchive(archiveID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if archive == nil {
			if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			continue
		}
		if archive.State == pgdb.DeleteQueued || archive.State == pgdb.Deleting || archive.State == pgdb.DeleteFailed {
			// The idempotent delete worker consumes the staged path directly.
			continue
		}
		if _, err := os.Lstat(original); err == nil {
			errs = append(errs, fmt.Errorf("archive delete recovery destination exists: %s", original))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, original); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stageTaskArchivePackageDelete(archivePath string, archiveID int64) (string, bool, error) {
	staged := archivePath + fmt.Sprintf(".deleting-%d", archiveID)
	if _, err := os.Lstat(staged); err == nil {
		if _, originalErr := os.Lstat(archivePath); originalErr == nil {
			return staged, false, errors.New(errArchiveStagedAndOriginalCoexist)
		} else if !os.IsNotExist(originalErr) {
			return staged, false, originalErr
		}
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	if err := os.Rename(archivePath, staged); err == nil {
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	return staged, false, nil
}

func writeTaskArchivePackage(path, payloadDir string, snapshot *pgdb.TaskArchiveSnapshot) (originalSize, compressedSize int64, checksum string, err error) {
	return writeTaskArchivePackageWithin(path, payloadDir, snapshot, maxArchivePackBytes)
}

// writeTaskArchivePackageWithin is writeTaskArchivePackage with the byte limit given, so that tests
// can drive the real path with a small one. Production always passes maxArchivePackBytes.
func writeTaskArchivePackageWithin(path, payloadDir string, snapshot *pgdb.TaskArchiveSnapshot, maxBytes int64) (originalSize, compressedSize int64, checksum string, err error) {
	if snapshot == nil {
		return 0, 0, "", errors.New("nil task archive snapshot")
	}
	if err = os.MkdirAll(filepath.Dir(path), archiveDirMode); err != nil {
		return 0, 0, "", err
	}
	manifestFile, err := os.OpenFile(
		filepath.Join(payloadDir, "manifest.json"),
		os.O_CREATE|os.O_TRUNC|os.O_WRONLY,
		archiveFileMode,
	)
	if err != nil {
		return 0, 0, "", err
	}
	encodeErr := json.NewEncoder(manifestFile).Encode(snapshot)
	var syncErr error
	if encodeErr == nil {
		syncErr = manifestFile.Sync()
	}
	if err := errors.Join(encodeErr, syncErr, manifestFile.Close()); err != nil {
		return 0, 0, "", err
	}
	temporary := path + ".partial"
	_ = os.Remove(temporary)
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return 0, 0, "", err
	}
	committed := false
	defer func() {
		_ = file.Close()
		if !committed {
			_ = os.Remove(temporary)
		}
	}()
	hasher := sha256.New()
	multi := io.MultiWriter(file, hasher)
	encoder, err := zstd.NewWriter(multi,
		// SpeedDefault (zstd level 3) is ~8x faster to pack than level 10 (SpeedBestCompression)
		// on realistic task archives (JSONL transcripts + HTML + binary) for ~2% larger output,
		// while producing standard zstd frames fully compatible with existing archives.
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return 0, 0, "", err
	}
	tarWriter := tar.NewWriter(encoder)
	packer := &archivePacker{tw: tarWriter, maxName: archiveNameLimit(path), maxBytes: maxBytes}
	walkErr := packArchiveTree(packer, payloadDir) // task_archive_walk_*.go
	packer.logSkipped()
	originalSize = packer.size
	if walkErr != nil {
		_ = tarWriter.Close()
		_ = encoder.Close()
		return 0, 0, "", walkErr
	}
	if err := tarWriter.Close(); err != nil {
		_ = encoder.Close()
		return 0, 0, "", err
	}
	if err := encoder.Close(); err != nil {
		return 0, 0, "", err
	}
	if err := file.Sync(); err != nil {
		return 0, 0, "", err
	}
	if err := file.Close(); err != nil {
		return 0, 0, "", err
	}
	stat, err := os.Stat(temporary)
	if err != nil {
		return 0, 0, "", err
	}
	compressedSize = stat.Size()
	checksum = hex.EncodeToString(hasher.Sum(nil))
	if err := os.Rename(temporary, path); err != nil {
		return 0, 0, "", err
	}
	if err := os.Chmod(path, archiveFileMode); err != nil {
		return 0, 0, "", err
	}
	committed = true
	return originalSize, compressedSize, checksum, nil
}

// archiveNameLimit is the longest packed path restore can extract. Restore joins it to a folder
// .restore/<job>-<random> beside the package (task_archives.go), and Linux refuses paths of
// PATH_MAX (4096) bytes or more. The walk itself, by descriptors, is not bound by that.
func archiveNameLimit(archivePath string) int {
	restoreDir := filepath.Join(filepath.Dir(archivePath), ".restore", fmt.Sprintf("%d-%d", int64(math.MaxInt64), uint64(math.MaxUint32)))
	return 4095 - len(restoreDir) - 1
}

// archivePacker writes the payload's directories and regular files into the package. The walk
// (packArchiveTree) decides what an entry is from the opened file, never from the listing: in the
// runner setup (RFC 0004) a process left inside the moved workspace can swap a listed entry for
// a link or a named pipe at any time.
type archivePacker struct {
	tw       *tar.Writer
	maxName  int   // archiveNameLimit
	maxBytes int64 // maxArchivePackBytes; zero admits empty entries only
	size     int64
	entries  int // packed, as restore counts them
	listed   int // every entry the walk looked at, skipped ones included
	// skipped holds the first few skipped names, for one log line (logSkipped).
	skipped      []string
	skippedCount int
}

// list counts an entry the walk looks at, whatever becomes of it. The runner can fill folders
// with entries that are skipped, or rename one folder in again and again, so the walk's own work
// needs the bound that packing gets from admit.
func (p *archivePacker) list() error {
	p.listed++
	if p.listed > maxArchiveFiles {
		return errors.New("task archive workspace has more entries than an archive can hold")
	}
	return nil
}

// admit refuses an entry that restore would refuse (extractTaskArchivePackage), so that a
// package that cannot be restored is never committed: the originals are deleted after it. It also
// refuses bytes past maxBytes (#98), before any of the entry is read.
func (p *archivePacker) admit(name string, size int64) error {
	p.entries++
	if p.entries > maxArchiveFiles || size < 0 {
		return errors.New("task archive exceeds extraction safety limits")
	}
	// Compared with what is left rather than as a sum: a sparse file can claim a size near the
	// int64 maximum, and the sum would wrap around below the limit.
	if limit := min(p.maxBytes, maxArchiveBytes); size > limit-p.size {
		return fmt.Errorf(locale.T("タスクのアーカイブは、詰める内容の合計が上限（%g GiB）を超えるため、作りませんでした。合計には、作業用フォルダーのほか、会話の記録、コマンドの出力、記録した通信、証跡、LLM の記録も入ります（疎なファイルとハードリンクは見かけの大きさで数えます）。大きいものを減らしてから、もう一度お試しください。上限を超えたときに詰めていた項目: %.120s"), float64(limit)/(1<<30), name)
	}
	if len(name) > p.maxName {
		return fmt.Errorf("task archive path too long to restore (%d bytes): %.120s", len(name), name)
	}
	return nil
}

func (p *archivePacker) addDir(name string, info fs.FileInfo) error {
	if err := p.admit(name, 0); err != nil {
		return err
	}
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	return p.tw.WriteHeader(header)
}

// addFile packs the opened regular file at the size info (its fstat) gives.
func (p *archivePacker) addFile(name string, input *os.File, info fs.FileInfo) error {
	if err := p.admit(name, info.Size()); err != nil {
		return err
	}
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	if err := p.tw.WriteHeader(header); err != nil {
		return err
	}
	if _, err := io.CopyN(p.tw, input, info.Size()); err != nil {
		return err
	}
	p.size += info.Size()
	return nil
}

// skip notes an entry the package cannot hold. 归档格式端到端只支持普通文件与目录（解包端对
// 其它类型直接报错），无法还原符号链接与特殊文件（命名管道等）。跳过而非整包失败：不读取
// 链接目标，也不写入其条目。
func (p *archivePacker) skip(name string) {
	p.skippedCount++
	if len(p.skipped) < 10 {
		p.skipped = append(p.skipped, name)
	}
}

// logSkipped writes one line for the skipped entries, which the runner can make plentiful.
func (p *archivePacker) logSkipped() {
	if len(p.skipped) > 0 {
		log.Printf("[task-archive] 跳过符号链接或特殊文件（归档不支持，不影响其它文件）：%s 等，共 %d 个", strings.Join(p.skipped, "、"), p.skippedCount)
	}
}

func extractTaskArchivePackage(path, expectedSHA, destination string) error {
	return extractTaskArchivePackageWithin(path, expectedSHA, destination, maxArchiveBytes)
}

func validateArchiveEntryPath(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "\x00\\") {
		return "", fmt.Errorf("unsafe task archive path %q", name)
	}
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || !filepath.IsLocal(clean) {
		return "", fmt.Errorf("unsafe task archive path %q", name)
	}
	segments := strings.Split(filepath.ToSlash(clean), "/")
	for i, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || isWindowsReservedDeviceName(seg) {
			return "", fmt.Errorf("unsafe task archive path %q", name)
		}
		if i == 0 && len(seg) >= 2 && ((seg[0] >= 'a' && seg[0] <= 'z') || (seg[0] >= 'A' && seg[0] <= 'Z')) && seg[1] == ':' {
			return "", fmt.Errorf("unsafe task archive path %q", name)
		}
	}
	return clean, nil
}

// isWindowsReservedDeviceName reports whether a path segment is a Windows reserved
// device name (CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM1..COM9, LPT1..LPT9) with or
// without an extension, case-insensitively. Enforced on every OS for portability.
func isWindowsReservedDeviceName(seg string) bool {
	base := strings.TrimRight(seg, ". ")
	if base == "" {
		return true
	}
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	upper := strings.ToUpper(base)
	switch upper {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) {
		d := upper[3]
		if d >= '1' && d <= '9' {
			return true
		}
	}
	return false
}

func extractTaskArchivePackageWithin(path, expectedSHA, destination string, maxBytes int64) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if expectedSHA != "" {
		hasher := sha256.New()
		if _, err := io.Copy(hasher, file); err != nil {
			return err
		}
		if hex.EncodeToString(hasher.Sum(nil)) != strings.ToLower(expectedSHA) {
			return errors.New("task archive checksum mismatch")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tarReader := tar.NewReader(decoder)
	if err := os.MkdirAll(destination, archiveDirMode); err != nil {
		return err
	}
	var entries int
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxArchiveFiles || header.Size < 0 || header.Size > maxBytes-total {
			return errors.New("task archive exceeds extraction safety limits")
		}
		total += header.Size
		clean, err := validateArchiveEntryPath(header.Name)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, clean)
		if relative, err := filepath.Rel(destination, target); err != nil || !filepath.IsLocal(relative) {
			return fmt.Errorf("unsafe task archive target %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, archiveDirMode); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), archiveDirMode); err != nil {
				return err
			}
			output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(header.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(output, io.LimitReader(tarReader, header.Size), header.Size)
			closeErr := output.Close()
			if err := errors.Join(copyErr, closeErr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported task archive entry type %d", header.Typeflag)
		}
	}
	return nil
}
