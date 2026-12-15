package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0005, "障害時の振る舞いと復旧". These tests need no database.

// At start-up, when the stored quarantines cannot be read, nobody knows which tasks are
// quarantined, so every task that is loaded comes back quarantined.
func TestRestartQuarantinesEveryTaskWhenStoredQuarantinesUnreadable(t *testing.T) {
	readErr := errors.New("relation \"task_quarantines\" does not exist")
	for _, id := range []int64{1, 2} {
		task := &Task{}
		task.restoreQuarantine(id, nil, readErr)
		if reason, ok := task.QuarantineReason(); !ok || reason == "" {
			t.Errorf("task %d: quarantined=%v reason=%q; a task whose quarantine is unknown must not run", id, ok, reason)
		}
	}
	// A stored reason is kept even when the read reported an error with it.
	kept := &Task{}
	kept.restoreQuarantine(1, map[int64]pgdb.TaskQuarantine{1: {Tool: "Bash", Reason: "rm -rf"}}, readErr)
	if reason, _ := kept.QuarantineReason(); reason != "rm -rf" {
		t.Errorf("stored reason replaced: %q", reason)
	}
}

// When the quarantines are read, only the stored ones come back.
func TestRestartRestoresOnlyStoredQuarantines(t *testing.T) {
	stored := map[int64]pgdb.TaskQuarantine{1: {Tool: "Bash", Reason: "rm -rf"}}
	held, free := &Task{}, &Task{}
	held.restoreQuarantine(1, stored, nil)
	free.restoreQuarantine(2, stored, nil)
	if reason, ok := held.QuarantineReason(); !ok || reason != "rm -rf" {
		t.Errorf("stored quarantine not restored: quarantined=%v reason=%q", ok, reason)
	}
	if _, ok := free.QuarantineReason(); ok {
		t.Error("a task with no stored quarantine came back quarantined")
	}
}

// A quarantine that could not be stored is lost at restart, so the task state says so.
func TestUnsavedQuarantineIsShownInTaskState(t *testing.T) {
	task := &Task{ID: "7"}
	task.quarantined.Store(newTaskQuarantine("Bash", "rm -rf"))
	if dto := taskDTO(task, "paused"); dto.QuarantineUnsaved {
		t.Fatal("a stored quarantine is reported as unsaved")
	}
	task.quarantineUnsaved.Store(true)
	raw, err := json.Marshal(taskDTO(task, "paused"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"quarantine_unsaved":true`) {
		t.Errorf("the task API does not show the unsaved quarantine: %s", raw)
	}
}

// The activity record and the containment record do not claim a plain success when the
// quarantine was not stored.
func TestQuarantineSummaryNamesSaveFailure(t *testing.T) {
	saved := quarantineSummary(nil)
	unsaved := quarantineSummary(errors.New("connection refused"))
	if saved == unsaved {
		t.Fatalf("the summary is the same whether or not the quarantine was stored: %q", saved)
	}
	if !strings.Contains(unsaved, "保存できません") || !strings.Contains(unsaved, "再起動") {
		t.Errorf("the summary does not say the quarantine was not stored and is lost at restart: %q", unsaved)
	}
}
