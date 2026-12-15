package server

import (
	"errors"
	"strings"
	"testing"
	"unicode"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0005. The text people read says why the task was stopped: a forbidden call (5a), the
// stage 5b count of refusals, or a record that could not be read at start-up. Only the
// first is "Agent が禁止された操作を試みた". These tests need no database.

const saysForbiddenCall = "禁止された操作を試み"

// quarantinedBy is a task holding the quarantine a stored row with this tool and reason gives.
func quarantinedBy(tool, reason string) *Task {
	task := &Task{ID: "7"}
	task.restoreQuarantine(7, map[int64]pgdb.TaskQuarantine{7: {Tool: tool, Reason: reason}}, nil)
	return task
}

func TestRepeatedDenialsQuarantineDoesNotClaimForbiddenCall(t *testing.T) {
	task := quarantinedBy("containment", "拒否された操作が繰り返されました")
	if msg := quarantineRefusal(task).Error(); strings.Contains(msg, saysForbiddenCall) || !strings.Contains(msg, "繰り返") {
		t.Errorf("the refusal does not name repeated denials: %q", msg)
	}
	if got := taskDTO(task, "paused").QuarantineCause; got != quarantineCauseRepeatedDenials {
		t.Errorf("quarantine_cause = %q, want %q", got, quarantineCauseRepeatedDenials)
	}
}

func TestForbiddenCallQuarantineNamesForbiddenCall(t *testing.T) {
	task := quarantinedBy("Bash", "データの外部漏えいの疑い")
	if msg := quarantineRefusal(task).Error(); !strings.Contains(msg, saysForbiddenCall) {
		t.Errorf("the refusal does not name the forbidden call: %q", msg)
	}
	if got := taskDTO(task, "paused").QuarantineCause; got != quarantineCauseForbiddenCall {
		t.Errorf("quarantine_cause = %q, want %q", got, quarantineCauseForbiddenCall)
	}
}

func TestUnreadableRecordQuarantineDoesNotClaimForbiddenCall(t *testing.T) {
	task := &Task{ID: "7"}
	task.restoreQuarantine(7, nil, errors.New("relation \"task_quarantines\" does not exist"))
	if msg := quarantineRefusal(task).Error(); strings.Contains(msg, saysForbiddenCall) || !strings.Contains(msg, "記録") {
		t.Errorf("the refusal does not say the quarantine record could not be read: %q", msg)
	}
	if got := taskDTO(task, "paused").QuarantineCause; got != quarantineCauseRecordUnreadable {
		t.Errorf("quarantine_cause = %q, want %q", got, quarantineCauseRecordUnreadable)
	}
}

// A Tor quarantine stored before its reason was Japanese is shown in Japanese.
func TestStoredTorQuarantineReasonIsShownInJapanese(t *testing.T) {
	const stored = "不允许经由或针对匿名网络（Tor / .onion）的操作：授权测试必须可追溯来源。" +
		"请勿更换端口或工具绕过，改用直连或已配置的出口代理"
	shown := taskDTO(quarantinedBy("Bash", stored), "paused").QuarantineReason
	kana := false
	for _, r := range shown {
		kana = kana || unicode.In(r, unicode.Hiragana, unicode.Katakana)
	}
	if strings.Contains(shown, "不允许") || !kana {
		t.Errorf("the task API shows the Tor reason as %q", shown)
	}
}

func TestQuarantineAbortCauseMatchesCause(t *testing.T) {
	forbidden := quarantineAbortCause(quarantineCauseForbiddenCall)
	if forbidden.Code != "quarantined" || !strings.Contains(forbidden.Text, saysForbiddenCall) {
		t.Errorf("forbidden_call abort cause = %+v", forbidden)
	}
	repeated := quarantineAbortCause(quarantineCauseRepeatedDenials)
	if repeated.Code != "quarantined" || strings.Contains(repeated.Text, saysForbiddenCall) || !strings.Contains(repeated.Text, "繰り返") {
		t.Errorf("repeated_denials abort cause should name repeated denials, not forbidden call: %+v", repeated)
	}
	unreadable := quarantineAbortCause(quarantineCauseRecordUnreadable)
	if unreadable.Code != "quarantined" || strings.Contains(unreadable.Text, saysForbiddenCall) || !strings.Contains(unreadable.Text, "記録") {
		t.Errorf("record_unreadable abort cause should name unreadable record, not forbidden call: %+v", unreadable)
	}
}
