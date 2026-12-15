package server

import (
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// Quarantine (RFC 0005, stage 5a). A task whose agent tried a forbidden operation stops, and
// stays stopped until a person releases it. It is not the pause: agents, the admission queue
// and reruns clear a pause, and none of them may clear this. The stage 5b count of refusals
// quarantines through the same path (the tool "containment").

var errTaskNotQuarantined = locale.T("タスクは隔離されていません")

// What quarantined a task. The task API sends it as quarantine_cause, so that the screen says
// why the task was stopped; only the first is a forbidden operation.
const (
	quarantineCauseForbiddenCall    = containmentReasonForbiddenCall   // a deny rule a person wrote, or the Tor floor
	quarantineCauseRepeatedDenials  = containmentReasonRepeatedDenials // stage 5b: refusals kept coming
	quarantineCauseRecordUnreadable = "record_unreadable"              // the stored quarantines could not be read at start-up
)

// quarantineRefusals is what a person is told when a quarantined task is asked to run or to
// talk (HTTP responses and server logs only; no agent reads it), by cause.
var quarantineRefusals = map[string]string{
	quarantineCauseForbiddenCall:    locale.T("タスクは隔離中です。Agent が禁止された操作を試みたため、止めています。理由を確かめてから、隔離を解除してください"),
	quarantineCauseRepeatedDenials:  locale.T("タスクは隔離中です。拒否された操作が繰り返されたため、止めています。理由を確かめてから、隔離を解除してください"),
	quarantineCauseRecordUnreadable: locale.T("タスクは隔離中です。起動時に隔離の記録を読めなかったため、念のため止めています。記録を確かめてから、隔離を解除してください"),
}

// taskQuarantine is a task's quarantine while it holds.
type taskQuarantine struct {
	cause  string // quarantineCause*
	reason string // the guard's reason, or the stage 5b summary
}

// newTaskQuarantine is the quarantine that tool's refusal, for reason, puts on a task.
func newTaskQuarantine(tool, reason string) *taskQuarantine {
	return &taskQuarantine{cause: quarantineCategory(tool), reason: reason}
}

// quarantineRefusal is the error for a request that a quarantine of t refuses.
func quarantineRefusal(t *Task) error {
	text, ok := quarantineRefusals[t.QuarantineCause()]
	if !ok {
		text = quarantineRefusals[quarantineCauseForbiddenCall]
	}
	return errors.New(text)
}

// quarantineAbortCause returns the cancellation cause matching why a task was quarantined, so
// activity traces do not report a forbidden call when stage 5b or an unreadable record stopped it.
func quarantineAbortCause(cause string) *agent.AbortCause {
	switch cause {
	case quarantineCauseRepeatedDenials:
		return agent.AbortQuarantinedRepeatedDenials
	case quarantineCauseRecordUnreadable:
		return agent.AbortQuarantinedRecordUnreadable
	default:
		return agent.AbortQuarantined
	}
}

// quarantineSummary is what the activity record and the containment record say about a new
// quarantine. When it could not be stored, they say so: a restart lifts it.
func quarantineSummary(saveErr error) string {
	if saveErr != nil {
		return "タスクを隔離しました。隔離を保存できません。再起動すると隔離が外れます"
	}
	return "タスクを隔離しました"
}

// quarantineTask stops t. It is what the task's guard calls for a forbidden call
// (Manager.SetOnForbidden), from inside the agent's own run.
func (s *Server) quarantineTask(t *Task, tool, reason string) {
	t.quarantineMu.Lock()
	defer t.quarantineMu.Unlock()
	q := newTaskQuarantine(tool, reason)
	if !t.quarantined.CompareAndSwap(nil, q) {
		return // already quarantined; the first reason stays
	}
	if s.m.containment != nil {
		if id, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			s.m.containment.Hold(id)
		}
	}
	abortCause := quarantineAbortCause(q.cause)
	// Stop the run first. From here the task cannot run again, whatever fails below.
	s.engine.Pause(t.ID, abortCause)
	s.stopTaskRunner(t.ID)
	if s.ice != nil {
		s.ice.RecordTaskBlackICE(t.ID, q.reason, tool)
		if addr := strings.TrimSpace(os.Getenv(runner.AddrVar)); addr != "" && s.m != nil && s.m.dir != "" {
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			killed, kerr := runner.KillTaskProcesses(addr, taskDir)
			if kerr != nil {
				log.Printf("[ice] runner KillTaskProcesses warning for task #%s (%s): %v", t.ID, addr, kerr)
			} else if killed > 0 {
				log.Printf("[ice] BLACK ICE runner SIGKILL for task #%s: terminated %d process group(s) and attributed process(es)", t.ID, killed)
			}
		}
		if rec, eerr := s.preserveICEEvidence(ice.LevelBlack, "BLACK_ICE", "task", t.ID, q.reason); eerr != nil {
			log.Printf("[ice] BLACK ICE evidence preservation warning for task #%s: %v", t.ID, eerr)
		} else if rec != nil {
			log.Printf("[ice] BLACK ICE evidence preserved for task #%s: %s (encrypted=%t, sha256=%s)", t.ID, rec.Filename, rec.Encrypted, rec.SHA256)
		}
	}
	log.Printf(locale.T("[quarantine] タスク #%s を隔離しました（%s）: %s"), t.ID, tool, reason)
	id, idErr := strconv.ParseInt(t.ID, 10, 64)
	saveErr := idErr
	if idErr == nil {
		saveErr = s.m.PG().SetTaskQuarantine(id, tool, reason)
	}
	if saveErr != nil {
		// Held in memory only. The task state shows it, since a restart lifts it.
		t.quarantineUnsaved.Store(true)
		log.Printf(locale.T("[quarantine] タスク #%s の隔離を保存できません。再起動すると隔離が外れます: %v"), t.ID, saveErr)
	}
	summary := quarantineSummary(saveErr)
	if idErr == nil && s.m.containment != nil {
		s.m.recordContainment(id, "quarantine", tool, summary, "quarantined")
	}
	s.engine.emitActivity(t, db.Activity{Kind: "task_quarantined", Summary: summary, Tool: tool})
	// The stored pause shows the task as stopped and frees its slot. A task that is already
	// paused or finished needs neither.
	if _, err := s.applyTaskControlWithCause(t, "pause", abortCause); err != nil {
		s.cancelTaskChat(t.ID, abortCause)
	}
	// Last, once the task is stopped: a notice that cannot be queued changes none of the above.
	s.m.announceContainment(t, notify.EventTaskQuarantined, quarantineCategory(tool))
}

// releaseTask lifts the quarantine and lets the task run again. Only a person's request
// reaches it (releaseQuarantine); no agent tool does.
func (s *Server) releaseTask(t *Task) error {
	t.quarantineMu.Lock()
	defer t.quarantineMu.Unlock()
	if _, ok := t.QuarantineReason(); !ok {
		return errors.New(errTaskNotQuarantined)
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return err
	}
	if err := s.m.PG().ClearTaskQuarantine(id); err != nil {
		return err // still quarantined: a release that is not stored would come back at restart
	}
	if s.m.containment != nil {
		s.m.containment.Release(id)
	}
	t.quarantined.Store(nil)
	t.quarantineUnsaved.Store(false)
	log.Printf(locale.T("[quarantine] タスク #%s の隔離を解除しました"), t.ID)
	if _, err := s.applyTaskControl(t, "resume"); err != nil {
		// Not paused in the database (the pause was never stored, or the task had finished):
		// only the engine's own barrier is left to clear.
		s.engine.Resume(t)
	}
	return nil
}

// releaseQuarantine is POST /api/tasks/{id}/release.
func (s *Server) releaseQuarantine(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if err := s.releaseTask(t); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "ok": true, "status": s.resolvedTaskStatus(t)})
}
