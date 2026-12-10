package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// RFC 0005, what a person may still do with a quarantined task. The server, not the screen,
// decides. Rename, pin, the LLM chain and archive are accepted: none of them lets the task
// run, and switching the model before a release is one way to deal with the cause. These
// tests fail if one of them starts the task again.

// assertStillStopped fails t if task can run after the step named after.
func assertStillStopped(t *testing.T, s *Server, task *Task, after string) {
	t.Helper()
	state := task.lifecycleSnapshot()
	if !isQuarantined(task) || !s.engine.IsPaused(task.ID) || state.Queued {
		t.Errorf("after %s the task can run: quarantined=%v engine paused=%v queued=%v",
			after, isQuarantined(task), s.engine.IsPaused(task.ID), state.Queued)
	}
	if ctx := s.engine.execContextFor(context.Background(), task.ID); ctx.Err() == nil {
		t.Errorf("after %s the task got a live execution context", after)
	}
}

// serve calls handler for task as the router would for method and body.
func serve(handler http.HandlerFunc, task *Task, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/tasks/"+task.ID, strings.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestQuarantinedTaskAcceptsRenamePinAndLLMChainWithoutRunning(t *testing.T) {
	_, s, bad, _ := quarantineFixture(t)
	if !call(bad, "Bash", forbidden) || !isQuarantined(bad) {
		t.Fatal("not quarantined")
	}
	steps := []struct {
		name, method, body string
		handler            http.HandlerFunc
	}{
		{"rename", http.MethodPatch, `{"name":"quarantine: renamed"}`, s.updateTaskMetadata},
		{"pin", http.MethodPatch, `{"pinned":true}`, s.updateTaskMetadata},
		{"the LLM chain switch", http.MethodPut, `{"llm_profile_ids":[]}`, s.updateTaskLLMProfiles},
	}
	for _, step := range steps {
		if rec := serve(step.handler, bad, step.method, step.body); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, body %s; want 200", step.name, rec.Code, rec.Body.String())
		}
		s.reconcileConcurrency() // the LLM switch also asks for one, in the background
		assertStillStopped(t, s, bad, step.name)
	}
	if got := bad.lifecycleSnapshot().Name; got != "quarantine: renamed" {
		t.Errorf("rename was not applied: %q", got)
	}
}

// Archive keeps the quarantine row, and the restored task comes back quarantined and stopped,
// also when it had finished (a finished task's main agent can still be quarantined in chat)
// and so was not paused when it was archived.
func TestArchiveAndRestoreKeepQuarantineAndStopTheTask(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	id := taskIDOf(t, bad)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id) })
	s.ctx = context.Background() // the archive worker claims jobs with it
	if !call(bad, "Bash", forbidden) || !isQuarantined(bad) {
		t.Fatal("not quarantined")
	}
	if err := m.SetTaskStatus(bad.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskPaused(bad.ID, false); err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatalf("a quarantined task could not be archived: %v", err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	restored, ok := m.Task(bad.ID)
	if !ok {
		t.Fatal("the task was not restored")
	}
	if reason, held := restored.QuarantineReason(); !held || reason == "" {
		t.Fatal("archive and restore lifted the quarantine")
	}
	if !s.engine.IsPaused(restored.ID) {
		t.Error("the restored quarantined task is not stopped in the engine")
	}
	if _, err := s.admitTask(restored, "resume"); err == nil {
		t.Error("the restored quarantined task was admitted")
	}
}

// DB-free server authorization tests: every endpoint that tries to resume, revive, or steer
// execution of a quarantined task must refuse up front with 409 and the cause-accurate message,
// without mutating task state or touching the store.
func quarantinedTestServer(tool, reason string) (*Server, *Task) {
	task := quarantinedBy(tool, reason)
	task.Paused = true
	m := &Manager{tasks: map[string]*Task{task.ID: task}}
	e := NewEngine(m)
	e.Pause(task.ID, nil)
	s := &Server{
		ctx:        context.Background(),
		m:          m,
		engine:     e,
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	return s, task
}

func assertRefused5b(t *testing.T, name string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusConflict {
		t.Errorf("%s: status = %d, body = %s; want 409", name, rec.Code, rec.Body.String())
		return
	}
	body := rec.Body.String()
	if strings.Contains(body, saysForbiddenCall) || !strings.Contains(body, "繰り返") {
		t.Errorf("%s: refusal should name repeated denials, not a forbidden call: %s", name, body)
	}
}

func TestQuarantinedTaskRefusesGoalMutations(t *testing.T) {
	s, task := quarantinedTestServer("containment", "拒否された操作が繰り返されました")

	// addGoal
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/goals", strings.NewReader(`{"text":"new goal"}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.addGoal(rec, req)
	assertRefused5b(t, "addGoal", rec)

	// editGoal
	req = httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID+"/goals/1", strings.NewReader(`{"text":"edited goal"}`))
	req.SetPathValue("id", task.ID)
	req.SetPathValue("gid", "1")
	rec = httptest.NewRecorder()
	s.editGoal(rec, req)
	assertRefused5b(t, "editGoal", rec)

	// deleteGoal
	req = httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID+"/goals/1", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("gid", "1")
	rec = httptest.NewRecorder()
	s.deleteGoal(rec, req)
	assertRefused5b(t, "deleteGoal", rec)
}

func TestQuarantinedTaskRefusesIntentExecutionActions(t *testing.T) {
	s, task := quarantinedTestServer("containment", "拒否された操作が繰り返されました")

	// rerunIntent
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/intents/1/rerun", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("iid", "1")
	rec := httptest.NewRecorder()
	s.rerunIntent(rec, req)
	assertRefused5b(t, "rerunIntent", rec)

	// rerunBlocked
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/intents/rerun-blocked", nil)
	req.SetPathValue("id", task.ID)
	rec = httptest.NewRecorder()
	s.rerunBlocked(rec, req)
	assertRefused5b(t, "rerunBlocked", rec)

	// controlIntent(resume)
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/intents/1/control", strings.NewReader(`{"action":"resume"}`))
	req.SetPathValue("id", task.ID)
	req.SetPathValue("iid", "1")
	rec = httptest.NewRecorder()
	s.controlIntent(rec, req)
	assertRefused5b(t, "controlIntent(resume)", rec)

	// sendWorkerMessage
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/intents/1/messages", strings.NewReader(`{"message":"continue","request_id":"req-1"}`))
	req.SetPathValue("id", task.ID)
	req.SetPathValue("iid", "1")
	rec = httptest.NewRecorder()
	s.sendWorkerMessage(rec, req)
	assertRefused5b(t, "sendWorkerMessage", rec)

	// Engine.runDetachedIntent defense-in-depth
	err := s.engine.runDetachedIntent(context.Background(), task, 1, "req-2", "continue", "continue")
	if err == nil || strings.Contains(err.Error(), saysForbiddenCall) || !strings.Contains(err.Error(), "繰り返") {
		t.Errorf("runDetachedIntent error = %v; want repeated-denials quarantine refusal", err)
	}

	// chat with 5b quarantined task
	req = httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(`{"message":"continue"}`))
	rec = httptest.NewRecorder()
	s.chat(rec, req)
	assertRefused5b(t, "chat", rec)
}

func TestQuarantinedTaskSetActiveDoesNotStartEngine(t *testing.T) {
	s, task := quarantinedTestServer("Bash", "rm -rf")
	req := httptest.NewRequest(http.MethodPost, "/api/active", strings.NewReader(`{"id":"`+task.ID+`"}`))
	rec := httptest.NewRecorder()
	s.setActive(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("setActive: status = %d, body = %s; want 200", rec.Code, rec.Body.String())
	}
	if s.engine.Started(task.ID) {
		t.Error("setActive started engine loops for a quarantined task")
	}
}

func TestUnsavedQuarantineRefusesArchive(t *testing.T) {
	s, task := quarantinedTestServer("containment", "拒否された操作が繰り返されました")
	task.quarantineUnsaved.Store(true)

	// Single archive
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/archive", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.queueTaskArchive(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "隔離") {
		t.Errorf("queueTaskArchive(unsaved): status = %d, body = %s; want 409 naming quarantine", rec.Code, rec.Body.String())
	}

	// Batch archive
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/archive/batch", strings.NewReader(`{"task_ids":["`+task.ID+`"]}`))
	rec = httptest.NewRecorder()
	s.queueTaskArchivesBatch(rec, req)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "隔離") || strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("queueTaskArchivesBatch(unsaved): status = %d, body = %s; want item error naming quarantine", rec.Code, rec.Body.String())
	}
}

// A queued archive must recheck whether the quarantine can survive unloading the task.
func TestQueuedArchiveChecksQuarantineBeforeUnloading(t *testing.T) {
	for _, state := range []string{"unsaved", "unreadable"} {
		t.Run(state, func(t *testing.T) {
			m, s, task, _ := quarantineFixture(t)
			s.ctx = context.Background()
			id := taskIDOf(t, task)
			if err := m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
			if _, err := m.pg.QueueTaskArchive(id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id) })
			if state == "unreadable" {
				task.restoreQuarantine(id, nil, errors.New("read failed"))
			} else {
				task.quarantined.Store(newTaskQuarantine("containment", "denied"))
				task.quarantineUnsaved.Store(true)
			}
			s.engine.Pause(task.ID, nil)
			if err := s.runOneTaskArchiveJob(); err == nil || !strings.Contains(err.Error(), "隔離") {
				t.Fatalf("archive error = %v; want quarantine refusal", err)
			}
			if _, ok := m.Task(task.ID); !ok || !s.engine.IsPaused(task.ID) {
				t.Fatal("refused archive must keep the task loaded and stopped")
			}
		})
	}
}

func TestQuarantinedTaskCannotBeDequeuedByReconcileConcurrency(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	if !call(bad, "Bash", forbidden) || !isQuarantined(bad) {
		t.Fatal("not quarantined")
	}
	// Simulate a queued+unpaused DB row on a quarantined task (e.g. pause save failed).
	if err := m.SetTaskPaused(bad.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(bad.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if !bad.lifecycleSnapshot().Queued {
		t.Error("reconcileConcurrency dequeued a quarantined task")
	}
	if !s.engine.IsPaused(bad.ID) {
		t.Error("reconcileConcurrency unpaused a quarantined task")
	}
}
