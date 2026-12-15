package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
)

// RFC 0005 (5a). forbidden is a call the seeded deny rule refuses (a rule a person can edit).
var forbidden = []byte(`{"command":"rm -rf /tmp/demo"}`)

// quarantineFixture is a server with two tasks. Their guards report to the server as they do
// in a running server.
func quarantineFixture(t *testing.T) (m *Manager, s *Server, bad, other *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	bad, err = m.CreateTask("quarantine: tries a forbidden call", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err = m.CreateTask("quarantine: bystander", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(bad.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(other.ID, DeleteTaskOptions{})
	})
	// Containment notices go to a local recorder, not to the shared notification queue
	// (TestQuarantineNoticeIsStoredInNotificationQueue covers the queue).
	m.notices = &recordingNotices{}
	s = newAdmissionTestServer(m, nil)
	m.SetOnForbidden(s.quarantineTask)
	return m, s, bad, other
}

// call runs the task's gate for one tool call, as an agent of the task would, and reports
// whether the call was refused.
func call(task *Task, tool string, input []byte) bool {
	blocked, _, _ := task.Guard.Hooks().PreToolUse(context.Background(), tool, input)
	return blocked
}

func isQuarantined(task *Task) bool {
	_, ok := task.QuarantineReason()
	return ok
}

// Test 1: the task whose agent tried a forbidden call stops. The task next to it does not.
func TestForbiddenCallQuarantinesOnlyThatTask(t *testing.T) {
	_, s, bad, other := quarantineFixture(t)
	if !call(bad, "Bash", forbidden) {
		t.Fatal("the seeded deny rule did not refuse the call; the test would prove nothing")
	}
	if reason, ok := bad.QuarantineReason(); !ok || reason == "" {
		t.Errorf("the task is not quarantined (reason %q)", reason)
	}
	if !s.engine.IsPaused(bad.ID) || !bad.lifecycleSnapshot().Paused {
		t.Errorf("the task still runs: engine paused=%v, persisted paused=%v", s.engine.IsPaused(bad.ID), bad.lifecycleSnapshot().Paused)
	}
	if bad.QuarantineUnsaved() {
		t.Error("a stored quarantine is reported as unsaved")
	}
	if isQuarantined(other) || s.engine.IsPaused(other.ID) {
		t.Error("a task that did nothing was stopped")
	}
	// The same holds for the fixed floor (Tor), which needs no rule.
	if !call(other, "Bash", []byte(`{"command":"torsocks curl https://example.test/"}`)) || !isQuarantined(other) {
		t.Error("a call refused by the Tor floor did not quarantine the task")
	}
}

// A call that is allowed, and one a person is asked about, do not quarantine.
func TestAllowedCallDoesNotQuarantine(t *testing.T) {
	_, s, bad, _ := quarantineFixture(t)
	if call(bad, "Bash", []byte(`{"command":"echo quarantine-probe"}`)) {
		t.Fatal("an ordinary command was refused")
	}
	if isQuarantined(bad) || s.engine.IsPaused(bad.ID) {
		t.Error("an allowed call quarantined the task")
	}
}

// Decision 1 of the RFC: a refusal by the LLM judge is not a reason to quarantine at once
// (it is counted in stage 5b). Only rules people wrote, and the fixed floor, are.
func TestJudgeRefusalDoesNotQuarantine(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	ic := m.interceptor
	prior := ic.GetJudgeConfig()
	t.Cleanup(func() { _ = ic.SetJudgeConfig(prior); ic.SetReviewer(nil) })
	if err := ic.SetJudgeConfig(intercept.JudgeConfig{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "deny", Message: "the judge says no"}, nil
	})
	if !call(bad, "Bash", []byte(`{"command":"echo quarantine-probe"}`)) {
		t.Fatal("the judge's refusal did not block the call; the test would prove nothing")
	}
	if isQuarantined(bad) || s.engine.IsPaused(bad.ID) {
		t.Error("a refusal by the LLM judge quarantined the task")
	}
}

// Test 2: nothing that resumes a paused task moves a quarantined one.
func TestQuarantinedTaskCannotBeResumed(t *testing.T) {
	_, s, bad, _ := quarantineFixture(t)
	call(bad, "Bash", forbidden)
	if !isQuarantined(bad) {
		t.Fatal("not quarantined")
	}
	stillStopped := func(after string) {
		t.Helper()
		state := bad.lifecycleSnapshot()
		if !s.engine.IsPaused(bad.ID) || state.Queued || !isQuarantined(bad) {
			t.Errorf("after %s the task can run: engine paused=%v queued=%v quarantined=%v", after, s.engine.IsPaused(bad.ID), state.Queued, isQuarantined(bad))
		}
		if ctx := s.engine.execContextFor(context.Background(), bad.ID); ctx.Err() == nil {
			t.Errorf("after %s the task got a live execution context", after)
		}
	}
	if _, err := s.applyTaskControl(bad, "resume"); err == nil {
		t.Error("the resume control succeeded")
	} else if !strings.Contains(err.Error(), "隔離") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	stillStopped("the resume control")
	if _, err := s.admitTask(bad, "resume"); err == nil { // reruns, finding follow-ups
		t.Error("admission (rerun, follow-up) succeeded")
	}
	stillStopped("admission")
	s.reviveTask(bad) // the main agent adding a goal or an intent
	stillStopped("the main agent's revive")
	s.engine.Resume(bad) // the queue and the LLM-recovery paths end here
	stillStopped("Engine.Resume")
	s.reconcileConcurrency()
	stillStopped("the admission queue")
}

// Test 3: a person releases it, and only through the release operation. No agent tool does.
func TestOnlyReleaseLiftsQuarantine(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	call(bad, "Bash", forbidden)
	bad.quarantineUnsaved.Store(true) // as if a first save had failed; the release stores the lift
	if err := s.releaseTask(bad); err != nil {
		t.Fatal(err)
	}
	if isQuarantined(bad) || s.engine.IsPaused(bad.ID) {
		t.Errorf("after release: quarantined=%v, engine paused=%v", isQuarantined(bad), s.engine.IsPaused(bad.ID))
	}
	if bad.QuarantineUnsaved() {
		t.Error("the unsaved mark outlived the release")
	}
	if all, err := m.PG().TaskQuarantines(); err != nil {
		t.Fatal(err)
	} else if _, still := all[taskIDOf(t, bad)]; still {
		t.Error("the quarantine is still stored after release")
	}
	if err := s.releaseTask(bad); err == nil {
		t.Error("releasing a task that is not quarantined succeeded")
	}
	for _, tool := range s.orchestrationTools() {
		if name := strings.ToLower(tool.Name()); strings.Contains(name, "release") || strings.Contains(name, "quarantine") {
			t.Errorf("an agent tool can touch the quarantine: %s", tool.Name())
		}
	}
}

// Test 4: a restart does not lift it, even if the pause itself was not stored.
func TestQuarantineSurvivesRestart(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	call(bad, "Bash", forbidden)
	if !isQuarantined(bad) {
		t.Fatal("not quarantined")
	}
	_ = s
	// The stored pause is lost (as if writing it had failed); only the quarantine remains.
	if err := m.SetTaskPaused(bad.ID, false); err != nil {
		t.Fatal(err)
	}

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	s2 := newAdmissionTestServer(m2, nil)
	m2.SetOnForbidden(s2.quarantineTask)
	s2.restoreTaskRuntimes()
	again, ok := m2.Task(bad.ID)
	if !ok {
		t.Fatal("the task was not reloaded")
	}
	if reason, ok := again.QuarantineReason(); !ok || reason == "" {
		t.Error("the quarantine was lost in the restart")
	}
	if !s2.engine.IsPaused(again.ID) {
		t.Error("after the restart the quarantined task can run")
	}
	if _, err := s2.applyTaskControl(again, "resume"); err == nil {
		t.Error("after the restart the resume control succeeded")
	}
}

// Test 5: when the quarantine cannot be stored, the task stops all the same, and the task
// state shows that the quarantine is lost at restart (RFC 0005, "障害時の振る舞いと復旧").
func TestQuarantineStopsTaskEvenIfItCannotBeStored(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	m.PG().Close() // every write below fails
	if !call(bad, "Bash", forbidden) {
		// With the database gone the gate cannot read its rules and refuses; either way it blocks.
		t.Fatal("the call was not refused")
	}
	s.quarantineTask(bad, "Bash", "forbidden (the database is unreachable)")
	if !isQuarantined(bad) || !s.engine.IsPaused(bad.ID) {
		t.Errorf("the task runs on: quarantined=%v, engine paused=%v", isQuarantined(bad), s.engine.IsPaused(bad.ID))
	}
	if !bad.QuarantineUnsaved() || !taskDTO(bad, "paused").QuarantineUnsaved {
		t.Error("the task state does not show that the quarantine was not stored")
	}
	s.engine.Resume(bad)
	if !s.engine.IsPaused(bad.ID) {
		t.Error("Engine.Resume moved the task")
	}
}

// The release operation is an API for signed-in people; the task list shows the state.
func TestQuarantineReleaseRoute(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("quarantine: route", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// New wired the guards of the server's tasks to the quarantine.
	if !call(task, "Bash", forbidden) || !isQuarantined(task) {
		t.Fatal("a forbidden call did not quarantine a task of a server built with New")
	}
	do := func(method, path, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	var list struct {
		Tasks []struct {
			ID               string `json:"id"`
			Quarantined      bool   `json:"quarantined"`
			QuarantineReason string `json:"quarantine_reason"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(do(http.MethodGet, "/api/tasks", token).Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	shown := false
	for _, row := range list.Tasks {
		if row.ID == task.ID {
			shown = row.Quarantined && row.QuarantineReason != ""
		}
	}
	if !shown {
		t.Error("the task list does not show the quarantine and its reason")
	}
	// The task's main agent takes no new turn while the task is quarantined.
	chat := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(`{"message":"continue"}`))
	chat.Header.Set("Authorization", "Bearer "+token)
	chatRec := httptest.NewRecorder()
	h.ServeHTTP(chatRec, chat)
	if chatRec.Code != http.StatusConflict || !strings.Contains(chatRec.Body.String(), "隔離") {
		t.Errorf("chat with a quarantined task: status %d, body %s; want 409 naming the quarantine", chatRec.Code, chatRec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/tasks/"+task.ID+"/release", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("release without signing in: status %d, want 401", rec.Code)
	}
	if !isQuarantined(task) {
		t.Fatal("an unauthenticated request lifted the quarantine")
	}
	if rec := do(http.MethodPost, "/api/tasks/"+task.ID+"/release", token); rec.Code != http.StatusOK {
		t.Errorf("release: status %d, body %s", rec.Code, rec.Body.String())
	}
	if isQuarantined(task) {
		t.Error("the release route did not lift the quarantine")
	}
	if rec := do(http.MethodPost, "/api/tasks/"+task.ID+"/release", token); rec.Code != http.StatusConflict {
		t.Errorf("release of a task that is not quarantined: status %d, want 409", rec.Code)
	}
}

func taskIDOf(t *testing.T, task *Task) int64 {
	t.Helper()
	var id int64
	if err := json.Unmarshal([]byte(task.ID), &id); err != nil {
		t.Fatal(err)
	}
	return id
}
