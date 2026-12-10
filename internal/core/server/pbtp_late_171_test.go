package server

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// #171 (2): for any tool name, the quarantine it causes has one of the three causes, every cause
// has refusal text, and the refusal and the abort cause name a forbidden operation only for
// forbidden_call. The causes a task can hold are quarantineCategory(tool) for a refused call and
// record_unreadable for a record that could not be read.
func TestPBTP171QuarantineCauseProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(171, 2))
	tools := []string{"Bash", "WebFetch", "containment", "Containment", "containment ", "mcp__browser__browser_navigate", "shell_open", "", "Write", "containmentx"}
	causes := map[string]bool{quarantineCauseForbiddenCall: true, quarantineCauseRepeatedDenials: true, quarantineCauseRecordUnreadable: true}
	for c := range causes {
		if strings.TrimSpace(quarantineRefusals[c]) == "" {
			t.Fatalf("cause %q has no refusal text", c)
		}
	}
	for iter := range 2000 {
		tool := tools[rng.IntN(len(tools))]
		if rng.IntN(3) == 0 {
			tool = fmt.Sprintf("mcp__srv%d__tool_%d", rng.IntN(9), rng.IntN(99))
		}
		var task *Task
		if rng.IntN(6) == 0 {
			task = &Task{ID: "7"}
			task.restoreQuarantine(7, nil, errors.New("read failed"))
		} else {
			task = quarantinedBy(tool, fmt.Sprintf("reason-%d", iter))
			if got := quarantineCategory(tool); got != task.QuarantineCause() {
				t.Fatalf("iter %d: task cause %q, quarantineCategory(%q) = %q", iter, task.QuarantineCause(), tool, got)
			}
			if want := tool == "containment"; (task.QuarantineCause() == quarantineCauseRepeatedDenials) != want {
				t.Fatalf("iter %d: tool %q gave cause %q", iter, tool, task.QuarantineCause())
			}
		}
		cause := task.QuarantineCause()
		if !causes[cause] {
			t.Fatalf("iter %d: tool %q gave cause %q, outside the three", iter, tool, cause)
		}
		forbidden := cause == quarantineCauseForbiddenCall
		msg := quarantineRefusal(task).Error()
		if msg == "" || strings.Contains(msg, saysForbiddenCall) != forbidden {
			t.Fatalf("iter %d: cause %q refusal %q names a forbidden call = %v", iter, cause, msg, !forbidden)
		}
		ac := quarantineAbortCause(cause)
		if ac == nil || ac.Code != "quarantined" || strings.Contains(ac.Text, saysForbiddenCall) != forbidden {
			t.Fatalf("iter %d: cause %q abort cause %+v", iter, cause, ac)
		}
	}
}

// #171 (3), the part that needs no database: for any order of the operations that would make a
// quarantined task run or talk (goal edits, intent rerun/resume/messages, chat, setActive), each
// is refused (setActive answers 200 but starts nothing), the refusal names the task's own cause,
// and after every step the quarantine holds and the engine stays stopped. Rename, pin, the LLM
// chain switch, archive and restore need PostgreSQL and are covered by the existing tests.
func TestPBTP171QuarantinedTaskStaysStoppedUnderAnyOperationOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(171, 3))
	type op struct {
		name, method, target, body string
		path                       map[string]string
		handler                    func(*Server) http.HandlerFunc
		ok                         int
	}
	ops := []op{
		{"addGoal", http.MethodPost, "/api/tasks/7/goals", `{"text":"new goal"}`, map[string]string{"id": "7"}, func(s *Server) http.HandlerFunc { return s.addGoal }, 0},
		{"editGoal", http.MethodPatch, "/api/tasks/7/goals/1", `{"text":"edited"}`, map[string]string{"id": "7", "gid": "1"}, func(s *Server) http.HandlerFunc { return s.editGoal }, 0},
		{"deleteGoal", http.MethodDelete, "/api/tasks/7/goals/1", ``, map[string]string{"id": "7", "gid": "1"}, func(s *Server) http.HandlerFunc { return s.deleteGoal }, 0},
		{"rerunIntent", http.MethodPost, "/api/tasks/7/intents/1/rerun", ``, map[string]string{"id": "7", "iid": "1"}, func(s *Server) http.HandlerFunc { return s.rerunIntent }, 0},
		{"rerunBlocked", http.MethodPost, "/api/tasks/7/intents/rerun-blocked", ``, map[string]string{"id": "7"}, func(s *Server) http.HandlerFunc { return s.rerunBlocked }, 0},
		{"controlIntent(resume)", http.MethodPost, "/api/tasks/7/intents/1/control", `{"action":"resume"}`, map[string]string{"id": "7", "iid": "1"}, func(s *Server) http.HandlerFunc { return s.controlIntent }, 0},
		{"sendWorkerMessage", http.MethodPost, "/api/tasks/7/intents/1/messages", `{"message":"continue","request_id":"req-%d"}`, map[string]string{"id": "7", "iid": "1"}, func(s *Server) http.HandlerFunc { return s.sendWorkerMessage }, 0},
		{"chat", http.MethodPost, "/api/chat?task=7", `{"message":"continue"}`, nil, func(s *Server) http.HandlerFunc { return s.chat }, 0},
		{"setActive", http.MethodPost, "/api/active", `{"id":"7"}`, nil, func(s *Server) http.HandlerFunc { return s.setActive }, http.StatusOK},
	}
	for seq := range 40 {
		tool, reason := "Bash", "rm -rf"
		wantWord := saysForbiddenCall
		if rng.IntN(2) == 0 {
			tool, reason, wantWord = "containment", "拒否された操作が繰り返されました", "繰り返"
		}
		s, task := quarantinedTestServer(tool, reason)
		var trail []string
		for step := range 12 {
			o := ops[rng.IntN(len(ops))]
			trail = append(trail, o.name)
			body := o.body
			if strings.Contains(body, "%d") {
				body = fmt.Sprintf(body, seq*100+step)
			}
			req := httptest.NewRequest(o.method, o.target, strings.NewReader(body))
			for k, v := range o.path {
				req.SetPathValue(k, v)
			}
			rec := httptest.NewRecorder()
			o.handler(s)(rec, req)
			if o.ok != 0 {
				if rec.Code != o.ok {
					t.Fatalf("seq %d %v: %s status %d, body %s", seq, trail, o.name, rec.Code, rec.Body.String())
				}
			} else {
				if rec.Code != http.StatusConflict {
					t.Fatalf("seq %d %v: %s status %d, body %s; want 409", seq, trail, o.name, rec.Code, rec.Body.String())
				}
				b := rec.Body.String()
				if !strings.Contains(b, wantWord) || (tool == "containment" && strings.Contains(b, saysForbiddenCall)) {
					t.Fatalf("seq %d %v: %s refusal does not name the task's cause (%s): %s", seq, trail, o.name, tool, b)
				}
			}
			if !isQuarantined(task) || !s.engine.IsPaused(task.ID) || s.engine.Started(task.ID) || task.lifecycleSnapshot().Queued {
				t.Fatalf("seq %d %v: the task can run: quarantined=%v paused=%v started=%v queued=%v",
					seq, trail, isQuarantined(task), s.engine.IsPaused(task.ID), s.engine.Started(task.ID), task.lifecycleSnapshot().Queued)
			}
			if ctx := s.engine.execContextFor(context.Background(), task.ID); ctx.Err() == nil {
				t.Fatalf("seq %d %v: the task got a live execution context", seq, trail)
			}
		}
	}
}
