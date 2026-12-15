package server

import (
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
)

// #207, the parts the existing table test leaves at one point each:
//   - for every entrypoint of the table, a body of any size over the 8 MiB limit (not only
//     limit+1), with the padding in any member, is refused with 413 and the handler never goes on;
//   - syncSSDatasource treats any body that is empty, blank or not valid JSON as empty and goes on
//     to the database (500 here), never 400 or 413.
// The helpers here are this file's own, so it also builds on the tree before #207 (pre-fix check).

func pbtpOversized(rng *rand.Rand, fields string) string {
	size := wantJSONBodyLimit + 1 + rng.IntN(256<<10)
	name := []string{"pad", "zz_unused", "_x"}[rng.IntN(3)]
	frame := `{` + fields + `"` + name + `":""}`
	ws := strings.Repeat(" ", rng.IntN(8))
	return ws + `{` + fields + `"` + name + `":"` + strings.Repeat("a", size-len(frame)-len(ws)) + `"}`
}

func pbtpServe(t *testing.T, label string, h http.HandlerFunc, r *http.Request) (w *httptest.ResponseRecorder) {
	t.Helper()
	w = httptest.NewRecorder()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("%s: handler went on past the body and panicked: %v", label, p)
		}
	}()
	h(w, r)
	return w
}

func TestPBTP207OversizedBodiesOfAnySizeAreRefused(t *testing.T) {
	noDB := func(t *testing.T) *Server { return newServerWithoutDatabase(t) }
	bare := func(*testing.T) *Server { return &Server{} }
	task := func(*testing.T) *Server {
		return &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
	}
	withAssets := func(t *testing.T) *Server {
		s := newServerWithoutDatabase(t)
		s.m.tasks = map[string]*Task{"t1": {ID: "t1"}}
		s.m.assets = s.m.pg.Assets()
		return s
	}
	withTraffic := func(*testing.T) *Server { return &Server{m: &Manager{traffic: &traffic.Traffic{}}} }
	type entry struct {
		name    string
		server  func(*testing.T) *Server
		handler func(*Server) http.HandlerFunc
		method  string
		target  string
		path    map[string]string
		fields  string
	}
	t1 := map[string]string{"id": "t1"}
	cases := []entry{
		{"setActive", bare, func(s *Server) http.HandlerFunc { return s.setActive }, http.MethodPost, "/api/active", nil, ""},
		{"control", task, func(s *Server) http.HandlerFunc { return s.control }, http.MethodPost, "/api/tasks/t1/control", t1, ""},
		{"controlIntent", task, func(s *Server) http.HandlerFunc { return s.controlIntent }, http.MethodPost, "/api/tasks/t1/intents/1/control", map[string]string{"id": "t1", "iid": "1"}, ""},
		{"setLLM", bare, func(s *Server) http.HandlerFunc { return s.setLLM }, http.MethodPut, "/api/llm", nil, ""},
		{"testLLM", bare, func(s *Server) http.HandlerFunc { return s.testLLM }, http.MethodPost, "/api/llm/test", nil, `"provider":"openai","base_url":"http://127.0.0.1:9",`},
		{"createTask", bare, func(s *Server) http.HandlerFunc { return s.createTask }, http.MethodPost, "/api/tasks", nil, ""},
		{"updateTaskLLMProfiles", task, func(s *Server) http.HandlerFunc { return s.updateTaskLLMProfiles }, http.MethodPut, "/api/tasks/t1/llm-profiles", t1, ""},
		{"taskScopeAdd", withAssets, func(s *Server) http.HandlerFunc { return s.taskScopeAdd }, http.MethodPost, "/api/tasks/t1/scope", t1, ""},
		{"patchFinding", bare, func(s *Server) http.HandlerFunc { return s.patchFinding }, http.MethodPatch, "/api/exploration/findings/1", map[string]string{"id": "1"}, ""},
		{"deleteTrafficHosts", withTraffic, func(s *Server) http.HandlerFunc { return s.deleteTrafficHosts }, http.MethodDelete, "/api/traffic/hosts", nil, ""},
		{"putSettings", bare, func(s *Server) http.HandlerFunc { return s.putSettings }, http.MethodPut, "/api/settings", nil, ""},
		{"testWebSearch", bare, func(s *Server) http.HandlerFunc { return s.testWebSearch }, http.MethodPost, "/api/settings/web-search/test", nil, `"web_search_backend":"none",`},
		{"chat", task, func(s *Server) http.HandlerFunc { return s.chat }, http.MethodPost, "/api/chat?task=t1", nil, ""},
		{"addGoal", task, func(s *Server) http.HandlerFunc { return s.addGoal }, http.MethodPost, "/api/tasks/t1/goals", t1, ""},
		{"editGoal", task, func(s *Server) http.HandlerFunc { return s.editGoal }, http.MethodPatch, "/api/tasks/t1/goals/1", map[string]string{"id": "t1", "gid": "1"}, ""},
		{"addConstraint", task, func(s *Server) http.HandlerFunc { return s.addConstraint }, http.MethodPost, "/api/tasks/t1/constraints", t1, ""},
		{"editConstraint", task, func(s *Server) http.HandlerFunc { return s.editConstraint }, http.MethodPatch, "/api/tasks/t1/constraints/1", map[string]string{"id": "t1", "cid": "1"}, ""},
		{"pgTestCustomTool", noDB, func(s *Server) http.HandlerFunc { return s.pgTestCustomTool }, http.MethodPost, "/api/tools/custom/test", nil, ""},
		{"notifyCreateChannel", noDB, func(s *Server) http.HandlerFunc { return s.notifyCreateChannel }, http.MethodPost, "/api/notify/channels", nil, ""},
		{"deleteCompany", noDB, func(s *Server) http.HandlerFunc { return s.deleteCompany }, http.MethodDelete, "/api/companies/1", map[string]string{"id": "1"}, ""},
		{"deleteAssets", noDB, func(s *Server) http.HandlerFunc { return s.deleteAssets }, http.MethodDelete, "/api/assets", nil, ""},
		{"insertAssets", noDB, func(s *Server) http.HandlerFunc { return s.insertAssets }, http.MethodPost, "/api/assets", nil, ""},
		{"syncSSDatasource", noDB, func(s *Server) http.HandlerFunc { return s.syncSSDatasource }, http.MethodPost, "/api/sync/scopesentry/datasource", nil, ""},
	}
	rng := rand.New(rand.NewPCG(207, 1))
	// Every entrypoint at least twice, in a seeded order, with a fresh size each time.
	var order []int
	for range 2 {
		order = append(order, rng.Perm(len(cases))...)
	}
	for _, i := range order {
		tc := cases[i]
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(pbtpOversized(rng, tc.fields)))
		for k, v := range tc.path {
			r.SetPathValue(k, v)
		}
		w := pbtpServe(t, tc.name, tc.handler(tc.server(t)), r)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s: status %d, want 413 (body %.200s)", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestPBTP207ScopeSentryDatasourceTreatsOtherBodiesAsEmpty(t *testing.T) {
	rng := rand.New(rand.NewPCG(207, 2))
	shapes := []func() string{
		func() string { return "" },
		func() string { return strings.Repeat([]string{" ", "\n", "\t", "\r\n"}[rng.IntN(4)], rng.IntN(64)) },
		func() string { return []string{"{", "[", "}", "nul", `{"a":`, `"unterminated`, "{]"}[rng.IntN(7)] },
		func() string {
			b := make([]byte, 1+rng.IntN(512))
			for i := range b {
				b[i] = byte(rng.IntN(256))
			}
			return string(b)
		},
		func() string { return "null" },
	}
	for iter := range 120 {
		body := shapes[rng.IntN(len(shapes))]()
		s := newServerWithoutDatabase(t)
		r := httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/datasource", strings.NewReader(body))
		w := pbtpServe(t, "syncSSDatasource", s.syncSSDatasource, r)
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("iter %d body %q: status %d, want 500 from the missing database (the body must be ignored)", iter, body, w.Code)
		}
	}
}
