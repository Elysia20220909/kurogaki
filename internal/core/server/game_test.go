package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Elysia20220909/kurogaki/internal/containment/ice"
	"github.com/Elysia20220909/kurogaki/internal/core/db"
	"github.com/Elysia20220909/kurogaki/internal/defense/game"
)

func newTestGameMux(t *testing.T) (*Server, *http.ServeMux) {
	t.Helper()
	iceEng := ice.New(t.TempDir(), nil)
	s := &Server{ice: iceEng}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/game/catalog", s.gameCatalog)
	mux.HandleFunc("POST /api/game/runs", s.gameCreateRun)
	mux.HandleFunc("GET /api/game/runs/{id}", s.gameGetRun)
	mux.HandleFunc("POST /api/game/runs/{id}/action", s.gameApplyAction)
	mux.HandleFunc("POST /api/game/runs/{id}/interrupt", s.gameAnswerInterrupt)
	mux.HandleFunc("POST /api/game/runs/{id}/resolve", s.gameResolveTurn)
	mux.HandleFunc("GET /api/game/history", s.gameHistory)
	return s, mux
}

func doGameReq(t *testing.T, mux http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestGameDefenseOnlyAllowlistAndTraversalGuard(t *testing.T) {
	if !defenseOnlyAllowed("/api/game/catalog") || !defenseOnlyAllowed("/api/game/runs/1/action") {
		t.Fatal("expected /api/game/* to be allowed in defense-only build (RFC 0003 / RFC 0011)")
	}
	if defenseOnlyAllowed("/api/game/../tasks") {
		t.Fatal("path traversal out of /api/game must be rejected")
	}
}

func TestGameHTTPEndToEndStage1AndStrictIsolationFromProdICE(t *testing.T) {
	s, mux := newTestGameMux(t)

	// 1. Catalog lists stage-1 unlocked and stage-2 locked initially.
	catRec := doGameReq(t, mux, http.MethodGet, "/api/game/catalog", nil)
	if catRec.Code != http.StatusOK {
		t.Fatalf("catalog status=%d body=%s", catRec.Code, catRec.Body.String())
	}
	var cat game.CatalogResponse
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if !cat.SimulationOnly || len(cat.Stages) < 3 || !cat.Stages[0].Unlocked || cat.Stages[1].Unlocked {
		t.Fatalf("unexpected catalog state: %+v", cat.Stages)
	}

	// 2. Starting locked stage-2 fails with 403; unknown fields fail with 400.
	lockedRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-2"})
	if lockedRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for locked stage-2, got %d", lockedRec.Code)
	}
	unkRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1", "cheat": true})
	if unkRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d", unkRec.Code)
	}

	// 3. Create stage-1 run and verify PublicView hides enemy ground truth.
	createRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create run status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	if bytes.Contains(createRec.Body.Bytes(), []byte(`"hostile":true`)) {
		t.Fatal("HTTP response leaked unrevealed hostile truth")
	}
	var created struct {
		Run game.RunState `json:"run"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.Run.RunID != 1 {
		t.Fatalf("expected run_id=1, got %d", created.Run.RunID)
	}

	// 4. Trigger ABSOLUTE ICE inside the game run and prove production s.ice stays 100% untouched!
	absRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/action", map[string]any{
		"action":  "absolute_ice",
		"confirm": "LOCKDOWN",
	})
	if absRec.Code != http.StatusOK {
		t.Fatalf("absolute_ice action status=%d body=%s", absRec.Code, absRec.Body.String())
	}
	if s.ice.IsLockedDown() {
		t.Fatal("SECURITY VIOLATION: in-game ABSOLUTE ICE mutated production ice.Engine lockdown!")
	}
	if st := s.ice.Snapshot(); len(st.RecentEvents) != 0 {
		t.Fatalf("SECURITY VIOLATION: in-game action leaked events into production ice.Engine: %+v", st.RecentEvents)
	}

	// 5. History records the finished run (ABSOLUTE_SURVIVAL does not unlock stage-2).
	histRec := doGameReq(t, mux, http.MethodGet, "/api/game/history", nil)
	if histRec.Code != http.StatusOK {
		t.Fatalf("history status=%d", histRec.Code)
	}
	var hist struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(histRec.Body.Bytes(), &hist); err != nil || len(hist.Items) != 1 {
		t.Fatalf("expected 1 history item, got %+v err=%v", hist.Items, err)
	}
}

func TestGameConcurrentActionsSerializeAP(t *testing.T) {
	_, mux := newTestGameMux(t)
	createRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create run failed: %d", createRec.Code)
	}

	// Two concurrent 2-AP actions against a 3-AP turn: strictly 1 succeeds (200), 1 fails (409).
	var wg sync.WaitGroup
	codes := make([]int, 2)
	targets := []string{"sess-ops", "sess-billing"}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/action", map[string]any{
				"action":    "shadow_mirror",
				"target_id": targets[idx],
			})
			codes[idx] = rec.Code
		}(i)
	}
	wg.Wait()

	okCnt, conflictCnt := 0, 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCnt++
		} else if c == http.StatusConflict {
			conflictCnt++
		}
	}
	if okCnt != 1 || conflictCnt != 1 {
		t.Fatalf("expected exactly 1 OK and 1 Conflict on concurrent 2-AP actions, got codes=%v", codes)
	}
}

func TestGameHTTPResolveAndInterruptRoundTrip(t *testing.T) {
	_, mux := newTestGameMux(t)

	createRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create run status=%d body=%s", createRec.Code, createRec.Body.String())
	}

	// Resolve Turn 1 -> schedules Turn 2 Judgment interrupt via JSON-cloned store (must not panic on TriggeredInterrupts).
	resRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/resolve", nil)
	if resRec.Code != http.StatusOK {
		t.Fatalf("resolve status=%d body=%s", resRec.Code, resRec.Body.String())
	}
	var resolved struct {
		Run game.RunState `json:"run"`
	}
	if err := json.Unmarshal(resRec.Body.Bytes(), &resolved); err != nil {
		t.Fatalf("decode resolve response: %v", err)
	}
	if resolved.Run.Phase != game.PhaseInterrupt || resolved.Run.PendingInterrupt == nil {
		t.Fatalf("expected INTERRUPT phase after T1 resolve, got phase=%s intr=%+v", resolved.Run.Phase, resolved.Run.PendingInterrupt)
	}
	if resolved.Run.PendingInterrupt.RemainingMs == nil || *resolved.Run.PendingInterrupt.RemainingMs <= 0 {
		t.Fatalf("expected positive server remaining_ms, got %+v", resolved.Run.PendingInterrupt)
	}
	if resolved.Run.PendingInterrupt.Expected != "" {
		t.Fatalf("HTTP response leaked interrupt expected answer: %+v", resolved.Run.PendingInterrupt)
	}

	// Reloading the run via GET returns server-computed remaining_ms.
	getRec := doGameReq(t, mux, http.MethodGet, "/api/game/runs/1", nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get run status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var loaded struct {
		Run game.RunState `json:"run"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &loaded); err != nil {
		t.Fatalf("decode get run: %v", err)
	}
	if loaded.Run.PendingInterrupt == nil || loaded.Run.PendingInterrupt.RemainingMs == nil {
		t.Fatalf("expected remaining_ms on GET /runs/1, got %+v", loaded.Run.PendingInterrupt)
	}

	// Answering interrupt returns COMMAND phase with correct feedback.
	intRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/interrupt", map[string]any{
		"choice":     "deny",
		"elapsed_ms": 1500,
	})
	if intRec.Code != http.StatusOK {
		t.Fatalf("interrupt status=%d body=%s", intRec.Code, intRec.Body.String())
	}
	var answered struct {
		Run    game.RunState        `json:"run"`
		Result game.InterruptResult `json:"result"`
	}
	if err := json.Unmarshal(intRec.Body.Bytes(), &answered); err != nil {
		t.Fatalf("decode interrupt response: %v", err)
	}
	if !answered.Result.Correct || answered.Run.Phase != game.PhaseCommand {
		t.Fatalf("expected correct interrupt & COMMAND phase, got result=%+v phase=%s", answered.Result, answered.Run.Phase)
	}
}

func TestGameRoutesEnforceAuthAndProductionICEGateViaHandler(t *testing.T) {
	eng := ice.New(t.TempDir(), nil)
	s := &Server{
		jwtKey: []byte(strings.Repeat("G", 64)),
		ice:    eng,
	}
	h := s.Handler()

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/game/catalog", ""},
		{http.MethodPost, "/api/game/runs", `{"stage_id":"stage-1"}`},
		{http.MethodGet, "/api/game/runs/1", ""},
		{http.MethodPost, "/api/game/runs/1/action", `{"action":"cert_inspect","target_id":"sess-ops"}`},
		{http.MethodPost, "/api/game/runs/1/interrupt", `{"choice":"deny","elapsed_ms":1000}`},
		{http.MethodPost, "/api/game/runs/1/resolve", `{}`},
		{http.MethodGet, "/api/game/history", ""},
	}

	// 1. Unauthenticated requests to every /api/game/* route MUST fail with 401.
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		if rt.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401 (body=%s)", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}

	// 2. Valid admin JWT succeeds through s.Handler() (including defenseOnlyGate).
	tok, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatalf("signSessionJWT: %v", err)
	}
	doAuth := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := doAuth(http.MethodGet, "/api/game/catalog", ""); rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /api/game/catalog = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if rec := doAuth(http.MethodPost, "/api/game/runs", `{"stage_id":"stage-1"}`); rec.Code != http.StatusCreated {
		t.Fatalf("authenticated POST /api/game/runs = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	if rec := doAuth(http.MethodGet, "/api/game/history", ""); rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /api/game/history = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// 3. During production ABSOLUTE ICE lockdown, every /api/game/* route MUST return 503.
	if err := eng.Lockdown("test lockdown", "admin"); err != nil {
		t.Fatalf("eng.Lockdown: %v", err)
	}
	for _, rt := range routes {
		rec := doAuth(rt.method, rt.path, rt.body)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("during ICE lockdown %s %s = %d, want 503 (body=%s)", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}

	// 4. After ICE recovery, /api/game/catalog resumes 200.
	if err := eng.Recover("admin", "test recover"); err != nil {
		t.Fatalf("eng.Recover: %v", err)
	}
	if rec := doAuth(http.MethodGet, "/api/game/catalog", ""); rec.Code != http.StatusOK {
		t.Fatalf("after ICE recover GET /api/game/catalog = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestGameCreateRunEnforcesActiveRunCap(t *testing.T) {
	_, mux := newTestGameMux(t)
	for i := 0; i < db.MaxActiveGameRuns; i++ {
		rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create run %d/%d = %d, want 201 (%s)", i+1, db.MaxActiveGameRuns, rec.Code, rec.Body.String())
		}
	}
	// Exceeding active cap returns 429.
	overRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
	if overRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when active runs reach %d, got %d (%s)", db.MaxActiveGameRuns, overRec.Code, overRec.Body.String())
	}
	// Finishing one run frees a slot.
	finRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/action", map[string]any{
		"action":  "absolute_ice",
		"confirm": "LOCKDOWN",
	})
	if finRec.Code != http.StatusOK {
		t.Fatalf("finish run 1 = %d (%s)", finRec.Code, finRec.Body.String())
	}
	afterRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1"})
	if afterRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 after finishing 1 active run, got %d (%s)", afterRec.Code, afterRec.Body.String())
	}
}
