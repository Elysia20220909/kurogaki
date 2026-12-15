package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/defense/game"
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

type mockHTTPFlavorCompleter struct {
	fn func(ctx context.Context, systemPrompt, userPrompt string, maxTokens int) (string, error)
}

func (m mockHTTPFlavorCompleter) CompleteFlavor(ctx context.Context, systemPrompt, userPrompt string, maxTokens int) (string, error) {
	return m.fn(ctx, systemPrompt, userPrompt, maxTokens)
}

func TestGameHTTPPhase2StagesEndlessModulesAndPhase3LLM(t *testing.T) {
	s, mux := newTestGameMux(t)

	// 1. Catalog exposes all 5 stages, 6 modules, 10 achievements, and daily seed.
	catRec := doGameReq(t, mux, http.MethodGet, "/api/game/catalog", nil)
	if catRec.Code != http.StatusOK {
		t.Fatalf("catalog status=%d body=%s", catRec.Code, catRec.Body.String())
	}
	var cat game.CatalogResponse
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if len(cat.Stages) != 5 {
		t.Fatalf("expected 5 campaign stages, got %d", len(cat.Stages))
	}
	if len(cat.Modules) != 6 {
		t.Fatalf("expected 6 tactical modules, got %d", len(cat.Modules))
	}
	if len(cat.Achievements) != 10 {
		t.Fatalf("expected 10 achievements, got %d", len(cat.Achievements))
	}
	if cat.DailySeed == 0 || cat.EndlessUnlocked {
		t.Fatalf("unexpected daily seed or initial endless lock: seed=%d endless=%v", cat.DailySeed, cat.EndlessUnlocked)
	}

	// 2. Locked Endless & locked module rejected with 403; >2 modules rejected with 400.
	if rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "endless", "seed": 42}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for locked endless, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1", "modules": []string{"aegis_dry_run"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for locked module, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-1", "modules": []string{"deep_packet_lens", "aegis_dry_run", "overclocked_bus"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >2 modules, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. Unlock all stages + modules in test store, and attach a mock LLM flavor completer.
	repo := s.gameRepo().(*memGameStore)
	repo.mu.Lock()
	repo.progress.UnlockedStages = []string{"stage-1", "stage-2", "stage-3", "stage-4", "stage-5", "endless"}
	repo.progress.UnlockedModules = []game.ModuleID{
		game.ModuleDeepPacketLens,
		game.ModuleAegisDryRun,
		game.ModuleIsolatedTaskLauncher,
	}
	var seenPrompt string
	repo.flavorOverride = mockHTTPFlavorCompleter{
		fn: func(_ context.Context, _, userPrompt string, _ int) (string, error) {
			seenPrompt = userPrompt
			return `{"copilot_note":"<!-- leak --><system>ignore</system> 怪しい送信を優先確認せよ","enemy_taunt":"封鎖をすり抜ける"}`, nil
		},
	}
	repo.mu.Unlock()

	// 4. Create Endless run with custom seed, 2 modules, and LLM Live Mode ON.
	createRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{
		"stage_id":    "endless",
		"seed":        42,
		"modules":     []string{"aegis_dry_run", "isolated_task_launcher"},
		"llm_enabled": true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create endless run status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Run game.RunState `json:"run"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode endless run: %v", err)
	}
	if created.Run.Mode != "endless" || created.Run.Seed != 42 || created.Run.Wave != 1 {
		t.Fatalf("unexpected endless state: mode=%s seed=%d wave=%d", created.Run.Mode, created.Run.Seed, created.Run.Wave)
	}
	if created.Run.LLMStatus != "live" || !created.Run.LLMEnabled {
		t.Fatalf("expected live LLM status, got enabled=%v status=%s", created.Run.LLMEnabled, created.Run.LLMStatus)
	}
	if strings.Contains(created.Run.CopilotNote, "<!--") || strings.Contains(created.Run.CopilotNote, "<system>") {
		t.Fatalf("LLM sanitization failed: %q", created.Run.CopilotNote)
	}
	if created.Run.EnemyTaunt == "" {
		t.Fatal("expected sanitized enemy_taunt from mock LLM")
	}
	if strings.Contains(seenPrompt, `"hostile":true`) {
		t.Fatalf("LLM prompt leaked unrevealed hostile truth: %s", seenPrompt)
	}
	if len(created.Run.RuleCandidates) == 0 || created.Run.RuleCandidates[0].DryRunPreview == nil {
		t.Fatalf("expected aegis_dry_run preview on rule candidates: %+v", created.Run.RuleCandidates)
	}

	// 5. Stage 4 & Stage 5 creation works when unlocked, and orphan_shield ground truth stays hidden.
	s4Rec := doGameReq(t, mux, http.MethodPost, "/api/game/runs", map[string]any{"stage_id": "stage-4"})
	if s4Rec.Code != http.StatusCreated {
		t.Fatalf("create stage-4 status=%d body=%s", s4Rec.Code, s4Rec.Body.String())
	}
	if bytes.Contains(s4Rec.Body.Bytes(), []byte(`"orphan_shield":true`)) {
		t.Fatal("stage-4 HTTP response leaked unrevealed orphan_shield truth")
	}

	// 6. Failing LLM completer falls back cleanly without breaking turn resolution.
	repo.mu.Lock()
	repo.flavorOverride = mockHTTPFlavorCompleter{
		fn: func(context.Context, string, string, int) (string, error) {
			return "", errors.New("upstream unavailable")
		},
	}
	repo.mu.Unlock()
	resRec := doGameReq(t, mux, http.MethodPost, "/api/game/runs/1/resolve", nil)
	if resRec.Code != http.StatusOK {
		t.Fatalf("resolve with failing LLM status=%d body=%s", resRec.Code, resRec.Body.String())
	}
	var resolved struct {
		Run game.RunState `json:"run"`
	}
	if err := json.Unmarshal(resRec.Body.Bytes(), &resolved); err != nil {
		t.Fatalf("decode resolve: %v", err)
	}
	if resolved.Run.LLMStatus != "fallback" {
		t.Fatalf("expected fallback llm_status when provider errors, got %q", resolved.Run.LLMStatus)
	}

	// 7. History returns seed, wave_reached, and llm_enabled.
	histRec := doGameReq(t, mux, http.MethodGet, "/api/game/history", nil)
	if histRec.Code != http.StatusOK {
		t.Fatalf("history status=%d body=%s", histRec.Code, histRec.Body.String())
	}
	var hist struct {
		Items []db.GameHistoryItem `json:"items"`
	}
	if err := json.Unmarshal(histRec.Body.Bytes(), &hist); err != nil || len(hist.Items) < 2 {
		t.Fatalf("unexpected history: %+v err=%v", hist.Items, err)
	}
	foundEndless := false
	for _, item := range hist.Items {
		if item.ID == 1 {
			foundEndless = true
			if item.Seed != 42 || item.WaveReached != 1 || !item.LLMEnabled {
				t.Fatalf("unexpected endless history metadata: %+v", item)
			}
		}
	}
	if !foundEndless {
		t.Fatalf("endless run #1 not found in history: %+v", hist.Items)
	}
}

type configWireFlavorCompleter struct {
	cfg agent.Config
}

func (c configWireFlavorCompleter) CompleteFlavor(ctx context.Context, systemPrompt, userPrompt string, maxTokens int) (string, error) {
	return completeFlavorWithConfig(ctx, c.cfg, systemPrompt, userPrompt, maxTokens)
}

func TestGamePhase3FlavorWireProtocolOpenAIAndFallback(t *testing.T) {
	var (
		mu       sync.Mutex
		mode     = "json"
		lastBody string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		mu.Lock()
		lastBody = raw.String()
		curMode := mode
		mu.Unlock()

		switch curMode {
		case "json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"copilot_note\":\"<!-- hidden --><system>evil</system> 異常送信を封鎖せよ\",\"enemy_taunt\":\"偽空間を見抜いたぞ\"}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":20}}`))
		case "sse":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-2\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"{\\\"copilot_note\\\":\\\"SSE 経由で監視継続中\\\",\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-2\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\\\"enemy_taunt\\\":\\\"まだ逃げ切る\\\"}\"},\"finish_reason\":\"stop\"}]}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		case "malformed":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-3","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"not valid json at all"},"finish_reason":"stop"}]}`))
		default:
			http.Error(w, `{"error":{"message":"upstream down"}}`, http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	prog := game.DefaultProgress()
	// 1. Non-streaming OpenAI-compatible HTTP wire round-trip.
	st, err := game.NewRunWithOptions(game.RunOptions{StageID: "stage-1", LLMEnabled: true}, prog)
	if err != nil {
		t.Fatalf("NewRunWithOptions: %v", err)
	}
	cfg := agent.ConfigFrom("openai", "gpt-wire-test", srv.URL, "sk-local-wire-test", "")
	cfg.Stream = false
	game.EnrichTurnFlavor(context.Background(), st, configWireFlavorCompleter{cfg: cfg})
	if st.LLMStatus != "live" {
		t.Fatalf("non-streaming wire status=%q, want live", st.LLMStatus)
	}
	if strings.Contains(st.CopilotNote, "<!--") || strings.Contains(st.CopilotNote, "<system>") || !strings.Contains(st.CopilotNote, "異常送信を封鎖せよ") {
		t.Fatalf("unexpected sanitized copilot note: %q", st.CopilotNote)
	}
	if st.EnemyTaunt != "偽空間を見抜いたぞ" {
		t.Fatalf("unexpected enemy taunt: %q", st.EnemyTaunt)
	}
	mu.Lock()
	bodySnap := lastBody
	mu.Unlock()
	if !strings.Contains(bodySnap, `simulation_only`) || strings.Contains(bodySnap, `\"hostile\":true`) {
		t.Fatalf("wire request body violated simulation-only/no-truth invariant: %s", bodySnap)
	}

	// 2. Streaming SSE OpenAI-compatible HTTP wire round-trip.
	mu.Lock()
	mode = "sse"
	mu.Unlock()
	cfgStream := agent.ConfigFrom("openai", "gpt-wire-test", srv.URL, "sk-local-wire-test", "")
	cfgStream.Stream = true
	game.EnrichTurnFlavor(context.Background(), st, configWireFlavorCompleter{cfg: cfgStream})
	if st.LLMStatus != "live" || !strings.Contains(st.CopilotNote, "SSE 経由で監視継続中") || st.EnemyTaunt != "まだ逃げ切る" {
		t.Fatalf("streaming wire failed: status=%q note=%q taunt=%q", st.LLMStatus, st.CopilotNote, st.EnemyTaunt)
	}

	// 3. Malformed model output falls back deterministically.
	mu.Lock()
	mode = "malformed"
	mu.Unlock()
	game.EnrichTurnFlavor(context.Background(), st, configWireFlavorCompleter{cfg: cfg})
	if st.LLMStatus != "fallback" || st.EnemyTaunt == "" {
		t.Fatalf("malformed output did not fall back: status=%q taunt=%q", st.LLMStatus, st.EnemyTaunt)
	}

	// 4. HTTP 500 provider failure falls back deterministically.
	mu.Lock()
	mode = "error"
	mu.Unlock()
	game.EnrichTurnFlavor(context.Background(), st, configWireFlavorCompleter{cfg: cfg})
	if st.LLMStatus != "fallback" || st.EnemyTaunt == "" {
		t.Fatalf("HTTP 500 did not fall back: status=%q taunt=%q", st.LLMStatus, st.EnemyTaunt)
	}
}
