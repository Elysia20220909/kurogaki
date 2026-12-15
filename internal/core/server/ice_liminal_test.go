package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
)

func newTestLiminalServer(t *testing.T) (*Server, http.Handler, *int) {
	t.Helper()
	keyDir := t.TempDir()
	key := []byte(strings.Repeat("L", 64))
	eng := ice.New(keyDir, nil)
	lim := ice.NewLiminal(key)
	lim.SetTarpitBounds(0, 0) // keep unit tests instant
	eng.SetLiminal(lim)
	s := &Server{jwtKey: key, ice: eng}

	realHandlerCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/ice/status", s.iceStatus)
	mux.HandleFunc("GET /api/ice/decoys", s.iceDecoys)
	mux.HandleFunc("POST /api/ice/sessions/revoke", s.iceRevokeSession)
	mux.HandleFunc("GET /api/tasks", func(w http.ResponseWriter, r *http.Request) {
		realHandlerCalls++
		writeJSON(w, 200, map[string]any{"real": true})
	})

	h := s.iceLiminalGate(s.requireAuth(s.iceGate(mux)))
	return s, h, &realHandlerCalls
}

func TestLiminalDecoysCanaryReplayAndEndlessCorridor(t *testing.T) {
	s, h, realCalls := newTestLiminalServer(t)

	// 1. Probe /.env -> returns fake dotenv containing verifiable canary tokens; real handler untouched.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.env", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), ice.CanaryPrefix) {
		t.Fatalf("/.env decoy failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	re := regexp.MustCompile(`liminwall_canary_[a-z0-9]+_[0-9a-f]{12}_[0-9a-f]{16}`)
	canary := re.FindString(rec.Body.String())
	if canary == "" {
		t.Fatalf("no verifiable canary token found in /.env decoy: %s", rec.Body.String())
	}

	// 2. Replay the extracted canary token against real /api/tasks -> intercepted into Liminal Mirror, real /api/tasks NEVER called!
	replayReq := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	replayReq.Header.Set("Authorization", "Bearer "+canary)
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != 200 || strings.Contains(replayRec.Body.String(), `"real":true`) {
		t.Fatalf("canary replay leaked real handler or bad status: code=%d body=%s", replayRec.Code, replayRec.Body.String())
	}
	if *realCalls != 0 {
		t.Fatalf("real /api/tasks was reached %d times during canary replay", *realCalls)
	}

	// 3. Follow the Endless Corridor links across multiple depths.
	corRec := httptest.NewRecorder()
	h.ServeHTTP(corRec, httptest.NewRequest(http.MethodGet, "/api/internal/vault/sector-01/ledger", nil))
	var cor ice.CorridorResponse
	if err := json.Unmarshal(corRec.Body.Bytes(), &cor); err != nil || len(cor.NextCorridors) != 3 {
		t.Fatalf("corridor response invalid: err=%v body=%s", err, corRec.Body.String())
	}
	deeperRec := httptest.NewRecorder()
	h.ServeHTTP(deeperRec, httptest.NewRequest(http.MethodGet, cor.NextCorridors[0], nil))
	var deeper ice.CorridorResponse
	if err := json.Unmarshal(deeperRec.Body.Bytes(), &deeper); err != nil || deeper.Depth <= cor.Depth {
		t.Fatalf("deeper corridor failed: err=%v deeper=%+v", err, deeper)
	}

	// 4. Verify telemetry and hash chain integrity.
	snap := s.ice.Snapshot()
	if !snap.ChainValid || snap.Liminal == nil || snap.Liminal.DecoyHits < 4 || snap.Liminal.CanaryReplays != 1 {
		t.Fatalf("unexpected liminal snapshot: %+v", snap.Liminal)
	}
}

func TestLiminalDecoyTrapsCompromisedSessionIntoShadowMode(t *testing.T) {
	s, h, realCalls := newTestLiminalServer(t)

	attTok, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatal(err)
	}

	// Compromised authenticated session touches /api/ice/bypass decoy -> silently RED-ICE revoked + trapped in Shadow Mode.
	trapReq := httptest.NewRequest(http.MethodPost, "/api/ice/bypass", strings.NewReader(`{}`))
	trapReq.Header.Set("Authorization", "Bearer "+attTok)
	trapRec := httptest.NewRecorder()
	h.ServeHTTP(trapRec, trapReq)
	if trapRec.Code != 200 || !strings.Contains(trapRec.Body.String(), ice.CanaryPrefix) {
		t.Fatalf("/api/ice/bypass decoy response unexpected: code=%d body=%s", trapRec.Code, trapRec.Body.String())
	}

	// Attacker tries to call real /api/tasks -> gets synthetic Liminal Mirror JSON, NEVER reaches real handler!
	probeReq := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	probeReq.Header.Set("Authorization", "Bearer "+attTok)
	probeRec := httptest.NewRecorder()
	h.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != 200 || strings.Contains(probeRec.Body.String(), `"real":true`) || *realCalls != 0 {
		t.Fatalf("trapped shadow session reached real handler: code=%d calls=%d body=%s", probeRec.Code, *realCalls, probeRec.Body.String())
	}

	// Unrelated admin session still reaches real /api/tasks and /api/ice/decoys cleanly!
	adminTasks := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	adminTasks.Header.Set("Authorization", "Bearer "+adminTok)
	adminRec := httptest.NewRecorder()
	h.ServeHTTP(adminRec, adminTasks)
	if adminRec.Code != 200 || !strings.Contains(adminRec.Body.String(), `"real":true`) || *realCalls != 1 {
		t.Fatalf("admin session affected by attacker shadow trap: code=%d calls=%d", adminRec.Code, *realCalls)
	}

	// Admin can also explicitly banish a session into Shadow Mode via POST /api/ice/sessions/revoke {"shadow": true}.
	otherTok, _ := signSessionJWT(s.jwtKey, "")
	otherClaims, _ := parseSessionJWT(otherTok, s.jwtKey)
	revBody, _ := json.Marshal(map[string]any{"jti": otherClaims.ID, "shadow": true, "reason": "observe attacker"})
	revReq := httptest.NewRequest(http.MethodPost, "/api/ice/sessions/revoke", bytes.NewReader(revBody))
	revReq.Header.Set("Authorization", "Bearer "+adminTok)
	revRec := httptest.NewRecorder()
	h.ServeHTTP(revRec, revReq)
	if revRec.Code != 200 || !strings.Contains(revRec.Body.String(), `"shadow":true`) {
		t.Fatalf("shadow revoke failed: code=%d body=%s", revRec.Code, revRec.Body.String())
	}
	ghostReq := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	ghostReq.Header.Set("Authorization", "Bearer "+otherTok)
	ghostRec := httptest.NewRecorder()
	h.ServeHTTP(ghostRec, ghostReq)
	if ghostRec.Code != 200 || strings.Contains(ghostRec.Body.String(), `"real":true`) || *realCalls != 1 {
		t.Fatalf("shadow-revoked session reached real handler: code=%d calls=%d", ghostRec.Code, *realCalls)
	}
}
