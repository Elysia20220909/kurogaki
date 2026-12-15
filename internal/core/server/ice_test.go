package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
)

func newTestICEServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	keyDir := t.TempDir()
	key := []byte(strings.Repeat("K", 64))
	eng := ice.New(keyDir, nil)
	s := &Server{
		jwtKey: key,
		ice:    eng,
	}
	// Mount a minimal mux matching production's middleware order: requireAuth -> iceGate -> routes.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/ice/status", s.iceStatus)
	mux.HandleFunc("POST /api/ice/sessions/revoke", s.iceRevokeSession)
	mux.HandleFunc("POST /api/ice/lockdown", s.iceLockdown)
	mux.HandleFunc("POST /api/ice/recover", s.iceRecover)
	mux.HandleFunc("GET /api/protected", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "jti": sessionJTIFromContext(r.Context())})
	})
	mux.HandleFunc("GET /api/live-stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	return s, s.requireAuth(s.iceGate(mux)), keyDir
}

func TestRedICESessionKillAntiReentryAndLiveStreamEjection(t *testing.T) {
	s, h, _ := newTestICEServer(t)

	tokAttacker, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatal(err)
	}
	tokAdmin, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatal(err)
	}
	attClaims, ok := parseSessionJWT(tokAttacker, s.jwtKey)
	if !ok || attClaims.ID == "" {
		t.Fatalf("signSessionJWT must emit a non-empty jti: ok=%v claims=%+v", ok, attClaims)
	}

	// Attacker opens a live streaming connection.
	streamStarted := make(chan struct{})
	streamDone := make(chan error, 1)
	streamMux := http.NewServeMux()
	streamMux.HandleFunc("GET /api/live-stream", func(w http.ResponseWriter, r *http.Request) {
		close(streamStarted)
		<-r.Context().Done()
		streamDone <- r.Context().Err()
	})
	streamHandler := s.requireAuth(s.iceGate(streamMux))
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/api/live-stream", nil)
		req.Header.Set("Authorization", "Bearer "+tokAttacker)
		streamHandler.ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("attacker stream did not start")
	}

	// Admin invokes LEVEL 3 RED ICE on attacker's JTI.
	body, _ := json.Marshal(map[string]any{"jti": attClaims.ID, "reason": "compromised token"})
	req := httptest.NewRequest(http.MethodPost, "/api/ice/sessions/revoke", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tokAdmin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Live stream must terminate immediately (Session Ejection).
	select {
	case cerr := <-streamDone:
		if cerr == nil {
			t.Fatal("expected stream context cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("attacker live stream was not ejected by RED ICE")
	}

	// Subsequent requests with revoked token must be rejected with 401 (Anti-Reentry).
	reentry := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	reentry.Header.Set("Authorization", "Bearer "+tokAttacker)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, reentry)
	if rec2.Code != 401 {
		t.Fatalf("revoked token re-entry status=%d, want 401", rec2.Code)
	}

	// Admin's own session stays unaffected (Least Privilege / scope isolation).
	adminReq := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	adminReq.Header.Set("Authorization", "Bearer "+tokAdmin)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, adminReq)
	if rec3.Code != 200 {
		t.Fatalf("unrelated admin session blocked: status=%d", rec3.Code)
	}
}

func TestAbsoluteICELockdownGateAndHumanRecovery(t *testing.T) {
	s, h, keyDir := newTestICEServer(t)
	tok, err := signSessionJWT(s.jwtKey, "")
	if err != nil {
		t.Fatal(err)
	}

	// Confirm guard: missing/wrong confirm must be rejected with 400.
	badReq := httptest.NewRequest(http.MethodPost, "/api/ice/lockdown", strings.NewReader(`{"confirm":"NO","reason":"test"}`))
	badReq.Header.Set("Authorization", "Bearer "+tok)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != 400 {
		t.Fatalf("wrong confirm status=%d, want 400", badRec.Code)
	}

	// Trigger LEVEL 5 ABSOLUTE ICE.
	lockReq := httptest.NewRequest(http.MethodPost, "/api/ice/lockdown", strings.NewReader(`{"confirm":"LOCKDOWN","reason":"intrusion drill"}`))
	lockReq.Header.Set("Authorization", "Bearer "+tok)
	lockRec := httptest.NewRecorder()
	h.ServeHTTP(lockRec, lockReq)
	if lockRec.Code != 200 {
		t.Fatalf("lockdown status=%d body=%s", lockRec.Code, lockRec.Body.String())
	}

	// Normal API routes fail closed with 503 Service Unavailable.
	blockedReq := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	blockedReq.Header.Set("Authorization", "Bearer "+tok)
	blockedRec := httptest.NewRecorder()
	h.ServeHTTP(blockedRec, blockedReq)
	if blockedRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("protected route during lockdown status=%d, want 503", blockedRec.Code)
	}

	// Health reports ice_lockdown=true; /api/ice/status stays readable to admin.
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if healthRec.Code != 200 || !strings.Contains(healthRec.Body.String(), `"ice_lockdown":true`) {
		t.Fatalf("health during lockdown: code=%d body=%s", healthRec.Code, healthRec.Body.String())
	}

	// Persistent lockdown file exists on disk in keyDir.
	info, exists, err := ice.ReadLockdownFile(keyDir)
	if err != nil || !exists || !info.Active {
		t.Fatalf("lockdown file not persisted: info=%+v exists=%v err=%v", info, exists, err)
	}

	// Recovery requires explicit "RECOVER" confirmation.
	badRecov := httptest.NewRequest(http.MethodPost, "/api/ice/recover", strings.NewReader(`{"confirm":"no"}`))
	badRecov.Header.Set("Authorization", "Bearer "+tok)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, badRecov)
	if recBad.Code != 400 {
		t.Fatalf("wrong recover confirm status=%d, want 400", recBad.Code)
	}

	recovReq := httptest.NewRequest(http.MethodPost, "/api/ice/recover", strings.NewReader(`{"confirm":"RECOVER","reason":"cleared"}`))
	recovReq.Header.Set("Authorization", "Bearer "+tok)
	recovRec := httptest.NewRecorder()
	h.ServeHTTP(recovRec, recovReq)
	if recovRec.Code != 200 {
		t.Fatalf("recover status=%d body=%s", recovRec.Code, recovRec.Body.String())
	}

	// Normal routes work again after explicit human recovery.
	okReq := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	okReq.Header.Set("Authorization", "Bearer "+tok)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != 200 {
		t.Fatalf("protected route after recover status=%d, want 200", okRec.Code)
	}
}
