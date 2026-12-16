package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Liminwall ICE (RFC 0009) HTTP enforcement gate and management endpoints.
// All endpoints sit behind requireAuth and are unreachable from agent tools or MCP.

var errICELockdownActive = locale.T("ABSOLUTE ICE 発動中：システムは緊急封鎖されています。管理者が復旧を承認するまで操作できません")

func isICELockdownExemptPath(p string) bool {
	switch p {
	case "/api/health",
		"/api/auth/status",
		"/api/auth/session",
		"/api/auth/login",
		"/api/auth/logout",
		"/api/ice/status",
		"/api/ice/decoys",
		"/api/ice/evidence",
		"/api/ice/recover":
		return true
	default:
		return false
	}
}

// iceGate enforces LEVEL 5 ABSOLUTE ICE: while emergency lockdown is active,
// every API request except health, auth sign-in/out, ICE status, and explicit
// human recovery fails closed with 503 Service Unavailable.
func (s *Server) iceGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.ice != nil && s.ice.IsLockedDown() && !isICELockdownExemptPath(r.URL.Path) {
			w.Header().Set("X-Liminwall-ICE-Level", "ABSOLUTE_ICE")
			writeErr(w, http.StatusServiceUnavailable, errICELockdownActive)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// haltAllTasksForLockdown pauses all active tasks, cancels in-flight chats,
// sends SIGKILL + lockdown to the remote runner, and preserves a post-quantum
// forensic evidence snapshot when LEVEL 5 ABSOLUTE ICE triggers.
func (s *Server) haltAllTasksForLockdown(reason string) {
	log.Printf(locale.T("[ice] LEVEL 5 ABSOLUTE ICE 発動: 全タスクを強制停止しシステムを封鎖しました（理由: %s）"), reason)
	if s.m != nil && s.engine != nil {
		for _, t := range s.m.List() {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
	}
	s.chatMu.Lock()
	for id, cancel := range s.chatCancel {
		if cancel != nil {
			cancel(agent.AbortPausedOnReload)
		}
		delete(s.chatCancel, id)
	}
	s.chatMu.Unlock()

	s.stopAllTaskRunners()
	if addr := strings.TrimSpace(os.Getenv(runner.AddrVar)); addr != "" {
		s.runnerSyncMu.Lock()
		stillLocked := s.ice == nil || s.ice.IsLockedDown()
		var killed int
		var err error
		if stillLocked {
			killed, err = runner.LockdownAll(addr)
		}
		s.runnerSyncMu.Unlock()
		if stillLocked {
			if err != nil {
				log.Printf("[ice] runner LockdownAll failed (%s): %v", addr, err)
			} else {
				log.Printf("[ice] runner LockdownAll engaged (%s): killed %d process group(s) and attributed process(es)", addr, killed)
			}
		}
	}

	if rec, err := s.preserveICEEvidence(ice.LevelAbsolute, "ABSOLUTE_ICE", "system", "", reason); err != nil {
		log.Printf("[ice] ABSOLUTE ICE evidence preservation failed: %v", err)
	} else if rec != nil {
		log.Printf("[ice] ABSOLUTE ICE evidence preserved: %s (encrypted=%t, sha256=%s)", rec.Filename, rec.Encrypted, rec.SHA256)
	}
}

var runnerLockdownSyncInterval = 3 * time.Second

// syncRunnerLockdownOnce re-asserts LEVEL 5 ABSOLUTE ICE lockdown on the remote
// runner if the server is currently locked down. LockdownAll is idempotent, so
// repeating it re-locks a runner container that restarted with ephemeral tmpfs.
func (s *Server) syncRunnerLockdownOnce() error {
	s.runnerSyncMu.Lock()
	defer s.runnerSyncMu.Unlock()
	if s.ice == nil || !s.ice.IsLockedDown() {
		return nil
	}
	addr := strings.TrimSpace(os.Getenv(runner.AddrVar))
	if addr == "" {
		return nil
	}
	_, err := runner.LockdownAll(addr)
	return err
}

// startRunnerLockdownResync runs a lightweight background loop while ctx is
// alive: zero network traffic in normal operation, and automatic re-locking
// within runnerLockdownSyncInterval whenever ABSOLUTE ICE is active (including
// across independent runner container restarts).
func (s *Server) startRunnerLockdownResync(ctx context.Context) {
	if ctx == nil || s.ice == nil {
		return
	}
	go func() {
		if s.ice.IsLockedDown() {
			if err := s.syncRunnerLockdownOnce(); err != nil {
				log.Printf("[ice] startup runner lockdown sync warning: %v", err)
			}
		}
		ticker := time.NewTicker(runnerLockdownSyncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if s.ice.IsLockedDown() {
					_ = s.syncRunnerLockdownOnce()
				}
			}
		}
	}()
}

func hasForwardingHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, h := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP"} {
		if strings.TrimSpace(r.Header.Get(h)) != "" {
			return true
		}
	}
	return false
}

// observeProxyHeaders detects reverse-proxy forwarding headers arriving while
// LIMINWALL_TRUSTED_PROXIES is empty and records the proxy peer IP so operators
// receive an immediate runtime warning in logs and the ICE console.
func (s *Server) observeProxyHeaders(r *http.Request) {
	if len(TrustedProxies) > 0 || !hasForwardingHeaders(r) {
		return
	}
	peer := remoteHost(r.RemoteAddr)
	s.proxyWarnMu.Lock()
	s.untrustedProxyHeadersSeen++
	count := s.untrustedProxyHeadersSeen
	if peer != "" {
		s.untrustedProxyLastPeer = peer
	}
	s.proxyWarnMu.Unlock()
	if count == 1 {
		log.Printf(locale.T("[ice] 警告: 信頼プロキシ（%s）が未設定のまま転送ヘッダー（X-Forwarded-For 等）を受信しました（接続元: %s）。リバースプロキシ配下で運用している場合は %s=%s を設定してください"),
			TrustedProxiesVar, peer, TrustedProxiesVar, peer)
	}
}

func (s *Server) untrustedProxyStats() (uint64, string) {
	s.proxyWarnMu.Lock()
	defer s.proxyWarnMu.Unlock()
	return s.untrustedProxyHeadersSeen, s.untrustedProxyLastPeer
}

type iceStatusResponse struct {
	ice.Snapshot
	TrustedProxiesConfigured  bool                 `json:"trusted_proxies_configured"`
	TrustedProxyCount         int                  `json:"trusted_proxy_count"`
	UntrustedProxyHeadersSeen uint64               `json:"untrusted_proxy_headers_seen"`
	UntrustedProxyPeer        string               `json:"untrusted_proxy_peer,omitempty"`
	RunnerConfigured          bool                 `json:"runner_configured"`
	RunnerResyncActive        bool                 `json:"runner_resync_active"`
	RunnerObserver            RunnerObserverStatus `json:"runner_observer"`
	PQEvidenceConfigured      bool                 `json:"pq_evidence_configured"`
	PQEvidenceSuite           string               `json:"pq_evidence_suite,omitempty"`
	PQEvidenceSource          string               `json:"pq_evidence_source"`
	PQEvidenceRequired        bool                 `json:"pq_evidence_required"`
	EvidenceCount             int                  `json:"evidence_count"`
	RecentEvidence            []ICEEvidenceRecord  `json:"recent_evidence"`
}

func (s *Server) iceStatusPayload() iceStatusResponse {
	pqReady, pqSuite, pqSource, pqRequired := s.icePQEvidenceStatus()
	evidence := s.listICEEvidence()
	recentEv := evidence
	if len(recentEv) > 20 {
		recentEv = recentEv[:20]
	}
	untrustedCount, untrustedPeer := s.untrustedProxyStats()
	runnerConfigured := strings.TrimSpace(os.Getenv(runner.AddrVar)) != ""
	return iceStatusResponse{
		Snapshot:                  s.ice.Snapshot(),
		TrustedProxiesConfigured:  len(TrustedProxies) > 0,
		TrustedProxyCount:         len(TrustedProxies),
		UntrustedProxyHeadersSeen: untrustedCount,
		UntrustedProxyPeer:        untrustedPeer,
		RunnerConfigured:          runnerConfigured,
		RunnerResyncActive:        runnerConfigured,
		RunnerObserver:            s.runnerObs.snapshot(),
		PQEvidenceConfigured:      pqReady,
		PQEvidenceSuite:           pqSuite,
		PQEvidenceSource:          pqSource,
		PQEvidenceRequired:        pqRequired,
		EvidenceCount:             len(evidence),
		RecentEvidence:            recentEv,
	}
}

// GET /api/ice/status
func (s *Server) iceStatus(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil {
		writeErr(w, 503, locale.T("ICE エンジンが初期化されていません"))
		return
	}
	writeJSON(w, 200, s.iceStatusPayload())
}

type iceRevokeSessionRequest struct {
	JTI     string `json:"jti"`
	Current bool   `json:"current"`
	Shadow  bool   `json:"shadow"`
	Reason  string `json:"reason"`
}

// POST /api/ice/sessions/revoke — LEVEL 3 RED ICE (Credential Kill + Session Ejection).
// When shadow is true, the revoked session is also banished into the Liminal Mirror Hall.
func (s *Server) iceRevokeSession(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil {
		writeErr(w, 503, locale.T("ICE エンジンが初期化されていません"))
		return
	}
	var req iceRevokeSessionRequest
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	jti := strings.TrimSpace(req.JTI)
	var exp time.Time
	if jti == "" && req.Current {
		jti = sessionJTIFromContext(r.Context())
		exp = sessionExpFromContext(r.Context())
	}
	if jti == "" {
		writeErr(w, 400, locale.T("失効させるセッションの jti を指定してください（または current: true）"))
		return
	}
	if req.Shadow {
		if lim := s.ice.Liminal(); lim != nil {
			lim.TrapShadowSession(jti, exp)
		}
	}
	ejected, err := s.ice.RevokeSession(jti, req.Reason, "admin", exp)
	if err != nil {
		log.Printf("[ice] RED ICE revocation persistence warning for %s: %v", jti, err)
	}
	writeJSON(w, 200, map[string]any{
		"ok":              true,
		"level":           "RED_ICE",
		"jti":             jti,
		"shadow":          req.Shadow,
		"ejected_streams": ejected,
	})
}

type iceLockdownRequest struct {
	Confirm string `json:"confirm"`
	Reason  string `json:"reason"`
}

// POST /api/ice/lockdown — LEVEL 5 ABSOLUTE ICE (Persistent System Emergency Lockdown).
func (s *Server) iceLockdown(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil {
		writeErr(w, 503, locale.T("ICE エンジンが初期化されていません"))
		return
	}
	var req iceLockdownRequest
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	if strings.TrimSpace(req.Confirm) != "LOCKDOWN" {
		writeErr(w, 400, locale.T("緊急封鎖を発動するには confirm に \"LOCKDOWN\" を指定してください"))
		return
	}
	if err := s.ice.Lockdown(req.Reason, "admin"); err != nil {
		log.Printf("[ice] ABSOLUTE ICE persistence warning: %v", err)
	}
	writeJSON(w, 200, s.iceStatusPayload())
}

type iceRecoverRequest struct {
	Confirm string `json:"confirm"`
	Reason  string `json:"reason"`
}

// POST /api/ice/recover — Explicit Human Authority recovery from LEVEL 5 ABSOLUTE ICE.
func (s *Server) iceRecover(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil {
		writeErr(w, 503, locale.T("ICE エンジンが初期化されていません"))
		return
	}
	var req iceRecoverRequest
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	if strings.TrimSpace(req.Confirm) != "RECOVER" {
		writeErr(w, 400, locale.T("緊急封鎖を解除するには confirm に \"RECOVER\" を指定してください"))
		return
	}
	if err := s.ice.Recover("admin", req.Reason); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if addr := strings.TrimSpace(os.Getenv(runner.AddrVar)); addr != "" {
		s.runnerSyncMu.Lock()
		unlocked := !s.ice.IsLockedDown()
		var unlockErr error
		if unlocked {
			unlockErr = runner.Unlock(addr)
		}
		s.runnerSyncMu.Unlock()
		if unlocked && unlockErr != nil {
			log.Printf("[ice] runner Unlock warning (%s): %v", addr, unlockErr)
		}
	}
	log.Print(locale.T("[ice] 管理者の承認により ABSOLUTE ICE 緊急封鎖を解除しました"))
	writeJSON(w, 200, s.iceStatusPayload())
}
