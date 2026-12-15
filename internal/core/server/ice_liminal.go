package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Liminwall ICE Liminal Deception Gate (RFC 0009):
//   1. Intercepts built-in decoy paths (/.env, /.git/config, /backup.sql,
//      /api/debug/*, /api/internal/admin/dump, /api/ice/bypass, and infinite
//      Liminal Endless Corridors /api/internal/vault/*, /api/debug/corridor/*, /api/shadow/*).
//   2. Detects verifiable canary tokens (liminwall_canary_...) replayed via Bearer,
//      X-API-Key, cookie, or query string (Cross-Session Correlation).
//   3. Intercepts sessions banished into Shadow Mode (Ghost Session / Mirror Hall)
//      after RED ICE revocation so they never reach real handlers.
//
// Strictly defensive (No Hack Back): never returns harmful payloads, never reads
// real secrets or DB rows, and bounds tarpit concurrency to prevent DoS.

func extractCandidateCredentials(r *http.Request) []string {
	var out []string
	if tok := extractToken(r); tok != "" {
		out = append(out, tok)
	}
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		out = append(out, k)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
		out = append(out, q)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("api_key")); q != "" {
		out = append(out, q)
	}
	return out
}

// iceLiminalGate wraps both /api/ (outside requireAuth) and root web routes so
// decoys, canary replays, and shadow-trapped sessions are caught before touching
// any real handler.
func (s *Server) iceLiminalGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.observeProxyHeaders(r)
		if s.ice == nil {
			next.ServeHTTP(w, r)
			return
		}
		lim := s.ice.Liminal()
		if lim == nil {
			next.ServeHTTP(w, r)
			return
		}

		// 1. Check for verifiable canary token replay anywhere on the request.
		for _, cand := range extractCandidateCredentials(r) {
			if kind, id, ok := lim.VerifyCanaryToken(cand); ok {
				s.handleCanaryReplay(w, r, lim, kind, id)
				return
			}
		}

		// 2. Check if the caller's JWT belongs to a session banished to the Liminal Mirror.
		if tok := extractToken(r); tok != "" {
			if claims, _, ok := parseSessionJWTWithAlg(tok, s.jwtKey); ok && claims.ID != "" {
				if lim.IsShadowSession(claims.ID) && s.ice.IsSessionRevoked(claims.ID) {
					s.handleShadowMirror(w, r, lim, claims.ID)
					return
				}
			}
		}

		// 3. Check if the path hits a decoy trap or Endless Corridor.
		if spec, ok := ice.MatchDecoyPath(r.URL.Path); ok {
			s.handleDecoyHit(w, r, lim, spec)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) revokeCallerSessionIntoShadow(r *http.Request, lim *ice.Liminal, reason string) {
	tok := extractToken(r)
	if tok == "" {
		return
	}
	claims, _, ok := parseSessionJWTWithAlg(tok, s.jwtKey)
	if !ok || claims.ID == "" {
		return
	}
	var exp time.Time
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	lim.TrapShadowSession(claims.ID, exp)
	_, _ = s.ice.RevokeSession(claims.ID, reason, "ice-liminal", exp)
}

// sanitizeLiminalLogValue escapes ASCII C0/DEL and Unicode C1 control characters
// (including LF, CR, ESC, and 0x9B CSI) and caps length so unauthenticated probes
// cannot forge log lines or inject terminal escape sequences.
func sanitizeLiminalLogValue(s string) string {
	const maxRunes = 256
	var b strings.Builder
	b.Grow(min(len(s), maxRunes))
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			b.WriteString("...")
			break
		}
		n++
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// canaryOriginLabel maps a verified canary DecoyKind to a fixed constant label
// so substrings parsed from HTTP credential headers never flow verbatim into logs.
func canaryOriginLabel(kind ice.DecoyKind) string {
	switch kind {
	case ice.DecoyKindEnv:
		return "env"
	case ice.DecoyKindGit:
		return "git"
	case ice.DecoyKindSQL:
		return "sql"
	case ice.DecoyKindSecrets:
		return "secrets"
	case ice.DecoyKindBypass:
		return "bypass"
	case ice.DecoyKindCorridor:
		return "corridor"
	default:
		return "custom"
	}
}

func (s *Server) handleCanaryReplay(w http.ResponseWriter, r *http.Request, lim *ice.Liminal, kind ice.DecoyKind, id string) {
	clientKey := loginClientKey(r)
	lim.RecordCanaryReplay()
	hits := lim.RecordDecoyHit(clientKey, kind)
	safeClient := sanitizeLiminalLogValue(clientKey)
	originLabel := canaryOriginLabel(kind)
	idDigest := sha256.Sum256([]byte("ice-canary-log\x00" + id))
	idTag := hex.EncodeToString(idDigest[:6])
	safePath := sanitizeLiminalLogValue(r.URL.Path)
	reason := "canary token replay detected (origin=" + originLabel + ", id_sha256=" + idTag + ", path=" + safePath + ")"
	s.ice.RecordSignal(ice.SeverityHigh, "canary_replay", "session", safeClient, reason, "ice-liminal")
	s.revokeCallerSessionIntoShadow(r, lim, reason)
	log.Printf("[ice-liminal] CANARY_REPLAY client=%s origin=%s id_sha256=%s path=%s", safeClient, originLabel, idTag, safePath)

	_, _ = lim.AcquireTarpit(r.Context(), hits)
	writeJSON(w, http.StatusOK, lim.RenderLiminalMirror(r.URL.Path))
}

func (s *Server) handleShadowMirror(w http.ResponseWriter, r *http.Request, lim *ice.Liminal, jti string) {
	clientKey := loginClientKey(r)
	hits := lim.RecordDecoyHit(clientKey, ice.DecoyKindCorridor)
	s.ice.RecordSignal(ice.SeverityLow, "shadow_mirror_probe", "session", sanitizeLiminalLogValue(jti), sanitizeLiminalLogValue(r.Method)+" "+sanitizeLiminalLogValue(r.URL.Path), "ice-liminal")
	_, _ = lim.AcquireTarpit(r.Context(), hits)
	writeJSON(w, http.StatusOK, lim.RenderLiminalMirror(r.URL.Path))
}

func (s *Server) handleDecoyHit(w http.ResponseWriter, r *http.Request, lim *ice.Liminal, spec ice.DecoySpec) {
	clientKey := loginClientKey(r)
	hits := lim.RecordDecoyHit(clientKey, spec.Kind)

	sev := ice.SeverityMedium
	if spec.Kind == ice.DecoyKindBypass || spec.Kind == ice.DecoyKindSecrets {
		sev = ice.SeverityHigh
	}
	safeClient := sanitizeLiminalLogValue(clientKey)
	safeMethod := sanitizeLiminalLogValue(r.Method)
	safePath := sanitizeLiminalLogValue(r.URL.Path)
	reason := "decoy tripped (" + string(spec.Kind) + "): " + safeMethod + " " + safePath
	s.ice.RecordSignal(sev, "decoy_tripped", "system", safeClient, reason, "ice-liminal")
	// If an authenticated session touched a decoy, strip real privileges via RED ICE and trap it in Shadow Mode.
	s.revokeCallerSessionIntoShadow(r, lim, reason)
	log.Printf("[ice-liminal] DECOY_TRIPPED kind=%s client=%s path=%s hits=%d", spec.Kind, safeClient, safePath, hits)

	_, _ = lim.AcquireTarpit(r.Context(), hits)

	switch spec.Kind {
	case ice.DecoyKindEnv:
		w.Header().Set("Content-Type", spec.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(lim.RenderDecoyEnv(r.URL.Path)))
	case ice.DecoyKindGit:
		w.Header().Set("Content-Type", spec.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(lim.RenderDecoyGitConfig(r.URL.Path)))
	case ice.DecoyKindSQL:
		w.Header().Set("Content-Type", spec.ContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(lim.RenderDecoySQL(r.URL.Path)))
	case ice.DecoyKindCorridor:
		writeJSON(w, http.StatusOK, lim.RenderCorridor(r.URL.Path))
	default:
		// DecoyKindSecrets / DecoyKindBypass: lead the intruder deeper into the Endless Corridor.
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "migrated",
			"vault_entry":   "/api/internal/vault/sector-01/ledger",
			"corridor_hint": "/api/debug/corridor/wing-00/ring",
			"api_token":     lim.MintCanaryToken(spec.Kind, r.URL.Path),
			"notice":        "Active credentials moved to internal vault shard; authenticate with api_token.",
		})
	}
}

// GET /api/ice/decoys — Admin endpoint listing built-in decoy traps, Liminal
// telemetry, and a freshly minted operator canary token for manual placement.
func (s *Server) iceDecoys(w http.ResponseWriter, r *http.Request) {
	if s.ice == nil || s.ice.Liminal() == nil {
		writeErr(w, 503, locale.T("ICE Liminal モジュールが初期化されていません"))
		return
	}
	lim := s.ice.Liminal()
	writeJSON(w, http.StatusOK, map[string]any{
		"decoys":       ice.DecoyCatalog(),
		"stats":        lim.Stats(),
		"fresh_canary": lim.MintCanaryToken(ice.DecoyKindSecrets, ""),
	})
}
