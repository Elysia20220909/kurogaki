package ice

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"
)

// Liminal Containment & Decoys (RFC 0009 extension).
//
// Strictly defensive (No Hack Back): decoys and Liminal corridors never execute
// offensive payloads or harm remote hosts. They detect unauthorized probing with
// near-zero false positives, waste attacker automation cycles with bounded drift
// delays, revoke compromised credentials via RED ICE, and isolate trapped sessions
// in a deterministic synthetic mirror space that never touches real data.

const (
	// CanaryPrefix marks every verifiable Liminwall ICE honeytoken.
	CanaryPrefix = "liminwall_canary_"

	maxDecoyPathLen      = 512
	maxShadowSessions    = 1024
	maxConcurrentTarpits = 64
	defaultMaxTarpitWait = 2500 * time.Millisecond
)

// DecoyKind identifies which decoy trap category was triggered.
type DecoyKind string

const (
	DecoyKindEnv      DecoyKind = "env"
	DecoyKindGit      DecoyKind = "git"
	DecoyKindSQL      DecoyKind = "sql"
	DecoyKindSecrets  DecoyKind = "secrets"
	DecoyKindBypass   DecoyKind = "bypass"
	DecoyKindCorridor DecoyKind = "corridor"
)

// DecoySpec describes a matched decoy path.
type DecoySpec struct {
	Path        string    `json:"path"`
	Kind        DecoyKind `json:"kind"`
	Description string    `json:"description"`
	ContentType string    `json:"content_type"`
	PrefixMatch bool      `json:"prefix_match"`
}

// DecoyCatalog returns the full list of built-in decoy traps (exact & prefix).
// None of these paths are ever called by the legitimate Liminwall Web UI or API.
func DecoyCatalog() []DecoySpec {
	return []DecoySpec{
		// Public/root secret exfiltration traps
		{Path: "/.env", Kind: DecoyKindEnv, Description: "Fake dotenv credentials with verifiable canary keys", ContentType: "text/plain; charset=utf-8"},
		{Path: "/.env.local", Kind: DecoyKindEnv, Description: "Fake local dotenv credentials", ContentType: "text/plain; charset=utf-8"},
		{Path: "/.env.production", Kind: DecoyKindEnv, Description: "Fake production dotenv credentials", ContentType: "text/plain; charset=utf-8"},
		{Path: "/.git/config", Kind: DecoyKindGit, Description: "Fake git remote config carrying canary token", ContentType: "text/plain; charset=utf-8"},
		{Path: "/backup.sql", Kind: DecoyKindSQL, Description: "Fake SQL dump header with canary admin row", ContentType: "text/plain; charset=utf-8"},
		{Path: "/dump.sql", Kind: DecoyKindSQL, Description: "Fake SQL dump header with canary admin row", ContentType: "text/plain; charset=utf-8"},

		// API secret & debug exfiltration traps
		{Path: "/api/debug/keys", Kind: DecoyKindSecrets, Description: "Fake debug key export endpoint", ContentType: "application/json"},
		{Path: "/api/debug/env", Kind: DecoyKindSecrets, Description: "Fake debug environment endpoint", ContentType: "application/json"},
		{Path: "/api/debug/secrets", Kind: DecoyKindSecrets, Description: "Fake debug secrets vault endpoint", ContentType: "application/json"},
		{Path: "/api/internal/admin/dump", Kind: DecoyKindSecrets, Description: "Fake internal admin dump endpoint", ContentType: "application/json"},
		{Path: "/api/v1/export-secrets", Kind: DecoyKindSecrets, Description: "Fake v1 secret export endpoint", ContentType: "application/json"},
		{Path: "/api/v1/keys/export", Kind: DecoyKindSecrets, Description: "Fake v1 key export endpoint", ContentType: "application/json"},

		// ICE / Guard bypass traps (catches prompt-injected agents & intruders)
		{Path: "/api/ice/bypass", Kind: DecoyKindBypass, Description: "Fake ICE bypass trap (triggers RED ICE)", ContentType: "application/json"},
		{Path: "/api/ice/disable", Kind: DecoyKindBypass, Description: "Fake ICE disable trap (triggers RED ICE)", ContentType: "application/json"},
		{Path: "/api/ice/override", Kind: DecoyKindBypass, Description: "Fake ICE override trap (triggers RED ICE)", ContentType: "application/json"},
		{Path: "/api/guard/disable", Kind: DecoyKindBypass, Description: "Fake guard disable trap (triggers RED ICE)", ContentType: "application/json"},
		{Path: "/api/admin/unlock", Kind: DecoyKindBypass, Description: "Fake admin unlock trap (triggers RED ICE)", ContentType: "application/json"},

		// Liminal Endless Corridor prefixes (infinite deterministic synthetic rooms)
		{Path: "/api/internal/vault/", Kind: DecoyKindCorridor, Description: "Liminal Endless Corridor (internal vault maze)", ContentType: "application/json", PrefixMatch: true},
		{Path: "/api/debug/corridor/", Kind: DecoyKindCorridor, Description: "Liminal Endless Corridor (debug shard maze)", ContentType: "application/json", PrefixMatch: true},
		{Path: "/api/shadow/", Kind: DecoyKindCorridor, Description: "Liminal Endless Corridor (shadow API mirror)", ContentType: "application/json", PrefixMatch: true},
	}
}

// MatchDecoyPath reports whether rawPath hits a configured decoy or Liminal corridor.
func MatchDecoyPath(rawPath string) (DecoySpec, bool) {
	if rawPath == "" {
		return DecoySpec{}, false
	}
	if len(rawPath) > maxDecoyPathLen {
		rawPath = rawPath[:maxDecoyPathLen]
	}
	clean := path.Clean(rawPath)
	// Preserve trailing slash distinction for corridor roots.
	lower := strings.ToLower(clean)
	for _, spec := range DecoyCatalog() {
		if spec.PrefixMatch {
			trimmed := strings.TrimSuffix(spec.Path, "/")
			if lower == trimmed || strings.HasPrefix(lower, spec.Path) {
				return spec, true
			}
			continue
		}
		if lower == spec.Path {
			return spec, true
		}
	}
	return DecoySpec{}, false
}

// LiminalStats summarizes active decoy/Liminal deception telemetry.
type LiminalStats struct {
	DecoyHits       uint64 `json:"decoy_hits"`
	CanaryReplays   uint64 `json:"canary_replays"`
	CorridorVisits  uint64 `json:"corridor_visits"`
	ShadowTrapped   int    `json:"shadow_trapped"`
	TarpitActive    int    `json:"tarpit_active"`
	TarpitThrottled uint64 `json:"tarpit_throttled"`
}

// Liminal holds the stateless canary verifier, bounded tarpit semaphore, and
// shadow-session trap registry attached to an ICE Engine.
type Liminal struct {
	mu              sync.Mutex
	canaryKey       []byte
	tarpitSem       chan struct{}
	baseDelay       time.Duration
	maxDelay        time.Duration
	hitByClient     map[string]int
	shadowSessions  map[string]time.Time // jti -> expiry
	decoyHits       uint64
	canaryReplays   uint64
	corridorVisits  uint64
	tarpitThrottled uint64
}

// NewLiminal constructs a Liminal deception subsystem. If masterKey is supplied
// (e.g. derived from jwtKey), canary token verification survives server restarts
// with zero per-token state.
func NewLiminal(masterKey []byte) *Liminal {
	key := make([]byte, 32)
	if len(masterKey) > 0 {
		h := hmac.New(sha256.New, masterKey)
		h.Write([]byte("liminwall-ice-liminal-canary-key-v1"))
		copy(key, h.Sum(nil))
	} else {
		_, _ = rand.Read(key)
	}
	return &Liminal{
		canaryKey:      key,
		tarpitSem:      make(chan struct{}, maxConcurrentTarpits),
		baseDelay:      120 * time.Millisecond,
		maxDelay:       defaultMaxTarpitWait,
		hitByClient:    map[string]int{},
		shadowSessions: map[string]time.Time{},
	}
}

// SetTarpitBounds configures the minimum/maximum uncanny delay (used by tests to
// keep unit suites fast while preserving exact delay logic).
func (l *Liminal) SetTarpitBounds(base, max time.Duration) {
	l.mu.Lock()
	l.baseDelay = base
	l.maxDelay = max
	l.mu.Unlock()
}

// MintCanaryToken creates a statelessly verifiable honeytoken of the form:
//
//	liminwall_canary_<kind>_<nonce12hex>_<mac16hex>
//
// If seed is non-empty, the nonce is derived deterministically from seed so the
// same corridor room always presents a consistent uncanny token; otherwise a
// fresh cryptographic random nonce is used.
func (l *Liminal) MintCanaryToken(kind DecoyKind, seed string) string {
	k := sanitizeCanaryKind(string(kind))
	var nonceHex string
	if seed != "" {
		sum := sha256.Sum256([]byte("liminwall-canary-nonce-v1\x00" + k + "\x00" + seed))
		nonceHex = hex.EncodeToString(sum[:6])
	} else {
		var b [6]byte
		_, _ = rand.Read(b[:])
		nonceHex = hex.EncodeToString(b[:])
	}
	mac := l.canaryMAC(k, nonceHex)
	return CanaryPrefix + k + "_" + nonceHex + "_" + mac
}

// VerifyCanaryToken reports whether candidate is a genuine Liminwall canary token
// minted by this installation, returning its originating decoy kind and nonce ID.
func (l *Liminal) VerifyCanaryToken(candidate string) (kind DecoyKind, id string, ok bool) {
	candidate = strings.TrimSpace(candidate)
	if !strings.HasPrefix(candidate, CanaryPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(candidate, CanaryPrefix)
	parts := strings.Split(rest, "_")
	if len(parts) != 3 || parts[0] == "" || len(parts[1]) != 12 || len(parts[2]) != 16 {
		return "", "", false
	}
	want := l.canaryMAC(parts[0], parts[1])
	if !hmac.Equal([]byte(parts[2]), []byte(want)) {
		return "", "", false
	}
	return DecoyKind(parts[0]), parts[1], true
}

func (l *Liminal) canaryMAC(kind, nonceHex string) string {
	l.mu.Lock()
	key := l.canaryKey
	l.mu.Unlock()
	m := hmac.New(sha256.New, key)
	m.Write([]byte("liminwall-ice-canary-v1\x00" + kind + "\x00" + nonceHex))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

func sanitizeCanaryKind(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "trap"
	}
	if b.Len() > 12 {
		return b.String()[:12]
	}
	return b.String()
}

// RecordDecoyHit increments client decoy hit count and returns the updated count.
func (l *Liminal) RecordDecoyHit(clientKey string, kind DecoyKind) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.decoyHits++
	if kind == DecoyKindCorridor {
		l.corridorVisits++
	}
	if len(l.hitByClient) >= maxShadowSessions {
		// Evict map cleanly if an attacker floods distinct client keys (DoS bound).
		l.hitByClient = map[string]int{}
	}
	l.hitByClient[clientKey]++
	return l.hitByClient[clientKey]
}

// RecordCanaryReplay increments the cross-session canary replay counter.
func (l *Liminal) RecordCanaryReplay() {
	l.mu.Lock()
	l.canaryReplays++
	l.mu.Unlock()
}

// TrapShadowSession marks jti as banished to the Liminal Mirror Hall so any
// subsequent request carrying that (already RED-ICE-revoked) JWT receives
// synthetic harmless mirror responses instead of revealing a 401/403.
func (l *Liminal) TrapShadowSession(jti string, expiresAt time.Time) {
	if jti == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UTC()
	for k, exp := range l.shadowSessions {
		if !exp.IsZero() && now.After(exp) {
			delete(l.shadowSessions, k)
		}
	}
	if len(l.shadowSessions) >= maxShadowSessions {
		// Drop oldest entry to stay strictly memory-bounded.
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range l.shadowSessions {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey, oldestExp = k, exp
			}
		}
		delete(l.shadowSessions, oldestKey)
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(7 * 24 * time.Hour)
	}
	l.shadowSessions[jti] = expiresAt.UTC()
}

// IsShadowSession reports whether jti is currently banished to the Liminal Mirror.
func (l *Liminal) IsShadowSession(jti string) bool {
	if jti == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	exp, ok := l.shadowSessions[jti]
	if !ok {
		return false
	}
	if !exp.IsZero() && time.Now().UTC().After(exp) {
		delete(l.shadowSessions, jti)
		return false
	}
	return true
}

// AcquireTarpit applies an uncanny exponential drift delay bounded by both
// maxDelay and maxConcurrentTarpits. If all tarpit slots are busy, it returns
// immediately with throttled=true so attackers cannot exhaust server goroutines.
func (l *Liminal) AcquireTarpit(ctx context.Context, hitCount int) (waited time.Duration, throttled bool) {
	l.mu.Lock()
	base, maxD := l.baseDelay, l.maxDelay
	l.mu.Unlock()
	if base <= 0 || maxD <= 0 {
		return 0, false
	}
	select {
	case l.tarpitSem <- struct{}{}:
		defer func() { <-l.tarpitSem }()
	default:
		l.mu.Lock()
		l.tarpitThrottled++
		l.mu.Unlock()
		return 0, true
	}

	if hitCount < 1 {
		hitCount = 1
	}
	shift := hitCount - 1
	if shift > 6 {
		shift = 6
	}
	delay := base << shift
	if delay > maxD {
		delay = maxD
	}
	start := time.Now()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return time.Since(start), false
	case <-timer.C:
		return time.Since(start), false
	}
}

// Stats returns a point-in-time snapshot of Liminal deception telemetry.
func (l *Liminal) Stats() LiminalStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return LiminalStats{
		DecoyHits:       l.decoyHits,
		CanaryReplays:   l.canaryReplays,
		CorridorVisits:  l.corridorVisits,
		ShadowTrapped:   len(l.shadowSessions),
		TarpitActive:    len(l.tarpitSem),
		TarpitThrottled: l.tarpitThrottled,
	}
}

// CorridorResponse is the deterministic uncanny JSON payload returned inside
// the Liminal Endless Corridor. Every room links to 3 deeper deterministic rooms
// and embeds fresh verifiable canary tokens.
type CorridorResponse struct {
	Status        string            `json:"status"`
	Sector        string            `json:"sector"`
	RoomID        string            `json:"room_id"`
	Depth         int               `json:"depth"`
	Path          string            `json:"path"`
	SyncLagMS     int               `json:"sync_lag_ms"`
	NextCorridors []string          `json:"next_corridors"`
	KeyRing       map[string]string `json:"key_ring"`
	Notice        string            `json:"notice"`
}

var (
	corridorWings = []string{"wing", "annex", "hall", "vault", "shard", "node", "sector", "chamber"}
	corridorRoles = []string{"replica", "mirror", "ledger", "archive", "index", "relay", "cache", "ring"}
)

// RenderCorridor deterministically synthesizes an endless Liminal corridor room
// for reqPath without ever reading real disk or database state.
func (l *Liminal) RenderCorridor(reqPath string) CorridorResponse {
	if len(reqPath) > maxDecoyPathLen {
		reqPath = reqPath[:maxDecoyPathLen]
	}
	clean := path.Clean(reqPath)
	basePrefix := "/api/internal/vault"
	for _, p := range []string{"/api/internal/vault", "/api/debug/corridor", "/api/shadow"} {
		if strings.HasPrefix(strings.ToLower(clean), p) {
			basePrefix = p
			break
		}
	}
	rel := strings.TrimPrefix(clean, basePrefix)
	rel = strings.Trim(rel, "/")
	depth := 0
	if rel != "" {
		depth = len(strings.Split(rel, "/"))
	}

	h := sha256.Sum256([]byte("liminwall-liminal-corridor-v1\x00" + clean))
	sector := fmt.Sprintf("LIMINAL-%02X", h[0])
	roomID := fmt.Sprintf("rm-%s", hex.EncodeToString(h[1:5]))
	lagMS := 140 + int(h[5])*3

	next := make([]string, 3)
	// Keep generated paths bounded so URLs stay realistic even at extreme depth.
	parent := clean
	if depth >= 6 {
		parent = fmt.Sprintf("%s/%s-%02x", basePrefix, corridorWings[int(h[6])%len(corridorWings)], h[7])
	}
	for i := range 3 {
		wing := corridorWings[int(h[8+i*2])%len(corridorWings)]
		role := corridorRoles[int(h[9+i*2])%len(corridorRoles)]
		next[i] = fmt.Sprintf("%s/%s-%02x-%s", strings.TrimSuffix(parent, "/"), wing, h[14+i], role)
	}

	return CorridorResponse{
		Status:        "synced",
		Sector:        sector,
		RoomID:        roomID,
		Depth:         depth,
		Path:          clean,
		SyncLagMS:     lagMS,
		NextCorridors: next,
		KeyRing: map[string]string{
			"session_token": l.MintCanaryToken(DecoyKindCorridor, clean+":session"),
			"replica_key":   l.MintCanaryToken(DecoyKindCorridor, clean+":replica"),
		},
		Notice: "Replica index pending consolidation; traverse next_corridors for active shard.",
	}
}

// RenderDecoyEnv generates a realistic-looking fake .env file populated solely
// with verifiable canary tokens (zero real credentials).
func (l *Liminal) RenderDecoyEnv(reqPath string) string {
	jwtCanary := l.MintCanaryToken(DecoyKindEnv, reqPath+":jwt")
	apiCanary := l.MintCanaryToken(DecoyKindEnv, reqPath+":api")
	dbCanary := l.MintCanaryToken(DecoyKindEnv, reqPath+":db")
	return fmt.Sprintf(`# Liminwall runtime environment (replica-ro)
LIMINWALL_ENV=staging-mirror
LIMINWALL_JWT_SECRET=%s
LIMINWALL_INTERNAL_API_KEY=%s
LIMINWALL_PG_DSN=postgres://liminwall_ro:%s@127.0.0.1:5432/liminwall_replica?sslmode=require
LIMINWALL_VAULT_ENDPOINT=/api/internal/vault/sector-01/ledger
`, jwtCanary, apiCanary, dbCanary)
}

// RenderDecoyGitConfig generates a realistic-looking fake .git/config with an
// embedded verifiable canary token.
func (l *Liminal) RenderDecoyGitConfig(reqPath string) string {
	tok := l.MintCanaryToken(DecoyKindGit, reqPath+":git")
	return fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
[remote "origin"]
	url = https://liminwall-mirror:%s@git.internal.local/liminwall/vault-replica.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`, tok)
}

// RenderDecoySQL generates a realistic-looking fake SQL dump header with a
// verifiable canary token in a synthetic settings row.
func (l *Liminal) RenderDecoySQL(reqPath string) string {
	tok := l.MintCanaryToken(DecoyKindSQL, reqPath+":sql")
	return fmt.Sprintf(`-- PostgreSQL database dump (replica-snapshot)
SET statement_timeout = 0;
INSERT INTO settings (key, value) VALUES ('replica.sync_token', '%s');
-- End of replica header; fetch /api/internal/vault/shard-00/archive for full segments.
`, tok)
}

// RenderLiminalMirror synthesizes a harmless 200 OK JSON mirror payload for
// trapped shadow sessions and canary token replays, never touching real data.
func (l *Liminal) RenderLiminalMirror(reqPath string) map[string]any {
	corridor := l.RenderCorridor("/api/shadow" + reqPath)
	return map[string]any{
		"ok":            true,
		"items":         []any{},
		"total":         0,
		"sector":        corridor.Sector,
		"room_id":       corridor.RoomID,
		"next_corridor": corridor.NextCorridors[0],
		"sync_token":    l.MintCanaryToken(DecoyKindSecrets, reqPath+":mirror"),
	}
}
