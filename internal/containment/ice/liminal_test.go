package ice

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestLiminalCanaryTokenMintVerifyAndTamperRejection(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	l1 := NewLiminal(master)
	l2 := NewLiminal(master) // simulates server restart with same master key
	other := NewLiminal([]byte("fedcba9876543210fedcba9876543210"))

	tok := l1.MintCanaryToken(DecoyKindEnv, "seed-1")
	if !strings.HasPrefix(tok, CanaryPrefix) {
		t.Fatalf("missing canary prefix: %q", tok)
	}
	// Stateless verification succeeds across restart with same master key.
	kind, id, ok := l2.VerifyCanaryToken(tok)
	if !ok || kind != DecoyKindEnv || len(id) != 12 {
		t.Fatalf("VerifyCanaryToken failed across restart: kind=%q id=%q ok=%v", kind, id, ok)
	}
	// Different master key rejects it.
	if _, _, ok := other.VerifyCanaryToken(tok); ok {
		t.Fatal("other master key accepted canary token")
	}
	// 1-char tamper in MAC or kind must be rejected.
	bad := []byte(tok)
	bad[len(bad)-1] ^= 0x01
	if _, _, ok := l1.VerifyCanaryToken(string(bad)); ok {
		t.Fatal("tampered canary token was accepted")
	}
	if _, _, ok := l1.VerifyCanaryToken("not-a-canary"); ok {
		t.Fatal("non-canary string was accepted")
	}
}

func TestLiminalDecoyPathsAndEndlessCorridorDeterminism(t *testing.T) {
	l := NewLiminal([]byte("0123456789abcdef0123456789abcdef"))

	for _, p := range []string{
		"/.env", "/.env.production", "/.git/config", "/backup.sql",
		"/api/debug/keys", "/api/internal/admin/dump", "/api/ice/bypass",
		"/api/guard/disable", "/api/internal/vault/wing-01/shard-02",
	} {
		if _, ok := MatchDecoyPath(p); !ok {
			t.Errorf("expected %q to match decoy catalog", p)
		}
	}
	// Legitimate Liminwall routes must NEVER match decoys.
	for _, legit := range []string{
		"/api/health", "/api/auth/login", "/api/tasks", "/api/ice/status",
		"/api/ice/lockdown", "/api/ice/recover", "/api/settings", "/",
	} {
		if spec, ok := MatchDecoyPath(legit); ok {
			t.Errorf("legitimate route %q falsely matched decoy %+v", legit, spec)
		}
	}

	// Endless Corridor is deterministic, progresses deeper, and embeds verifiable canaries.
	r1 := l.RenderCorridor("/api/internal/vault/wing-01")
	r2 := l.RenderCorridor("/api/internal/vault/wing-01")
	if r1.RoomID != r2.RoomID || len(r1.NextCorridors) != 3 {
		t.Fatalf("corridor not deterministic: %+v vs %+v", r1, r2)
	}
	deeper := l.RenderCorridor(r1.NextCorridors[0])
	if deeper.Depth <= r1.Depth || deeper.RoomID == r1.RoomID {
		t.Fatalf("corridor did not progress deeper: %+v -> %+v", r1, deeper)
	}
	for name, tok := range deeper.KeyRing {
		if kind, _, ok := l.VerifyCanaryToken(tok); !ok || kind != DecoyKindCorridor {
			t.Fatalf("corridor keyring %q token %q failed verification", name, tok)
		}
	}
}

func TestLiminalTarpitBoundedAndCancelAware(t *testing.T) {
	l := NewLiminal(nil)
	l.SetTarpitBounds(20*time.Millisecond, 100*time.Millisecond)

	// Cancelling context wakes up tarpit immediately.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waited, throttled := l.AcquireTarpit(ctx, 5)
	if throttled || waited > 50*time.Millisecond {
		t.Fatalf("cancelled tarpit did not return immediately: waited=%v throttled=%v", waited, throttled)
	}

	// Exhausting all 64 semaphore slots causes immediate throttle instead of blocking/DoS.
	for range maxConcurrentTarpits {
		l.tarpitSem <- struct{}{}
	}
	defer func() {
		for range maxConcurrentTarpits {
			<-l.tarpitSem
		}
	}()
	_, throttled = l.AcquireTarpit(context.Background(), 3)
	if !throttled {
		t.Fatal("expected immediate throttle when tarpit semaphore is saturated")
	}
	if l.Stats().TarpitThrottled != 1 {
		t.Fatalf("TarpitThrottled = %d, want 1", l.Stats().TarpitThrottled)
	}
}

func TestLiminalShadowSessionTrap(t *testing.T) {
	l := NewLiminal(nil)
	l.TrapShadowSession("jti-ghost", time.Now().Add(time.Hour))
	if !l.IsShadowSession("jti-ghost") {
		t.Fatal("expected jti-ghost to be shadow-trapped")
	}
	if l.IsShadowSession("jti-normal") {
		t.Fatal("unrelated session marked as shadow")
	}
	l.TrapShadowSession("jti-expired", time.Now().Add(-time.Minute))
	if l.IsShadowSession("jti-expired") {
		t.Fatal("expired shadow session should not match")
	}
}
