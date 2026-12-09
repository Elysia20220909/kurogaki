package ice

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestICELevelMappingAndTamperEvidentChain(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	eng := New("", func() time.Time { now = now.Add(time.Second); return now })

	if lvl, _ := eng.RecordSignal(SeverityLow, "probe", "task", "1", "suspicious recon", "guard"); lvl != LevelWhite {
		t.Fatalf("low -> %v, want WHITE_ICE", lvl)
	}
	if lvl, _ := eng.RecordSignal(SeverityMedium, "deny", "task", "1", "blocked tool", "guard"); lvl != LevelBlue {
		t.Fatalf("medium -> %v, want BLUE_ICE", lvl)
	}
	eng.RecordTaskBlackICE("1", "repeated denials", "containment")

	snap := eng.Snapshot()
	if !snap.ChainValid || len(snap.RecentEvents) != 3 {
		t.Fatalf("unexpected snapshot: valid=%v len=%d", snap.ChainValid, len(snap.RecentEvents))
	}
	if snap.Level != LevelBlack {
		t.Fatalf("level = %v, want BLACK_ICE", snap.Level)
	}

	// Tampering any field of any event must break VerifyChain.
	tampered := append([]Event(nil), snap.RecentEvents...)
	tampered[1].Reason = "edited-by-attacker"
	if err := VerifyChain(tampered); !errors.Is(err, ErrChainTampered) {
		t.Fatalf("tampered reason accepted: err=%v", err)
	}

	// Deleting an intermediate event must break VerifyChain.
	deleted := []Event{snap.RecentEvents[0], snap.RecentEvents[2]}
	if err := VerifyChain(deleted); !errors.Is(err, ErrChainTampered) {
		t.Fatalf("deleted middle event accepted: err=%v", err)
	}
}

func TestRedICESessionRevocationEjectionAndPersistence(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	eng := New(dir, func() time.Time { return now })

	ctx1, cancel1 := context.WithCancelCause(context.Background())
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	otherCtx, cancelOther := context.WithCancelCause(context.Background())
	defer cancelOther(nil)

	detach1, ok1 := eng.AttachSessionStream("jti-attacker", cancel1)
	detach2, ok2 := eng.AttachSessionStream("jti-attacker", cancel2)
	detachOther, okOther := eng.AttachSessionStream("jti-admin", cancelOther)
	if !ok1 || !ok2 || !okOther {
		t.Fatal("fresh sessions must attach cleanly")
	}
	defer detach1()
	defer detach2()
	defer detachOther()

	ejected, err := eng.RevokeSession("jti-attacker", "credential theft detected", "admin", now.Add(time.Hour))
	if err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if ejected != 2 {
		t.Fatalf("ejected = %d, want 2", ejected)
	}
	if !errors.Is(context.Cause(ctx1), ErrSessionEjected) || !errors.Is(context.Cause(ctx2), ErrSessionEjected) {
		t.Fatalf("attacker streams not ejected: cause1=%v cause2=%v", context.Cause(ctx1), context.Cause(ctx2))
	}
	if otherCtx.Err() != nil {
		t.Fatal("unrelated admin session stream must not be ejected")
	}
	if !eng.IsSessionRevoked("jti-attacker") || eng.IsSessionRevoked("jti-admin") {
		t.Fatal("revocation lookup mismatch")
	}

	// Anti-reentry: a revoked jti cannot attach a new stream.
	_, dummyCancel := context.WithCancelCause(context.Background())
	defer dummyCancel(nil)
	if _, ok := eng.AttachSessionStream("jti-attacker", dummyCancel); ok {
		t.Fatal("revoked jti was allowed to attach a new stream")
	}

	// Anti-reentry persists across engine restarts.
	restarted := New(dir, func() time.Time { return now.Add(10 * time.Minute) })
	if !restarted.IsSessionRevoked("jti-attacker") {
		t.Fatal("revoked jti did not persist across restart")
	}

	// Expired revocations are pruned after token expiry.
	afterExpiry := New(dir, func() time.Time { return now.Add(2 * time.Hour) })
	if afterExpiry.IsSessionRevoked("jti-attacker") {
		t.Fatal("expired jti should be pruned")
	}
}

func TestAbsoluteICELockdownPersistenceFailClosedAndRecovery(t *testing.T) {
	dir := t.TempDir()
	eng := New(dir, nil)

	lockdownCalled := false
	eng.SetOnLockdown(func(string) { lockdownCalled = true })

	streamCtx, streamCancel := context.WithCancelCause(context.Background())
	detach, ok := eng.AttachSessionStream("jti-live", streamCancel)
	if !ok {
		t.Fatal("attach failed")
	}
	defer detach()

	if err := eng.Lockdown("control plane anomaly", "admin"); err != nil {
		t.Fatalf("Lockdown: %v", err)
	}
	if !lockdownCalled {
		t.Fatal("onLockdown callback was not invoked")
	}
	if !errors.Is(context.Cause(streamCtx), ErrAbsoluteLockdown) {
		t.Fatalf("live stream not cancelled on ABSOLUTE ICE: %v", context.Cause(streamCtx))
	}
	if !eng.IsLockedDown() {
		t.Fatal("expected IsLockedDown=true")
	}

	// Reload from disk: persistent lockdown must survive restart.
	restarted := New(dir, nil)
	if !restarted.IsLockedDown() {
		t.Fatal("ABSOLUTE ICE lockdown did not persist across restart")
	}

	// Explicit human recovery clears disk marker and restores NORMAL posture.
	if err := restarted.Recover("admin", "verified host clean"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if restarted.IsLockedDown() {
		t.Fatal("expected IsLockedDown=false after Recover")
	}
	afterRecover := New(dir, nil)
	if afterRecover.IsLockedDown() {
		t.Fatal("lockdown persisted after Recover")
	}

	// Fail-closed: corrupted lockdown file on disk MUST boot into ABSOLUTE ICE.
	if err := os.WriteFile(filepath.Join(dir, lockdownFilename), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptBoot := New(dir, nil)
	if !corruptBoot.IsLockedDown() || !corruptBoot.Snapshot().Lockdown.FailClose {
		t.Fatal("corrupt lockdown marker did not fail closed into ABSOLUTE ICE")
	}
}

func TestLockMirrorSync(t *testing.T) {
	stateDir := t.TempDir()
	mirrorPath := filepath.Join(t.TempDir(), "runner-ro", "ice-lockdown.json")
	t.Setenv(LockMirrorFileVar, mirrorPath)

	eng := New(stateDir, nil)
	if _, err := os.Stat(mirrorPath); !os.IsNotExist(err) {
		t.Fatalf("mirror should not exist before lockdown, stat err=%v", err)
	}
	if err := eng.Lockdown("mirror test", "admin"); err != nil {
		t.Fatalf("Lockdown: %v", err)
	}
	if _, err := os.Stat(mirrorPath); err != nil {
		t.Fatalf("expected mirror written on Lockdown at %s: %v", mirrorPath, err)
	}
	if err := eng.Recover("admin", "mirror cleared"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if _, err := os.Stat(mirrorPath); !os.IsNotExist(err) {
		t.Fatalf("expected mirror removed on Recover, stat err=%v", err)
	}
}
