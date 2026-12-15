package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/passwordhash"
)

// sessionCarriedOver is the only place a token bound to another hash is let
// through, so every way of getting it wrong is listed here. No database needed.
func TestSessionCarriedOverOnlyForTheUpgradedHash(t *testing.T) {
	key := []byte("carryover-test-key-only")
	before := passwordFingerprint(key, "hash-before-upgrade")
	after := passwordFingerprint(key, "hash-after-upgrade")
	other := passwordFingerprint(key, "unrelated-hash")
	carryover := before + "." + after
	for _, c := range []struct {
		name                      string
		carryover, token, current string
		want                      bool
	}{
		{"token from before the upgrade", carryover, before, after, true},
		{"hash changed after the upgrade", carryover, before, other, false},
		{"token bound to an unrelated hash", carryover, other, after, false},
		{"token without a fingerprint", carryover, "", after, false},
		{"before and after swapped", carryover, after, before, false},
		{"token and current both the old hash", carryover, before, before, false},
		{"no carry-over stored", "", before, after, false},
		{"nothing at all", "", "", "", false},
		{"dot only", ".", "", "", false},
		{"dot only, token set", ".", before, after, false},
		{"empty before", "." + after, "", after, false},
		{"empty after, no password set", before + ".", before, "", false},
		{"no dot", before, before, before, false},
		{"three parts", carryover + "." + other, before, after, false},
		{"reversed record", after + "." + before, before, after, false},
	} {
		if got := sessionCarriedOver(c.carryover, c.token, c.current); got != c.want {
			t.Errorf("%s: carried over = %v, want %v", c.name, got, c.want)
		}
	}
}

// A check that could not get a hashing slot is neither a match nor a mismatch.
func TestVerifyStoredPasswordReportsBusy(t *testing.T) {
	restore := verifyPassword
	t.Cleanup(func() { verifyPassword = restore })
	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	for _, c := range []struct {
		name     string
		err      error
		wantBusy bool
	}{
		{"busy", passwordhash.ErrBusy, true},
		{"unusable hash", passwordhash.ErrUnusableHash, false},
		{"mismatch", nil, false},
	} {
		verifyPassword = func(context.Context, string, string) (bool, bool, error) { return false, false, c.err }
		if ok, rehash, busy := verifyStoredPassword(r, "stored", "input"); ok || rehash || busy != c.wantBusy {
			t.Errorf("%s: ok=%v rehash=%v busy=%v", c.name, ok, rehash, busy)
		}
	}
}
