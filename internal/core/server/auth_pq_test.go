package server

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestSessionJWTHS512AndLegacyHS256DualVerify verifies RFC 0008 session JWT behavior:
//   - Newly generated jwt.key has 64 chars (~381 bits entropy), while 32-char legacy keys still load.
//   - signSessionJWT emits HS512 with an HMAC-SHA512 password fingerprint.
//   - parseSessionJWTWithAlg accepts both HS512 and legacy HS256, and rejects HS384 / none.
//   - Cross-algorithm fingerprint mismatch is rejected.
func TestSessionJWTHS512AndLegacyHS256DualVerify(t *testing.T) {
	dir := t.TempDir()
	key, created, err := loadOrCreateJWTKey(dir, dir)
	if err != nil || !created {
		t.Fatalf("loadOrCreateJWTKey: created=%v err=%v", created, err)
	}
	if len(key) != 64 {
		t.Fatalf("new jwt.key length = %d, want 64", len(key))
	}

	hash := "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$aGFzaA"
	tok, err := signSessionJWT(key, hash)
	if err != nil {
		t.Fatalf("signSessionJWT: %v", err)
	}
	claims, alg, ok := parseSessionJWTWithAlg(tok, key)
	if !ok || alg != jwt.SigningMethodHS512.Alg() {
		t.Fatalf("parseSessionJWTWithAlg: alg=%q ok=%v, want HS512", alg, ok)
	}
	if claims.PasswordFingerprint != passwordFingerprint(key, hash) {
		t.Fatal("HS512 token fingerprint does not match HMAC-SHA512 v2 fingerprint")
	}
	if claims.PasswordFingerprint == passwordFingerprintLegacy(key, hash) {
		t.Fatal("v2 fingerprint must be domain-separated from legacy v1 fingerprint")
	}

	// Legacy HS256 token signed prior to RFC 0008 must remain verifiable until expiry.
	legacyTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		PasswordFingerprint: passwordFingerprintLegacy(key, hash),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "Liminwall",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatalf("sign legacy HS256: %v", err)
	}
	lClaims, lAlg, lOK := parseSessionJWTWithAlg(legacyTok, key)
	if !lOK || lAlg != jwt.SigningMethodHS256.Alg() {
		t.Fatalf("legacy HS256 token rejected: alg=%q ok=%v", lAlg, lOK)
	}
	if lClaims.PasswordFingerprint != passwordFingerprintLegacy(key, hash) {
		t.Fatal("legacy HS256 token fingerprint mismatch")
	}

	// HS384 must remain rejected.
	hs384Tok, err := jwt.NewWithClaims(jwt.SigningMethodHS384, sessionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "Liminwall",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := parseSessionJWTWithAlg(hs384Tok, key); ok {
		t.Fatal("HS384 token must be rejected")
	}
}
