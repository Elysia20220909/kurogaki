package server

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/quick"
)

// PR #19 (0dfc13a, password fingerprint & token binding):
// For any key k and distinct hashes h1 != h2, passwordFingerprint(k, h1) != passwordFingerprint(k, h2),
// neither contains the raw hash, and a JWT signed with h1 carries pwf(h1) which matches h1 and fails
// against h2.

func TestPasswordFingerprintAndTokenBindingProperty(t *testing.T) {
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./$+=_-"
	genStr := func(rng *rand.Rand, minLen, maxLen int) string {
		n := minLen + rng.Intn(maxLen-minLen+1)
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rng.Intn(len(alphabet))]
		}
		return string(b)
	}

	cfg := &quick.Config{
		MaxCount: 300,
		Rand:     rand.New(rand.NewSource(1901)),
	}
	prop := func(seed int64) bool {
		rng := rand.New(rand.NewSource(seed))
		key1 := []byte(genStr(rng, 16, 48))
		key2 := []byte(genStr(rng, 16, 48))
		if string(key1) == string(key2) {
			key2 = append(key2, 'X')
		}
		// Realistic hash lengths (>= 20 chars) so base64 substring check is meaningful.
		h1 := "$argon2id$" + genStr(rng, 20, 48)
		h2 := "$argon2id$" + genStr(rng, 20, 48)
		if h1 == h2 {
			h2 += "z"
		}

		if passwordFingerprint(key1, "") != "" {
			t.Log("empty password hash must yield empty fingerprint")
			return false
		}

		fp1 := passwordFingerprint(key1, h1)
		fp2 := passwordFingerprint(key1, h2)
		fpOtherKey := passwordFingerprint(key2, h1)
		if fp1 == "" || fp2 == "" {
			t.Log("non-empty hash yielded empty fingerprint")
			return false
		}
		if fp1 == fp2 {
			t.Logf("distinct hashes collided: h1=%q h2=%q fp=%q", h1, h2, fp1)
			return false
		}
		if fp1 == fpOtherKey {
			t.Logf("distinct keys produced same fingerprint for hash %q", h1)
			return false
		}
		if strings.Contains(fp1, h1) || strings.Contains(fp2, h2) {
			t.Logf("fingerprint exposed raw hash: fp1=%q fp2=%q", fp1, fp2)
			return false
		}

		tok, err := signSessionJWT(key1, h1)
		if err != nil {
			t.Logf("signSessionJWT: %v", err)
			return false
		}
		// Ensure JWT payload (which is readable in browsers) never contains the hash string.
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Logf("unexpected JWT format: %q", tok)
			return false
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || strings.Contains(string(payloadBytes), h1) {
			t.Logf("JWT payload exposed hash or failed decode: err=%v", err)
			return false
		}

		claims, ok := parseSessionJWT(tok, key1)
		if !ok {
			t.Log("parseSessionJWT rejected freshly signed token")
			return false
		}
		// Matches while hash stays h1; rejected once hash changes to h2.
		if !hmac.Equal([]byte(claims.PasswordFingerprint), []byte(passwordFingerprint(key1, h1))) {
			t.Log("token pwf did not match original hash h1")
			return false
		}
		if hmac.Equal([]byte(claims.PasswordFingerprint), []byte(passwordFingerprint(key1, h2))) {
			t.Log("token pwf matched changed hash h2")
			return false
		}
		// Wrong signing key must be rejected.
		if _, ok := parseSessionJWT(tok, key2); ok {
			t.Log("token accepted with wrong signing key")
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

// PG-backed property: changing the stored password hash invalidates prior tokens immediately.
func TestPasswordChangeInvalidatesTokenPropertyPG(t *testing.T) {
	s, handler, store := newAuthTestServer(t)
	rng := rand.New(rand.NewSource(1902))

	for i := range 5 {
		h1 := fmt.Sprintf("$argon2id$hash-a-%d-%d", i, rng.Int63())
		h2 := fmt.Sprintf("$argon2id$hash-b-%d-%d", i, rng.Int63())
		if _, err := store.Exec(`INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, authPassKey, h1); err != nil {
			t.Fatal(err)
		}
		tok, err := signSessionJWT(s.jwtKey, h1)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, authProbePath, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("round %d: token for h1 rejected before change: %d", i, rec.Code)
		}
		if _, err := store.Exec(`UPDATE settings SET value = $2 WHERE key = $1`, authPassKey, h2); err != nil {
			t.Fatal(err)
		}
		req2 := httptest.NewRequest(http.MethodGet, authProbePath, nil)
		req2.Header.Set("Authorization", "Bearer "+tok)
		rec2 := httptest.NewRecorder()
		handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusUnauthorized {
			var body any
			_ = json.Unmarshal(rec2.Body.Bytes(), &body)
			t.Fatalf("round %d: token for h1 accepted after hash changed to h2: status=%d body=%v", i, rec2.Code, body)
		}
	}
}
