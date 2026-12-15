package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const authProbePath = "/api/auth-hardening-probe"

func TestLoginLimiterLocksOutAndBacksOff(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	for i := range loginFreeAttempts {
		if _, ok := l.acquire("a", now); !ok {
			t.Fatalf("attempt %d was refused", i+1)
		}
	}
	retry, ok := l.acquire("a", now)
	if ok || retry != loginBaseLockout {
		t.Fatalf("after free attempts: ok=%v retry=%v", ok, retry)
	}
	if _, ok := l.acquire("b", now); !ok {
		t.Fatal("another client must not share the lockout")
	}
	now = now.Add(loginBaseLockout)
	if _, ok := l.acquire("a", now); !ok {
		t.Fatal("attempt after lockout was refused")
	}
	if retry, ok := l.acquire("a", now); ok || retry != 2*loginBaseLockout {
		t.Fatalf("second lockout: ok=%v retry=%v", ok, retry)
	}
}

func TestLoginLockoutIsCapped(t *testing.T) {
	if got := loginLockout(100); got != loginMaxLockout {
		t.Fatalf("lockout = %v, want %v", got, loginMaxLockout)
	}
	if loginForgetAfter <= loginMaxLockout {
		t.Fatal("entries must outlive the longest lockout")
	}
}

func TestLoginLimiterResetAndForget(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	exhaust := func() {
		t.Helper()
		for range loginFreeAttempts {
			if _, ok := l.acquire("a", now); !ok {
				t.Fatal("attempt was refused")
			}
		}
	}
	exhaust()
	l.reset("a")
	if _, ok := l.acquire("a", now); !ok {
		t.Fatal("reset must clear the lockout")
	}
	l.reset("a")
	exhaust()
	now = now.Add(loginForgetAfter)
	if _, ok := l.acquire("a", now); !ok {
		t.Fatal("idle entry must be forgotten")
	}
}

func TestLoginLimiterConcurrentAttemptsCannotExceedLimit(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	var mu sync.Mutex
	allowed := 0
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, ok := l.acquire("a", now); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if allowed != loginFreeAttempts {
		t.Fatalf("allowed = %d, want %d", allowed, loginFreeAttempts)
	}
}

func TestLoginLimiterIsBounded(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_000_000, 0)
	for i := range loginMaxTracked + 100 {
		l.acquire(fmt.Sprintf("client-%d", i), now)
	}
	if got := len(l.entries); got > loginMaxTracked+1 {
		t.Fatalf("tracked entries = %d", got)
	}
	now = now.Add(loginForgetAfter)
	if _, ok := l.acquire("fresh", now); !ok {
		t.Fatal("new client refused after idle entries expired")
	}
	if got := len(l.entries); got != 1 {
		t.Fatalf("entries after prune = %d, want 1", got)
	}
}

func TestLoginClientKey(t *testing.T) {
	for _, c := range []struct{ remote, want string }{
		{"192.0.2.1:1234", "192.0.2.1"},
		{"[::ffff:192.0.2.1]:1234", "192.0.2.1"},
		{"[2001:db8:1:2:aaaa::1]:1234", "2001:db8:1:2::/64"},
		{"[2001:db8:1:2:bbbb::2]:1234", "2001:db8:1:2::/64"},
		{"[fe80::1%eth0]:1234", "fe80::/64"},
		{"not-an-address", "not-an-address"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.RemoteAddr = c.remote
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		if got := loginClientKey(r); got != c.want {
			t.Errorf("loginClientKey(%q) = %q, want %q", c.remote, got, c.want)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, c := range []struct {
		password, want string
	}{
		{"1234567", authErrPasswordTooShort},
		{"12345678", ""},
		{"パスワード十文字以上", ""},
		{"パスワード", authErrPasswordTooShort},
		{strings.Repeat("a", passwordMaxBytes), ""},
		{strings.Repeat("a", passwordMaxBytes+1), authErrPasswordTooLong},
	} {
		if got := passwordPolicyError(c.password); got != c.want {
			t.Errorf("passwordPolicyError(%q) = %q, want %q", c.password, got, c.want)
		}
	}
}

func TestPasswordFingerprintDoesNotExposeHash(t *testing.T) {
	key := []byte("fingerprint-test-key")
	hash := "$2a$10$abcdefghijklmnopqrstuv"
	got := passwordFingerprint(key, hash)
	if got == "" || strings.Contains(got, hash) {
		t.Fatalf("fingerprint = %q", got)
	}
	if got == passwordFingerprint(key, hash+"x") || got == passwordFingerprint([]byte("other-key"), hash) {
		t.Fatal("fingerprint must depend on both the hash and the key")
	}
	if passwordFingerprint(key, "") != "" {
		t.Fatal("an unset password has no fingerprint")
	}
}

func TestParseSessionJWTRejectsUnsafeTokens(t *testing.T) {
	key := []byte("parse-test-key")
	sign := func(method jwt.SigningMethod, claims jwt.Claims, signKey any) string {
		t.Helper()
		tok, err := jwt.NewWithClaims(method, claims).SignedString(signKey)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	future := jwt.NewNumericDate(time.Now().Add(time.Hour))
	past := jwt.NewNumericDate(time.Now().Add(-time.Hour))
	for name, tok := range map[string]string{
		"none algorithm": sign(jwt.SigningMethodNone, jwt.RegisteredClaims{ExpiresAt: future}, jwt.UnsafeAllowNoneSignatureType),
		"other HMAC":     sign(jwt.SigningMethodHS384, jwt.RegisteredClaims{ExpiresAt: future}, key),
		"no expiry":      sign(jwt.SigningMethodHS256, jwt.RegisteredClaims{}, key),
		"expired":        sign(jwt.SigningMethodHS256, jwt.RegisteredClaims{ExpiresAt: past}, key),
		"wrong key":      sign(jwt.SigningMethodHS256, jwt.RegisteredClaims{ExpiresAt: future}, []byte("other")),
	} {
		if _, ok := parseSessionJWT(tok, key); ok {
			t.Errorf("%s: token was accepted", name)
		}
	}
}

// TestAuthFlowHardening exercises the handlers against a real settings table.
func TestAuthFlowHardening(t *testing.T) {
	s, handler, store := newAuthTestServer(t)
	s.setupToken = testSetupToken
	type reply struct {
		code  int
		token string
		retry string
	}
	do := func(path, token, body string) reply {
		t.Helper()
		method := http.MethodPost
		if body == "" {
			method = http.MethodGet
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var payload struct{ Token string }
		_ = json.Unmarshal(w.Body.Bytes(), &payload)
		return reply{w.Code, payload.Token, w.Header().Get("Retry-After")}
	}
	// Generated per run, so the test carries no credential-shaped literals.
	var (
		first  = rand.Text()
		second = rand.Text()
		wrong  = rand.Text()
	)
	const (
		protected = authProbePath
		tooShort  = "short"
	)
	jsonBody := func(fields map[string]string) string {
		t.Helper()
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	login := func(password string) reply {
		t.Helper()
		return do("/api/auth/login", "", jsonBody(map[string]string{"username": "Liminwall", "password": password}))
	}
	initialize := func(password string) reply {
		t.Helper()
		return do("/api/auth/init", "", jsonBody(map[string]string{"password": password, "setup_token": testSetupToken}))
	}
	changePassword := func(token, current, next string) reply {
		t.Helper()
		return do("/api/auth/change-password", token, jsonBody(map[string]string{"old_password": current, "new_password": next}))
	}

	if got := initialize(tooShort); got.code != http.StatusBadRequest {
		t.Fatalf("short init password: %d", got.code)
	}
	initial := initialize(first)
	if initial.code != http.StatusOK {
		t.Fatalf("init: %d", initial.code)
	}
	if got := do(protected, initial.token, ""); got.code != http.StatusOK {
		t.Fatalf("token from init: %d", got.code)
	}

	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := do(protected, legacy, ""); got.code != http.StatusUnauthorized {
		t.Fatalf("token without a password binding: %d", got.code)
	}

	session := login(first)
	if session.code != http.StatusOK {
		t.Fatalf("login: %d", session.code)
	}
	if got := changePassword(session.token, wrong, second); got.code != http.StatusForbidden {
		t.Fatalf("wrong current password: %d", got.code)
	}
	if got := changePassword(session.token, first, tooShort); got.code != http.StatusBadRequest {
		t.Fatalf("short new password: %d", got.code)
	}
	if got := do(protected, session.token, ""); got.code != http.StatusOK {
		t.Fatalf("session after failed changes: %d", got.code)
	}

	changed := changePassword(session.token, first, second)
	if changed.code != http.StatusOK || changed.token == "" {
		t.Fatalf("change password: %d token=%q", changed.code, changed.token)
	}
	for name, tok := range map[string]string{"init token": initial.token, "login token": session.token} {
		if got := do(protected, tok, ""); got.code != http.StatusUnauthorized {
			t.Errorf("%s after password change: %d", name, got.code)
		}
	}
	if got := do(protected, changed.token, ""); got.code != http.StatusOK {
		t.Fatalf("replacement token: %d", got.code)
	}

	// A hash replaced directly in the database, as reset-password.sh does.
	if _, err := store.Exec("UPDATE settings SET value = '$2a$10$reset' WHERE key = $1", authPassKey); err != nil {
		t.Fatal(err)
	}
	if got := do(protected, changed.token, ""); got.code != http.StatusUnauthorized {
		t.Fatalf("token after external reset: %d", got.code)
	}
	if err := (&db.DB{DB: store}).SetSetting(authPassKey, ""); err != nil {
		t.Fatal(err)
	}
	restored := initialize(first)
	if restored.code != http.StatusOK {
		t.Fatalf("re-init: %d", restored.code)
	}

	for i := range loginFreeAttempts {
		if got := login(wrong); got.code != http.StatusUnauthorized {
			t.Fatalf("failed login %d: %d", i+1, got.code)
		}
	}
	locked := login(first)
	if locked.code != http.StatusTooManyRequests || locked.retry == "" || locked.token != "" {
		t.Fatalf("locked login: %+v", locked)
	}

	s.loginLimiter.reset("192.0.2.1")
	if got := login(first); got.code != http.StatusOK {
		t.Fatalf("login after lockout cleared: %d", got.code)
	}

	token := restored.token
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]reply{
		"protected route": do(protected, token, ""),
		"login":           login(first),
		"change password": changePassword(token, first, second),
	} {
		if got.code != http.StatusInternalServerError || got.token != "" {
			t.Errorf("%s with database down: %+v", name, got)
		}
	}
}

// newAuthTestServer returns a server on an isolated schema. Its handler serves the
// real routes, plus authProbePath behind requireAuth.
func newAuthTestServer(t *testing.T) (*Server, http.Handler, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("LIMINWALL_AUTH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_AUTH_TEST_PG_DSN is required for the isolated authentication test")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid authentication test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	schema := "liminwall_auth_test_" + strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	})
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = make(map[string]string)
	}
	cfg.RuntimeParams["search_path"] = schema
	store := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { store.Close() })
	if _, err := store.ExecContext(t.Context(), `
CREATE TABLE settings (key text PRIMARY KEY, value text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: &db.DB{DB: store}}, jwtKey: []byte("auth-hardening-test-key-only")}
	routes := s.Handler()
	probe := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == authProbePath {
			probe.ServeHTTP(w, r)
			return
		}
		routes.ServeHTTP(w, r)
	}), store
}
