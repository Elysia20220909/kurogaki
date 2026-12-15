package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/Elysia20220909/liminwall/internal/security/passwordhash"
)

const argon2idPrefix = "$argon2id$v=19$"

// passwordUpgradeFixture drives the real auth routes against an isolated
// settings table. Passwords are generated per run, so the tests carry no
// credential-shaped literals.
type passwordUpgradeFixture struct {
	t       *testing.T
	s       *Server
	handler http.Handler
	store   *sql.DB
}

func newPasswordUpgradeFixture(t *testing.T) *passwordUpgradeFixture {
	t.Helper()
	s, handler, store := newAuthTestServer(t)
	s.setupToken = testSetupToken
	return &passwordUpgradeFixture{t: t, s: s, handler: handler, store: store}
}

func (f *passwordUpgradeFixture) post(path, token string, fields map[string]string) (code int, newToken string) {
	f.t.Helper()
	body, err := json.Marshal(fields)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	var payload struct{ Token string }
	_ = json.Unmarshal(w.Body.Bytes(), &payload)
	return w.Code, payload.Token
}

func (f *passwordUpgradeFixture) login(password string) (int, string) {
	f.t.Helper()
	return f.post("/api/auth/login", "", map[string]string{"username": "Liminwall", "password": password})
}

// sessionWorks reports whether token passes requireAuth.
func (f *passwordUpgradeFixture) sessionWorks(token string) bool {
	f.t.Helper()
	r := httptest.NewRequest(http.MethodGet, authProbePath, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w.Code == http.StatusOK
}

func (f *passwordUpgradeFixture) stored() string {
	f.t.Helper()
	var value string
	if err := f.store.QueryRow("SELECT value FROM settings WHERE key = $1", authPassKey).Scan(&value); err != nil {
		f.t.Fatal(err)
	}
	return value
}

func (f *passwordUpgradeFixture) setStored(value string) {
	f.t.Helper()
	if _, err := f.store.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, authPassKey, value); err != nil {
		f.t.Fatal(err)
	}
}

// seedLegacy stores a bcrypt hash as releases before RFC 0007 did, and returns
// the hash and a session issued under it.
func (f *passwordUpgradeFixture) seedLegacy(password string) (hash, session string) {
	f.t.Helper()
	raw, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		f.t.Fatal(err)
	}
	f.setStored(string(raw))
	session, err = signSessionJWT(f.s.jwtKey, string(raw))
	if err != nil {
		f.t.Fatal(err)
	}
	if !f.sessionWorks(session) {
		f.t.Fatal("the session issued under the legacy hash does not work before the upgrade")
	}
	return string(raw), session
}

func TestLoginUpgradesLegacyBcryptHash(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	legacy, earlier := f.seedLegacy(password)

	code, token := f.login(password)
	if code != http.StatusOK || token == "" {
		t.Fatalf("login with a bcrypt hash: %d", code)
	}
	upgraded := f.stored()
	if !strings.HasPrefix(upgraded, argon2idPrefix) || upgraded == legacy {
		t.Fatalf("stored hash after login does not start with %s", argon2idPrefix)
	}
	if !f.sessionWorks(token) {
		t.Fatal("the session returned by the upgrading login does not work")
	}
	if !f.sessionWorks(earlier) {
		t.Fatal("a session issued before the upgrade stopped working, though the password did not change")
	}

	code, again := f.login(password)
	if code != http.StatusOK || !f.sessionWorks(again) {
		t.Fatalf("second login: %d", code)
	}
	if f.stored() != upgraded {
		t.Fatal("a login with a current hash rewrote it")
	}
	if !f.sessionWorks(token) || !f.sessionWorks(earlier) {
		t.Fatal("a later login ended the earlier sessions")
	}
}

func TestWrongPasswordNeverUpgradesHash(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	legacy, _ := f.seedLegacy(rand.Text())
	if code, token := f.login(rand.Text()); code != http.StatusUnauthorized || token != "" {
		t.Fatalf("wrong password: %d", code)
	}
	if code, token := f.post("/api/auth/login", "", map[string]string{"username": "someone", "password": rand.Text()}); code != http.StatusUnauthorized || token != "" {
		t.Fatalf("wrong user name: %d", code)
	}
	if f.stored() != legacy {
		t.Fatal("a failed login changed the stored hash")
	}
}

// A password changed outside the server (reset-password.sh) must still end every
// session, including the ones the upgrade carried over.
func TestExternalResetEndsSessionsCarriedOverByUpgrade(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	_, earlier := f.seedLegacy(password)
	code, token := f.login(password)
	if code != http.StatusOK || !f.sessionWorks(token) || !f.sessionWorks(earlier) {
		t.Fatalf("login before the reset: %d", code)
	}
	reset, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	f.setStored(string(reset))
	if f.sessionWorks(token) {
		t.Error("the upgraded session survived an external reset")
	}
	if f.sessionWorks(earlier) {
		t.Error("the carried-over session survived an external reset")
	}
}

func TestChangePasswordStoresArgon2idAndEndsOtherSessions(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password, next := rand.Text(), rand.Text()
	legacy, earlier := f.seedLegacy(password)

	// The current password is checked against the bcrypt hash directly.
	code, replacement := f.post("/api/auth/change-password", earlier, map[string]string{"old_password": password, "new_password": next})
	if code != http.StatusOK || replacement == "" {
		t.Fatalf("change password on a bcrypt hash: %d", code)
	}
	if stored := f.stored(); !strings.HasPrefix(stored, argon2idPrefix) || stored == legacy {
		t.Fatalf("stored hash after the change does not start with %s", argon2idPrefix)
	}
	if !f.sessionWorks(replacement) {
		t.Fatal("the replacement session does not work")
	}
	if f.sessionWorks(earlier) {
		t.Fatal("a session from before the password change still works")
	}
	if code, _ := f.login(password); code != http.StatusUnauthorized {
		t.Fatalf("login with the old password: %d", code)
	}
	if code, token := f.login(next); code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login with the new password: %d", code)
	}
}

// The upgrade keeps earlier sessions alive, but a password change after it must
// not: the carry-over is bound to the hash the upgrade wrote.
func TestPasswordChangeAfterUpgradeEndsCarriedOverSessions(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password, next := rand.Text(), rand.Text()
	_, earlier := f.seedLegacy(password)
	code, token := f.login(password)
	if code != http.StatusOK || !f.sessionWorks(earlier) {
		t.Fatalf("upgrading login: %d", code)
	}
	code, replacement := f.post("/api/auth/change-password", token, map[string]string{"old_password": password, "new_password": next})
	if code != http.StatusOK || !f.sessionWorks(replacement) {
		t.Fatalf("change password: %d", code)
	}
	if f.sessionWorks(earlier) {
		t.Error("the carried-over session survived a password change")
	}
	if f.sessionWorks(token) {
		t.Error("the upgraded session survived a password change")
	}
}

func TestSetupStoresArgon2id(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	code, token := f.post("/api/auth/init", "", map[string]string{"password": password, "setup_token": testSetupToken})
	if code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("init: %d", code)
	}
	stored := f.stored()
	if !strings.HasPrefix(stored, argon2idPrefix) {
		t.Fatalf("stored hash after setup does not start with %s", argon2idPrefix)
	}
	if code, token := f.login(password); code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login after setup: %d", code)
	}
	if f.stored() != stored {
		t.Fatal("the first login rewrote a hash that setup had just stored")
	}
}

// A stored value the server cannot use must refuse every login, not let one in
// and not burn memory: a tampered value asking for 4 TiB is the case that matters.
func TestLoginFailsClosedOnUnusableStoredHash(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	const saltAndTag = "$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for name, stored := range map[string]string{
		"the password itself":  password,
		"oversized parameters": argon2idPrefix + "m=4294967295,t=4294967295,p=255" + saltAndTag,
		"unknown scheme":       "$scrypt$ln=17,r=8,p=1" + saltAndTag,
	} {
		f.setStored(stored)
		if code, token := f.login(password); code != http.StatusUnauthorized || token != "" {
			t.Errorf("%s: login returned %d", name, code)
		}
		if f.stored() != stored {
			t.Errorf("%s: the login rewrote the stored value", name)
		}
		f.s.loginLimiter.reset("192.0.2.1")
	}
}

// When the new hash cannot be written, the login still succeeds on the hash that
// was verified, and nothing is lost.
func TestLoginSucceedsWhenUpgradeCannotBeStored(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	legacy, earlier := f.seedLegacy(password)
	if _, err := f.store.Exec(`
CREATE FUNCTION refuse_settings_write() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'settings are read-only in this test'; END $$;
CREATE TRIGGER refuse_settings_write BEFORE INSERT OR UPDATE ON settings
FOR EACH ROW EXECUTE FUNCTION refuse_settings_write()`); err != nil {
		t.Fatal(err)
	}
	code, token := f.login(password)
	if code != http.StatusOK || token == "" {
		t.Fatalf("login while the hash cannot be rewritten: %d", code)
	}
	if f.stored() != legacy {
		t.Fatal("the stored hash changed although the write was refused")
	}
	if !f.sessionWorks(token) || !f.sessionWorks(earlier) {
		t.Fatal("sessions do not work after a failed upgrade")
	}

	// Once writes work again, the next login completes the upgrade.
	if _, err := f.store.Exec("DROP TRIGGER refuse_settings_write ON settings"); err != nil {
		t.Fatal(err)
	}
	if code, later := f.login(password); code != http.StatusOK || !f.sessionWorks(later) {
		t.Fatalf("login after writes were restored: %d", code)
	}
	if !strings.HasPrefix(f.stored(), argon2idPrefix) {
		t.Fatal("the upgrade was not retried on the next login")
	}
	if !f.sessionWorks(token) {
		t.Fatal("the session from the failed upgrade ended when the upgrade completed")
	}
}

// bcrypt ignores everything after 72 bytes. A longer input that logged in before
// keeps logging in, and is not re-hashed: Argon2id would bind the whole input,
// which could lock out whoever relied on the truncation.
func TestOverlongInputOnBcryptHashIsNotUpgraded(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := strings.Repeat(rand.Text(), 4)[:passwordMaxBytes]
	legacy, _ := f.seedLegacy(password)
	if code, token := f.login(password + rand.Text()); code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login with an input longer than bcrypt reads: %d", code)
	}
	if f.stored() != legacy {
		t.Fatal("an input longer than the password limit triggered the upgrade")
	}
	if code, _ := f.login(password); code != http.StatusOK {
		t.Fatalf("login with the exact password: %d", code)
	}
	if !strings.HasPrefix(f.stored(), argon2idPrefix) {
		t.Fatal("the exact password did not trigger the upgrade")
	}
	// After the upgrade the whole input counts.
	if code, _ := f.login(password + rand.Text()); code != http.StatusUnauthorized {
		t.Fatalf("overlong input against an Argon2id hash: %d", code)
	}
}

// reset-password.sh builds the hash inside PostgreSQL with pgcrypto. This runs
// the same expression, so the script's output is checked against the real thing.
func TestResetScriptHashLogsInAndIsUpgraded(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	if _, err := f.store.Exec("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public"); err != nil {
		t.Skipf("pgcrypto is not available to this role: %v", err)
	}
	password := rand.Text()
	if _, err := f.store.Exec(`
INSERT INTO settings(key, value) VALUES ($1, public.crypt($2, public.gen_salt('bf', 10)))`, authPassKey, password); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.stored(), "$2a$10$") {
		t.Fatal("pgcrypto did not produce the bcrypt form the script documents")
	}
	if code, _ := f.login(rand.Text()); code != http.StatusUnauthorized {
		t.Fatalf("wrong password after a reset: %d", code)
	}
	code, token := f.login(password)
	if code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login after a reset: %d", code)
	}
	if !strings.HasPrefix(f.stored(), argon2idPrefix) {
		t.Fatal("the hash written by the reset was not upgraded on login")
	}
}

func (f *passwordUpgradeFixture) carryover() string {
	f.t.Helper()
	var value string
	err := f.store.QueryRow("SELECT value FROM settings WHERE key = $1", authCarryoverKey).Scan(&value)
	if err != nil && err != sql.ErrNoRows {
		f.t.Fatal(err)
	}
	return value
}

// The carry-over reaches back one hash only. A session from before an external
// reset must stay ended when the reset hash is upgraded afterwards.
func TestUpgradeAfterExternalResetDoesNotReviveEarlierSessions(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	_, beforeReset := f.seedLegacy(rand.Text())
	password := rand.Text()
	resetHash, afterReset := f.seedLegacy(password)
	if f.sessionWorks(beforeReset) {
		t.Fatal("the session from before the reset works right after it")
	}
	if code, token := f.login(password); code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login after the reset: %d", code)
	}
	if stored := f.stored(); !strings.HasPrefix(stored, argon2idPrefix) || stored == resetHash {
		t.Fatal("the reset hash was not upgraded")
	}
	if f.sessionWorks(beforeReset) {
		t.Error("the upgrade revived a session from before the reset")
	}
	if !f.sessionWorks(afterReset) {
		t.Error("a session issued under the reset hash ended at the upgrade")
	}
}

// The swap is conditional: an upgrade computed from a hash that has since been
// replaced (a password change or a reset racing the login) must write nothing.
func TestUpgradeLeavesAReplacedHashAlone(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	old, _ := f.seedLegacy(password)
	replaced, _ := f.seedLegacy(rand.Text())
	carryoverBefore := f.carryover()

	r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	if got := f.s.upgradePasswordHash(r, f.s.m.pg, old, password); got != old {
		t.Fatal("the upgrade did not return the hash that was verified")
	}
	if f.stored() != replaced {
		t.Fatal("a stale upgrade overwrote the hash that replaced it")
	}
	if f.carryover() != carryoverBefore {
		t.Fatal("a stale upgrade wrote a carry-over")
	}
}

// The hash and the carry-over are written together or not at all: a hash
// upgraded without its carry-over would end every other session.
func TestUpgradeIsRolledBackWhenCarryoverCannotBeStored(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	legacy, earlier := f.seedLegacy(password)
	if _, err := f.store.Exec(`
CREATE FUNCTION refuse_carryover_write() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.key = '` + authCarryoverKey + `' THEN RAISE EXCEPTION 'carry-over is read-only in this test'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER refuse_carryover_write BEFORE INSERT OR UPDATE ON settings
FOR EACH ROW EXECUTE FUNCTION refuse_carryover_write()`); err != nil {
		t.Fatal(err)
	}
	code, token := f.login(password)
	if code != http.StatusOK || !f.sessionWorks(token) {
		t.Fatalf("login while the carry-over cannot be written: %d", code)
	}
	if f.stored() != legacy {
		t.Fatal("the hash was upgraded without its carry-over")
	}
	if !f.sessionWorks(earlier) {
		t.Fatal("an earlier session ended although the upgrade did not happen")
	}
}

// When no hashing slot frees up in time, the answer is 503: the password was
// not checked, so it is neither accepted nor called wrong.
func TestPasswordEndpointsAnswer503WhenHashingIsBusy(t *testing.T) {
	f := newPasswordUpgradeFixture(t)
	password := rand.Text()
	legacy, session := f.seedLegacy(password)
	restoreVerify, restoreHash := verifyPassword, hashPassword
	t.Cleanup(func() { verifyPassword, hashPassword = restoreVerify, restoreHash })
	verifyPassword = func(context.Context, string, string) (bool, bool, error) {
		return false, false, passwordhash.ErrBusy
	}

	body := func(w *httptest.ResponseRecorder) string { return w.Body.String() }
	do := func(path, token string, fields map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(encoded)))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		return w
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"login":           do("/api/auth/login", "", map[string]string{"username": "Liminwall", "password": password}),
		"change password": do("/api/auth/change-password", session, map[string]string{"old_password": password, "new_password": rand.Text()}),
	} {
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(body(w), authErrPasswordBusy) || strings.Contains(body(w), "token") {
			t.Errorf("%s while hashing is busy: %d %s", name, w.Code, body(w))
		}
	}
	if f.stored() != legacy {
		t.Fatal("a busy check changed the stored hash")
	}

	// Verification works again, but the new hash cannot be computed in time.
	verifyPassword = restoreVerify
	hashPassword = func(context.Context, string) (string, error) { return "", passwordhash.ErrBusy }
	if w := do("/api/auth/change-password", session, map[string]string{"old_password": password, "new_password": rand.Text()}); w.Code != http.StatusServiceUnavailable {
		t.Errorf("change password while the new hash is busy: %d", w.Code)
	}
	// The login itself succeeded; only the upgrade is put off.
	if w := do("/api/auth/login", "", map[string]string{"username": "Liminwall", "password": password}); w.Code != http.StatusOK {
		t.Errorf("login while the upgrade is busy: %d", w.Code)
	}
	if f.stored() != legacy {
		t.Fatal("the stored hash changed although no new hash could be computed")
	}
	f.setStored("")
	if w := do("/api/auth/init", "", map[string]string{"password": password, "setup_token": testSetupToken}); w.Code != http.StatusServiceUnavailable {
		t.Errorf("init while hashing is busy: %d", w.Code)
	}
}
