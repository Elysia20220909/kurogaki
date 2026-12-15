package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/defense/securitysource"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006. The fixtures are built at run time and are not credentials.

func fixtureMasterKey(c string) []byte { return []byte(strings.Repeat(c, secretbox.MinMasterLen)) }

func fixtureSecretValue(tag string) string { return strings.Repeat("f", 20) + "-" + tag + "-wxyz" }

// legacySourceCipher writes security-source credentials the way versions before
// RFC 0006 did: AES-256-GCM under SHA-256(label || master key), nonce first, no prefix.
func legacySourceCipher(t *testing.T, master []byte, c securitysource.Credentials) []byte {
	t.Helper()
	key := sha256.Sum256(append([]byte("liminwall-security-sources/v1\x00"), master...))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nonce, nonce, raw, []byte("security-source-credentials/v1"))
}

func TestLLMProfileDTOReportsUnreadableKey(t *testing.T) {
	out, err := json.Marshal(llmProfileDTO(&db.LLMProfile{ID: 3, Name: "p", Format: "openai", Model: "m", APIKeyHint: "…wxyz", APIKeyUnreadable: true}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"key_unreadable":true`) {
		t.Fatalf("the profile does not report its unreadable key: %s", out)
	}
	out, err = json.Marshal(llmProfileDTO(&db.LLMProfile{ID: 3, Name: "p", Format: "openai", Model: "m", APIKey: fixtureSecretValue("dto")}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "key_unreadable") || strings.Contains(string(out), fixtureSecretValue("dto")) {
		t.Fatalf("a readable profile reports key_unreadable, or the response carries the key: %s", out)
	}
}

func TestTaskLLMResolutionAsksToReenterUnreadableKey(t *testing.T) {
	got := (&Server{}).resolutionFromProfile(&db.LLMProfile{ID: 3, Name: "p", Format: "openai", Model: "m", APIKeyUnreadable: true}, "task")
	if got.Available || got.Reason != reasonLLMProfileKeyUnreadable {
		t.Fatalf("available = %v, reason = %q; want false and %q", got.Available, got.Reason, reasonLLMProfileKeyUnreadable)
	}
	if none := (&Server{}).resolutionFromProfile(&db.LLMProfile{ID: 3, Name: "p", Format: "openai", Model: "m"}, "task"); none.Reason != reasonLLMProfileNoAPIKey {
		t.Fatalf("a profile without a key: reason = %q, want %q", none.Reason, reasonLLMProfileNoAPIKey)
	}
}

// New values carry the versioned prefix and are sealed under the purpose's own
// subkey: the key older versions derived from the master key does not open them.
func TestSecuritySourceCredentialsUseOwnSubkey(t *testing.T) {
	master := fixtureMasterKey("m")
	s := &Server{jwtKey: master}
	auth := securitysource.Credentials{Username: "reader", Password: fixtureSecretValue("source")}
	stored, err := s.encryptSourceCredentials(auth)
	if err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(string(stored)) {
		t.Fatalf("new credentials are not stored in the %q format", secretbox.Prefix)
	}
	if bytes.Contains(stored, []byte(auth.Password)) {
		t.Fatal("the stored value contains the password")
	}
	out, err := s.securitySourceCredentials(&db.SecuritySource{SecretCipher: stored})
	if err != nil || out != auth {
		t.Fatalf("round trip failed: %v", err)
	}

	legacyKey := sha256.Sum256(append([]byte("liminwall-security-sources/v1\x00"), master...))
	box, err := secretbox.New(legacyKey[:], securitySourcePurpose)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Open(string(stored), securitySourceContext); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("a key derived the old way is involved in the new format: err = %v", err)
	}
	other, err := secretbox.New(master, db.ProfileKeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(string(stored), securitySourceContext); !errors.Is(err, secretbox.ErrOpen) {
		t.Fatalf("the LLM profile subkey opened security-source credentials: err = %v", err)
	}
}

// Rows written before RFC 0006 keep working without a migration.
func TestSecuritySourceLegacyCiphertextStillOpens(t *testing.T) {
	master := fixtureMasterKey("m")
	s := &Server{jwtKey: master}
	auth := securitysource.Credentials{Token: fixtureSecretValue("legacy")}
	legacy := legacySourceCipher(t, master, auth)
	out, err := s.securitySourceCredentials(&db.SecuritySource{SecretCipher: legacy})
	if err != nil || out != auth {
		t.Fatalf("legacy ciphertext did not open: %v", err)
	}
	legacy[len(legacy)-1] ^= 1
	if _, err := s.securitySourceCredentials(&db.SecuritySource{SecretCipher: legacy}); err == nil {
		t.Fatal("tampered legacy ciphertext was accepted")
	}
}

// Another master key (jwt.key replaced): a clear error that asks for the
// credentials again, no panic, and neither the secret nor the stored value in it.
func TestSecuritySourceCredentialsWithOtherMasterKey(t *testing.T) {
	auth := securitysource.Credentials{Token: fixtureSecretValue("rekey")}
	stored, err := (&Server{jwtKey: fixtureMasterKey("m")}).encryptSourceCredentials(auth)
	if err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(string(stored)) {
		t.Fatalf("new credentials are not stored in the %q format", secretbox.Prefix)
	}
	for name, reader := range map[string]*Server{"other master key": {jwtKey: fixtureMasterKey("n")}, "no master key": {}} {
		out, err := reader.securitySourceCredentials(&db.SecuritySource{SecretCipher: stored})
		if err == nil || out != (securitysource.Credentials{}) {
			t.Fatalf("%s: the credentials were returned", name)
		}
		if strings.Contains(err.Error(), auth.Token) || strings.Contains(err.Error(), string(stored)) {
			t.Fatalf("%s: the error carries the secret or the stored value: %q", name, err.Error())
		}
	}
}

// The startup report names profiles and counts. A key never reaches the log,
// also not through an error that the database layer returned.
func TestSecretsMigrationLogNamesProfilesNotKeys(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	logProfileKeyMigration(db.ProfileKeyMigration{Encrypted: 2, Unreadable: []string{"t-profile-lost"}}, errors.New("simulated failure"), false)
	out := buf.String()
	for _, want := range []string{"2", "t-profile-lost", "simulated failure", "jwt.key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the report lacks %q: %s", want, out)
		}
	}
	buf.Reset()
	logProfileKeyMigration(db.ProfileKeyMigration{}, nil, false)
	if buf.Len() != 0 {
		t.Fatalf("nothing to report, yet the log says: %s", buf.String())
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs it) ----

// A server seals the keys it stores. A server on another master key (jwt.key was
// replaced) reports "enter the key again" and never hands the stored value to a
// provider; no response, log line or config carries the key.
func TestServerSealsProfileKeysAndAsksAgainAfterKeyChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	key := fixtureSecretValue("server")
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-secrets-server", Format: "openai", Model: "m", APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) }()

	var row string
	if err := m.pg.QueryRow(`SELECT row_to_json(p)::text FROM llm_profiles p WHERE id=$1`, id).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, key) {
		t.Fatal("the row contains the plaintext API key although the server is running")
	}
	if cfg, ok := s.loadProfileConfig(id); !ok || cfg.APIKey != key {
		t.Fatal("the server does not read back the key it stored")
	}

	list := func(srv *Server) string {
		w := httptest.NewRecorder()
		srv.pgListProfiles(w, httptest.NewRequest("GET", "/api/llm/profiles", nil))
		if w.Code != 200 {
			t.Fatalf("list profiles: %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	entry := func(body string) map[string]any {
		var out struct {
			Profiles []map[string]any `json:"profiles"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		for _, p := range out.Profiles {
			if p["name"] == "t-secrets-server" {
				return p
			}
		}
		t.Fatal("the profile is missing from the list")
		return nil
	}
	body := list(s)
	if p := entry(body); p["key_unreadable"] != nil || p["api_key_hint"] != "…"+key[len(key)-4:] {
		t.Fatalf("readable profile: key_unreadable = %v, hint = %v", p["key_unreadable"], p["api_key_hint"])
	}

	// jwt.key was replaced: another directory, so New generates another master key.
	td2 := t.TempDir()
	s2 := New(context.Background(), m, td2, td2, td2)
	body2 := list(s2)
	if p := entry(body2); p["key_unreadable"] != true {
		t.Fatalf("after a master key change the profile does not ask for the key again: %v", p)
	}
	cfg, ok := s2.loadProfileConfig(id)
	if ok || cfg.APIKey != "" {
		t.Fatal("a profile whose key does not open is treated as usable")
	}
	stored := ""
	if err := m.pg.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"first list": body, "second list": body2, "log": logs.String()} {
		if strings.Contains(text, key) {
			t.Fatalf("the %s carries the plaintext API key", name)
		}
		if strings.Contains(text, stored) {
			t.Fatalf("the %s carries the stored ciphertext", name)
		}
	}
}

// ---- review of #184 ----

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	return &buf
}

// While the stored key does not open (jwt.key differs), an update without a key
// must not move the profile to another endpoint: once the old jwt.key is back, the
// stored key would be sent there.
func TestUnreadableStoredKeyBlocksEndpointChange(t *testing.T) {
	stored := &db.LLMProfile{ID: 3, Format: "openai", BaseURL: "https://llm.example.test/v1", APIKeyUnreadable: true}
	moved := &db.LLMProfile{ID: 3, Format: "openai", BaseURL: "https://other.example.test/v1"}
	if !storedKeyBlocksUpdate(moved, stored) {
		t.Fatal("an update without a key moved a profile with an unreadable stored key to another Base URL")
	}
	otherFormat := &db.LLMProfile{ID: 3, Format: "anthropic", BaseURL: "https://llm.example.test/v1"}
	if !storedKeyBlocksUpdate(otherFormat, stored) {
		t.Fatal("an update without a key moved a profile with an unreadable stored key to another provider")
	}
	same := &db.LLMProfile{ID: 3, Format: "openai", BaseURL: "https://llm.example.test/v1/", Model: "renamed"}
	if storedKeyBlocksUpdate(same, stored) {
		t.Fatal("an update that keeps the endpoint was refused")
	}
	// The rules for a readable key and for no key at all stay as they were.
	readable := &db.LLMProfile{ID: 3, Format: "openai", BaseURL: "https://llm.example.test/v1", APIKey: fixtureSecretValue("kept")}
	if !storedKeyBlocksUpdate(moved, readable) || storedKeyBlocksUpdate(same, readable) {
		t.Fatal("the rule for a readable stored key changed")
	}
	if storedKeyBlocksUpdate(moved, &db.LLMProfile{ID: 3, Format: "openai", BaseURL: "https://llm.example.test/v1"}) {
		t.Fatal("a profile without any stored key cannot change its endpoint any more")
	}
}

func TestSealedLookingKeyIsRefusedWithAMessage(t *testing.T) {
	if msg := sealedLookingKeyError(secretbox.Prefix + "AAAA"); msg != errLLMKeySealedLooking {
		t.Fatalf("message = %q, want %q", msg, errLLMKeySealedLooking)
	}
	for _, ok := range []string{"", fixtureSecretValue("plain"), "x" + secretbox.Prefix} {
		if msg := sealedLookingKeyError(ok); msg != "" {
			t.Fatalf("an ordinary key was refused: %q", msg)
		}
	}
}

func TestUnreadableActiveProfileIsLogged(t *testing.T) {
	buf := captureLog(t)
	logUnreadableActiveProfile(&db.LLMProfile{ID: 3, Name: "t-profile-active", APIKeyHint: "…wxyz", APIKeyUnreadable: true})
	if out := buf.String(); !strings.Contains(out, "t-profile-active") || strings.Contains(out, "wxyz") {
		t.Fatalf("the log must name the profile and carry nothing of the key: %q", out)
	}
	buf.Reset()
	logUnreadableActiveProfile(nil)
	logUnreadableActiveProfile(&db.LLMProfile{ID: 3, Name: "t-profile-active"})
	if buf.Len() != 0 {
		t.Fatalf("nothing to report, yet the log says: %s", buf.String())
	}
}

// A jwt.key made at this very start cannot open what an earlier key sealed. That is
// the sign of a key location that does not survive a restart, and the log says so.
func TestSecretsMigrationLogWarnsWhenTheKeyIsNewAndRowsAreSealed(t *testing.T) {
	buf := captureLog(t)
	logProfileKeyMigration(db.ProfileKeyMigration{Unreadable: []string{"t-profile-lost"}}, nil, true)
	out := buf.String()
	for _, want := range []string{"t-profile-lost", "LIMINWALL_KEY_DIR"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the warning lacks %q: %s", want, out)
		}
	}
	// A new key and nothing sealed is an ordinary first start.
	buf.Reset()
	logProfileKeyMigration(db.ProfileKeyMigration{Encrypted: 1}, nil, true)
	if strings.Contains(buf.String(), "LIMINWALL_KEY_DIR") {
		t.Fatalf("a first start was reported as a lost key: %s", buf.String())
	}
}

func TestLoadOrCreateJWTKeyCreatesOnlyWhenTheFileIsMissing(t *testing.T) {
	captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, jwtKeyFilename)

	key, created, err := loadOrCreateJWTKey(dir, dir)
	if err != nil || !created || len(key) < secretbox.MinMasterLen {
		t.Fatalf("first start: %d bytes, created = %v, err = %v; want a new key", len(key), created, err)
	}
	again, created, err := loadOrCreateJWTKey(dir, dir)
	if err != nil || created || !bytes.Equal(again, key) {
		t.Fatalf("second start: same key = %v, created = %v, err = %v; want the same key, not created", bytes.Equal(again, key), created, err)
	}

	// Too short: stop, and leave the file as it is.
	short := []byte(strings.Repeat("s", secretbox.MinMasterLen-1))
	if err := os.WriteFile(path, short, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, created, err := loadOrCreateJWTKey(dir, dir); err == nil || created || got != nil {
		t.Fatalf("short key file: %d bytes, created = %v, err = %v; want an error and no key", len(got), created, err)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, short) {
		t.Fatal("a key file that is too short was overwritten")
	}
	// Empty: the same.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, created, err := loadOrCreateJWTKey(dir, dir); err == nil || created || got != nil {
		t.Fatalf("empty key file: created = %v, err = %v; want an error and no key", created, err)
	}
	if now, _ := os.ReadFile(path); len(now) != 0 {
		t.Fatal("an empty key file was overwritten")
	}
}

// The file exists but cannot be read (here: a directory sits at its path, which is
// what Docker makes of a file mount whose source is missing). Stop; do not replace it.
func TestLoadOrCreateJWTKeyStopsWhenTheFileCannotBeRead(t *testing.T) {
	captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, jwtKeyFilename)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, created, err := loadOrCreateJWTKey(dir, dir); err == nil || created || got != nil {
		t.Fatalf("unreadable key file: created = %v, err = %v; want an error and no key", created, err)
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatal("the unreadable entry at the key path was replaced")
	}
}

// The file is there and could be written, but reading it fails (permissions, an
// I/O error). Stop with that error; do not replace the file. A directory at the
// path (above) cannot tell this apart: nothing can be written over a directory.
func TestLoadOrCreateJWTKeyDoesNotReplaceAWritableFileItCannotRead(t *testing.T) {
	captureLog(t)
	dir := t.TempDir()
	path := filepath.Join(dir, jwtKeyFilename)
	kept := []byte(strings.Repeat("k", secretbox.MinMasterLen))
	if err := os.WriteFile(path, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	cannotRead := func(name string) ([]byte, error) {
		if name == path {
			return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrPermission}
		}
		return os.ReadFile(name)
	}

	got, created, err := loadOrCreateJWTKeyWith(cannotRead, dir, dir)
	if err == nil || created || got != nil {
		t.Fatalf("unreadable key file: created = %v, err = %v; want an error and no key", created, err)
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("err = %v; want the read error, not another way of failing", err)
	}
	if now, rerr := os.ReadFile(path); rerr != nil || !bytes.Equal(now, kept) {
		t.Fatalf("a key file that could not be read was replaced (err = %v)", rerr)
	}
}

// An old install keeps the key at dataDir/jwt.key. It moves next to the executable
// unchanged, so sessions and stored secrets keep working, and leaves the workspace.
func TestLoadOrCreateJWTKeyMovesTheLegacyKey(t *testing.T) {
	captureLog(t)
	keyDir, dataDir := t.TempDir(), t.TempDir()
	legacy := filepath.Join(dataDir, jwtKeyFilename)
	kept := []byte(strings.Repeat("k", secretbox.MinMasterLen))
	if err := os.WriteFile(legacy, kept, 0o600); err != nil {
		t.Fatal(err)
	}

	got, created, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil || created || !bytes.Equal(got, kept) {
		t.Fatalf("legacy key: same key = %v, created = %v, err = %v; want the old key, not created", bytes.Equal(got, kept), created, err)
	}
	if now, rerr := os.ReadFile(filepath.Join(keyDir, jwtKeyFilename)); rerr != nil || !bytes.Equal(now, kept) {
		t.Fatalf("the key did not reach the new place (err = %v)", rerr)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the old key is still in the workspace (stat err = %v)", err)
	}
}

// The old key is there but cannot be read. A new key would leave every stored
// secret sealed under the old one (RFC 0006), and the next start would ignore the
// old file for good. Stop instead, and touch neither place.
func TestLoadOrCreateJWTKeyStopsWhenTheLegacyKeyCannotBeRead(t *testing.T) {
	captureLog(t)
	t.Run("a directory at the old path", func(t *testing.T) {
		keyDir, dataDir := t.TempDir(), t.TempDir()
		legacy := filepath.Join(dataDir, jwtKeyFilename)
		if err := os.Mkdir(legacy, 0o700); err != nil {
			t.Fatal(err)
		}
		got, created, err := loadOrCreateJWTKey(keyDir, dataDir)
		if err == nil || created || got != nil {
			t.Fatalf("unreadable legacy key: created = %v, err = %v; want an error and no key", created, err)
		}
		if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a key was written at the new place (stat err = %v)", err)
		}
		if info, err := os.Stat(legacy); err != nil || !info.IsDir() {
			t.Fatal("the entry at the old path was replaced")
		}
	})
	t.Run("a file the read fails on", func(t *testing.T) {
		keyDir, dataDir := t.TempDir(), t.TempDir()
		legacy := filepath.Join(dataDir, jwtKeyFilename)
		kept := []byte(strings.Repeat("k", secretbox.MinMasterLen))
		if err := os.WriteFile(legacy, kept, 0o600); err != nil {
			t.Fatal(err)
		}
		cannotRead := func(name string) ([]byte, error) {
			if name == legacy {
				return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrPermission}
			}
			return os.ReadFile(name)
		}
		got, created, err := loadOrCreateJWTKeyWith(cannotRead, keyDir, dataDir)
		if err == nil || created || got != nil {
			t.Fatalf("unreadable legacy key: created = %v, err = %v; want an error and no key", created, err)
		}
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("err = %v; want the read error, not another way of failing", err)
		}
		if _, err := os.Stat(filepath.Join(keyDir, jwtKeyFilename)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a key was written at the new place (stat err = %v)", err)
		}
		if now, rerr := os.ReadFile(legacy); rerr != nil || !bytes.Equal(now, kept) {
			t.Fatalf("the old key was changed or removed (err = %v)", rerr)
		}
	})
	t.Run("a new place that cannot be written", func(t *testing.T) {
		keyDir := filepath.Join(t.TempDir(), "missing")
		dataDir := t.TempDir()
		legacy := filepath.Join(dataDir, jwtKeyFilename)
		kept := []byte(strings.Repeat("k", secretbox.MinMasterLen))
		if err := os.WriteFile(legacy, kept, 0o600); err != nil {
			t.Fatal(err)
		}
		got, created, err := loadOrCreateJWTKey(keyDir, dataDir)
		if err == nil || created || got != nil {
			t.Fatalf("legacy key with nowhere to go: created = %v, err = %v; want an error and no key", created, err)
		}
		if now, rerr := os.ReadFile(legacy); rerr != nil || !bytes.Equal(now, kept) {
			t.Fatalf("the old key was changed or removed (err = %v)", rerr)
		}
	})
}

// ---- PostgreSQL-backed ----

// The whole-table startup migration, as the binary runs it. The log names profiles
// and counts; neither a key nor a stored ciphertext reaches it. Like
// TestChatUnavailableReasonDistinguishesStates, this touches every profile row of
// the test database: plaintext rows left by other tests are sealed under this
// test's throwaway key.
func TestStartupMigrationLogCarriesNoKeyOrCiphertext(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	buf := captureLog(t)
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)

	legacyKey, lostKey := fixtureSecretValue("legacy"), fixtureSecretValue("lost")
	legacyID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-secrets-startup-legacy", Format: "openai", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, legacyID) }()
	if _, err := m.pg.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, legacyKey, legacyID); err != nil {
		t.Fatal(err)
	}
	// Sealed under another master key: this row cannot be opened by s.
	other, err := secretbox.New(fixtureMasterKey("o"), db.ProfileKeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	m.pg.SetProfileKeyBox(other)
	lostID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "t-secrets-startup-lost", Format: "openai", Model: "m", APIKey: lostKey})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, lostID) }()
	current, err := secretbox.New(s.jwtKey, db.ProfileKeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	m.pg.SetProfileKeyBox(current)

	buf.Reset()
	s.EncryptStoredSecrets(context.Background())
	out := buf.String()

	var legacyStored, lostStored string
	if err := m.pg.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, legacyID).Scan(&legacyStored); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, lostID).Scan(&lostStored); err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(legacyStored) {
		t.Fatal("the startup migration left a plaintext key in the table")
	}
	if p, err := m.pg.ProfileByID(legacyID); err != nil || p.APIKey != legacyKey {
		t.Fatalf("the migrated key does not read back (err = %v)", err)
	}
	if !strings.Contains(out, "t-secrets-startup-lost") {
		t.Fatalf("the log does not name the profile whose key does not open: %s", out)
	}
	if !strings.Contains(out, "LIMINWALL_KEY_DIR") {
		t.Fatalf("jwt.key was made at this start and a sealed row does not open, yet the log does not say so: %s", out)
	}
	for name, secret := range map[string]string{"legacy key": legacyKey, "lost key": lostKey, "legacy ciphertext": legacyStored, "lost ciphertext": lostStored} {
		if strings.Contains(out, secret) {
			t.Fatalf("the startup log carries the %s", name)
		}
	}
}

// Through the API: a key that looks sealed is a bad request, not a server error;
// and an update without a key cannot move a profile whose stored key does not open.
func TestProfileSaveAPIRefusesSealedLookingKeyAndBlindEndpointChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	captureLog(t)
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	save := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		s.pgSaveProfile(w, httptest.NewRequest("POST", "/api/llm/profiles", bytes.NewReader(raw)))
		return w
	}
	name := "t-secrets-api"
	defer func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name) }()

	w := save(map[string]any{"name": name, "format": "openai", "model": "m", "base_url": "https://llm.example.test/v1", "api_key": secretbox.Prefix + "AAAA"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), errLLMKeySealedLooking) {
		t.Fatalf("sealed-looking key: %d %s; want 400 and the message", w.Code, w.Body)
	}

	key := fixtureSecretValue("api")
	if w = save(map[string]any{"name": name, "format": "openai", "model": "m", "base_url": "https://llm.example.test/v1", "api_key": key}); w.Code != 200 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var id int64
	if err := m.pg.QueryRow(`SELECT id FROM llm_profiles WHERE name=$1`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	// jwt.key was replaced.
	other, err := secretbox.New(fixtureMasterKey("o"), db.ProfileKeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	m.pg.SetProfileKeyBox(other)

	w = save(map[string]any{"id": id, "name": name, "format": "openai", "model": "m", "base_url": "https://other.example.test/v1"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), errLLMKeyEndpointChanged) {
		t.Fatalf("endpoint change without a key while the stored key does not open: %d %s; want 400", w.Code, w.Body)
	}
	var baseURL string
	if err := m.pg.QueryRow(`SELECT COALESCE(base_url,'') FROM llm_profiles WHERE id=$1`, id).Scan(&baseURL); err != nil {
		t.Fatal(err)
	}
	if baseURL != "https://llm.example.test/v1" {
		t.Fatalf("the refused update changed the Base URL to %q", baseURL)
	}
	// With the key entered again, the endpoint may change.
	again := fixtureSecretValue("again")
	w = save(map[string]any{"id": id, "name": name, "format": "openai", "model": "m", "base_url": "https://other.example.test/v1", "api_key": again})
	if w.Code != 200 {
		t.Fatalf("endpoint change with the key entered again: %d %s", w.Code, w.Body)
	}
	if p, err := m.pg.ProfileByID(id); err != nil || p.APIKey != again || p.BaseURL != "https://other.example.test/v1" {
		t.Fatalf("the update with a new key was not stored (err = %v)", err)
	}
}
