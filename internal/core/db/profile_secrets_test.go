package db

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006: llm_profiles.api_key at rest. The fixtures are built at run time and
// are not credentials.

func fixtureProfileKey(tag string) string { return strings.Repeat("f", 20) + "-" + tag + "-wxyz" }

func fixtureBox(t *testing.T, first byte) *secretbox.Box {
	t.Helper()
	master := make([]byte, secretbox.MinMasterLen)
	for i := range master {
		master[i] = first + byte(i)
	}
	b, err := secretbox.New(master, ProfileKeyPurpose)
	if err != nil {
		t.Fatalf("secretbox.New: %v", err)
	}
	return b
}

// storedThenOpened seals key for row id with from, then reads it back as row readID with to.
func storedThenOpened(t *testing.T, from, to *DB, id, readID int64, key string) (stored string, p LLMProfile) {
	t.Helper()
	stored, err := from.sealProfileKey(id, key)
	if err != nil {
		t.Fatalf("sealProfileKey: %v", err)
	}
	p = LLMProfile{ID: readID, APIKey: stored}
	to.openProfileKey(&p)
	return stored, p
}

func TestProfileKeyIsSealedAndReadsBack(t *testing.T) {
	d := &DB{}
	d.SetProfileKeyBox(fixtureBox(t, 0))
	key := fixtureProfileKey("round")
	stored, p := storedThenOpened(t, d, d, 7, 7, key)
	if !secretbox.IsSealed(stored) {
		t.Fatalf("the stored value is not sealed (no %q prefix)", secretbox.Prefix)
	}
	if strings.Contains(stored, key) {
		t.Fatal("the stored value contains the plaintext key")
	}
	if p.APIKey != key || p.APIKeyUnreadable {
		t.Fatalf("read back: key matches = %v, unreadable = %v; want true, false", p.APIKey == key, p.APIKeyUnreadable)
	}
}

func TestProfileKeyBoundToItsRow(t *testing.T) {
	d := &DB{}
	d.SetProfileKeyBox(fixtureBox(t, 0))
	_, p := storedThenOpened(t, d, d, 7, 8, fixtureProfileKey("row"))
	if p.APIKey != "" || !p.APIKeyUnreadable {
		t.Fatalf("a key sealed for row 7 was read in row 8: key empty = %v, unreadable = %v; want true, true", p.APIKey == "", p.APIKeyUnreadable)
	}
}

// The master key was replaced or lost (jwt.key deleted): the profile reports
// "enter the key again", the key is empty, and nothing panics.
func TestProfileKeyUnreadableWithOtherOrMissingMasterKey(t *testing.T) {
	writer := &DB{}
	writer.SetProfileKeyBox(fixtureBox(t, 0))
	other := &DB{}
	other.SetProfileKeyBox(fixtureBox(t, 1))
	for name, reader := range map[string]*DB{"other master key": other, "no box": {}} {
		stored, p := storedThenOpened(t, writer, reader, 7, 7, fixtureProfileKey("lost"))
		if p.APIKey != "" || !p.APIKeyUnreadable {
			t.Fatalf("%s: key empty = %v, unreadable = %v; want true, true", name, p.APIKey == "", p.APIKeyUnreadable)
		}
		if p.APIKey == stored {
			t.Fatalf("%s: the stored ciphertext was returned as the key", name)
		}
	}
}

func TestProfileKeyDamagedValueIsUnreadable(t *testing.T) {
	d := &DB{}
	d.SetProfileKeyBox(fixtureBox(t, 0))
	for _, stored := range []string{secretbox.Prefix, secretbox.Prefix + "AAAA", secretbox.Prefix + strings.Repeat("!", 40)} {
		p := LLMProfile{ID: 7, APIKey: stored}
		d.openProfileKey(&p)
		if p.APIKey != "" || !p.APIKeyUnreadable {
			t.Fatalf("damaged value: key empty = %v, unreadable = %v; want true, true", p.APIKey == "", p.APIKeyUnreadable)
		}
	}
}

// A row written before RFC 0006 holds the plaintext key and must keep working until it is migrated.
func TestProfileKeyLegacyPlaintextStillReads(t *testing.T) {
	d := &DB{}
	d.SetProfileKeyBox(fixtureBox(t, 0))
	key := fixtureProfileKey("legacy")
	p := LLMProfile{ID: 7, APIKey: key}
	d.openProfileKey(&p)
	if p.APIKey != key || p.APIKeyUnreadable {
		t.Fatalf("legacy plaintext: key matches = %v, unreadable = %v; want true, false", p.APIKey == key, p.APIKeyUnreadable)
	}
	empty := LLMProfile{ID: 7}
	d.openProfileKey(&empty)
	if empty.APIKey != "" || empty.APIKeyUnreadable {
		t.Fatal("a profile without a key must not be reported as unreadable")
	}
}

func TestSaveProfileRejectsSealedLookingKey(t *testing.T) {
	// No database behind this DB: the key is rejected before any query.
	defer func() {
		if recover() != nil {
			t.Fatal("SaveProfile went on to the database with a sealed-looking key")
		}
	}()
	_, err := (&DB{}).SaveProfile(&LLMProfile{Name: "t-sealed-looking", Format: "openai", Model: "m", APIKey: secretbox.Prefix + "AAAA"})
	if !errors.Is(err, ErrProfileKeySealed) {
		t.Fatalf("err = %v, want ErrProfileKeySealed", err)
	}
}

func TestEncryptLegacyProfileKeysNeedsABox(t *testing.T) {
	if _, err := (&DB{}).EncryptLegacyProfileKeys(context.Background()); !errors.Is(err, ErrNoProfileKeyBox) {
		t.Fatalf("err = %v, want ErrNoProfileKeyBox", err)
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

func openProfileSecretsDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	d.SetProfileKeyBox(fixtureBox(t, 0))
	return d
}

func saveSecretProfile(t *testing.T, d *DB, name, key string) int64 {
	t.Helper()
	id, err := d.SaveProfile(&LLMProfile{Name: name, Format: "openai", Model: "m", APIKey: key})
	if err != nil {
		t.Fatalf("SaveProfile(%s): %v", name, err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	return id
}

func storedProfileKey(t *testing.T, d *DB, id int64) (stored, hint string) {
	t.Helper()
	if err := d.QueryRow(`SELECT COALESCE(api_key,''), COALESCE(api_key_hint,'') FROM llm_profiles WHERE id=$1`, id).Scan(&stored, &hint); err != nil {
		t.Fatalf("read the stored key: %v", err)
	}
	return stored, hint
}

// The plaintext key is in no column of the row; the hint keeps its last four characters.
func TestSaveProfileStoresOnlyCiphertext(t *testing.T) {
	d := openProfileSecretsDB(t)
	key := fixtureProfileKey("insert")
	id := saveSecretProfile(t, d, "t-secret-insert", key)

	var row string
	if err := d.QueryRow(`SELECT row_to_json(p)::text FROM llm_profiles p WHERE id=$1`, id).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, key) {
		t.Fatal("the row contains the plaintext API key after an insert")
	}
	stored, hint := storedProfileKey(t, d, id)
	if !secretbox.IsSealed(stored) {
		t.Fatal("api_key is not sealed after an insert")
	}
	if want := "…" + key[len(key)-4:]; hint != want {
		t.Fatalf("api_key_hint = %q, want %q", hint, want)
	}
	if p, err := d.ProfileByID(id); err != nil || p == nil || p.APIKey != key || p.APIKeyUnreadable {
		t.Fatalf("ProfileByID did not return the key (err = %v)", err)
	}

	// Update with a new key: sealed again, the old value is gone.
	next := fixtureProfileKey("update")
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: "t-secret-insert", Format: "openai", Model: "m", APIKey: next}); err != nil {
		t.Fatal(err)
	}
	updated, _ := storedProfileKey(t, d, id)
	if !secretbox.IsSealed(updated) || strings.Contains(updated, next) || updated == stored {
		t.Fatal("api_key is not freshly sealed after an update")
	}
	// Update without a key keeps the stored one.
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: "t-secret-insert", Format: "openai", Model: "m2"}); err != nil {
		t.Fatal(err)
	}
	if kept, _ := storedProfileKey(t, d, id); kept != updated {
		t.Fatal("an update without a key changed the stored key")
	}
	if p, err := d.ProfileByID(id); err != nil || p.APIKey != next {
		t.Fatalf("ProfileByID after the updates did not return the new key (err = %v)", err)
	}

	// The list never carries a key, sealed or not.
	ps, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.APIKey != "" {
			t.Fatalf("ListProfiles returned a key for profile %d", p.ID)
		}
		if p.ID == id && p.APIKeyUnreadable {
			t.Fatal("ListProfiles reports a readable key as unreadable")
		}
	}
	// The failover chain gets the key itself, not the stored value.
	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range chain {
		if secretbox.IsSealed(p.APIKey) {
			t.Fatalf("PoolProfiles returned a sealed value as the key of profile %d", p.ID)
		}
		if p.ID == id {
			found = p.APIKey == next
		}
	}
	if !found {
		t.Fatal("PoolProfiles did not return the profile with its key")
	}
}

// A sealed value pasted into another row (a restore gone wrong, or someone with
// write access to the database) does not become that row's key.
func TestProfileKeyCopiedToAnotherRowDoesNotOpen(t *testing.T) {
	d := openProfileSecretsDB(t)
	a := saveSecretProfile(t, d, "t-secret-row-a", fixtureProfileKey("a"))
	b := saveSecretProfile(t, d, "t-secret-row-b", fixtureProfileKey("b"))
	if _, err := d.Exec(`UPDATE llm_profiles SET api_key=(SELECT api_key FROM llm_profiles WHERE id=$1) WHERE id=$2`, a, b); err != nil {
		t.Fatal(err)
	}
	p, err := d.ProfileByID(b)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v", err)
	}
	if p.APIKey != "" || !p.APIKeyUnreadable {
		t.Fatalf("row b read row a's key: key empty = %v, unreadable = %v; want true, true", p.APIKey == "", p.APIKeyUnreadable)
	}
	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chain {
		if c.ID == b {
			t.Fatal("a profile whose key does not open entered the failover chain")
		}
	}
	ps, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	flagged := false
	for _, lp := range ps {
		if lp.ID == b {
			flagged = lp.APIKeyUnreadable
		}
		if lp.ID == a && lp.APIKeyUnreadable {
			t.Fatal("row a is reported as unreadable")
		}
	}
	if !flagged {
		t.Fatal("ListProfiles does not report row b as unreadable")
	}
}

// The master key changed: the profile asks for the key again, and entering it recovers.
func TestProfileKeyReenteredAfterMasterKeyChange(t *testing.T) {
	d := openProfileSecretsDB(t)
	id := saveSecretProfile(t, d, "t-secret-rekey", fixtureProfileKey("before"))
	d.SetProfileKeyBox(fixtureBox(t, 1)) // jwt.key was replaced
	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v", err)
	}
	if p.APIKey != "" || !p.APIKeyUnreadable {
		t.Fatalf("after a master key change: key empty = %v, unreadable = %v; want true, true", p.APIKey == "", p.APIKeyUnreadable)
	}
	again := fixtureProfileKey("after")
	if _, err := d.SaveProfile(&LLMProfile{ID: id, Name: "t-secret-rekey", Format: "openai", Model: "m", APIKey: again}); err != nil {
		t.Fatal(err)
	}
	if p, err := d.ProfileByID(id); err != nil || p.APIKey != again || p.APIKeyUnreadable {
		t.Fatalf("entering the key again did not recover the profile (err = %v)", err)
	}
}

// Legacy plaintext rows are sealed exactly once; an interruption between rows loses nothing.
func TestEncryptLegacyProfileKeysMigratesOnceAndSurvivesInterruption(t *testing.T) {
	d := openProfileSecretsDB(t)
	keys := map[int64]string{}
	var ids []int64
	for _, tag := range []string{"one", "two", "three"} {
		// Written the way older versions wrote it: the plaintext key in the column.
		id := saveSecretProfile(t, d, "t-secret-legacy-"+tag, "")
		key := fixtureProfileKey(tag)
		if _, err := d.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, key, id); err != nil {
			t.Fatal(err)
		}
		keys[id] = key
		ids = append(ids, id)
	}
	readable := func(when string) {
		t.Helper()
		for id, key := range keys {
			p, err := d.ProfileByID(id)
			if err != nil || p == nil || p.APIKey != key || p.APIKeyUnreadable {
				t.Fatalf("%s: profile %d lost its key (err = %v)", when, id, err)
			}
		}
	}
	readable("before the migration")

	interrupted := errors.New("simulated interruption")
	res, err := d.encryptLegacyProfileKeys(context.Background(), ids, legacyKeyHooks{afterRow: func(int64) error { return interrupted }})
	if !errors.Is(err, interrupted) || res.Encrypted != 1 {
		t.Fatalf("interrupted run: encrypted = %d, err = %v; want 1 and the interruption", res.Encrypted, err)
	}
	sealedCount := 0
	for id, key := range keys {
		stored, _ := storedProfileKey(t, d, id)
		switch {
		case secretbox.IsSealed(stored):
			sealedCount++
		case stored != key:
			t.Fatalf("profile %d holds neither its plaintext key nor a sealed value", id)
		}
	}
	if sealedCount != 1 {
		t.Fatalf("after the interruption %d rows are sealed, want 1", sealedCount)
	}
	readable("after the interruption")

	res, err = d.encryptLegacyProfileKeys(context.Background(), ids, legacyKeyHooks{})
	if err != nil || res.Encrypted != 2 || len(res.Unreadable) != 0 {
		t.Fatalf("resumed run: encrypted = %d, unreadable = %v, err = %v; want 2, none, nil", res.Encrypted, res.Unreadable, err)
	}
	after := map[int64]string{}
	for id, key := range keys {
		stored, hint := storedProfileKey(t, d, id)
		if !secretbox.IsSealed(stored) || strings.Contains(stored, key) {
			t.Fatalf("profile %d still holds the plaintext key after the migration", id)
		}
		if hint != "" {
			t.Fatalf("the migration changed api_key_hint of profile %d to %q", id, hint)
		}
		after[id] = stored
	}
	readable("after the migration")

	// Running it again changes nothing.
	res, err = d.encryptLegacyProfileKeys(context.Background(), ids, legacyKeyHooks{})
	if err != nil || res.Encrypted != 0 {
		t.Fatalf("second full run: encrypted = %d, err = %v; want 0, nil", res.Encrypted, err)
	}
	for id := range keys {
		if stored, _ := storedProfileKey(t, d, id); stored != after[id] {
			t.Fatalf("a second run sealed profile %d again", id)
		}
	}

	// A sealed key that does not open is reported by name and left alone.
	d.SetProfileKeyBox(fixtureBox(t, 1))
	res, err = d.encryptLegacyProfileKeys(context.Background(), ids, legacyKeyHooks{})
	if err != nil || res.Encrypted != 0 || len(res.Unreadable) != 3 {
		t.Fatalf("run under another master key: encrypted = %d, unreadable = %v, err = %v; want 0, three names, nil", res.Encrypted, res.Unreadable, err)
	}
	for _, name := range res.Unreadable {
		if !strings.HasPrefix(name, "t-secret-legacy-") {
			t.Fatalf("unexpected unreadable entry %q", name)
		}
	}
	for id := range keys {
		if stored, _ := storedProfileKey(t, d, id); stored != after[id] {
			t.Fatalf("a run under another master key changed profile %d", id)
		}
	}
}

// The operator saves another key between the moment the migration read the row and
// the moment it rewrites it: the saved key wins, the old plaintext is not put back.
func TestEncryptLegacyProfileKeysDoesNotOverwriteAKeySavedMeanwhile(t *testing.T) {
	d := openProfileSecretsDB(t)
	id := saveSecretProfile(t, d, "t-secret-race", "")
	old := fixtureProfileKey("old")
	if _, err := d.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, old, id); err != nil {
		t.Fatal(err)
	}
	fresh := fixtureProfileKey("fresh")
	hookRan := false
	res, err := d.encryptLegacyProfileKeys(context.Background(), []int64{id}, legacyKeyHooks{beforeWrite: func(row int64) {
		hookRan = true
		if _, err := d.SaveProfile(&LLMProfile{ID: row, Name: "t-secret-race", Format: "openai", Model: "m", APIKey: fresh}); err != nil {
			t.Errorf("save during the migration: %v", err)
		}
	}})
	if err != nil {
		t.Fatalf("migration: %v", err)
	}
	if !hookRan {
		t.Fatal("the migration never reached the point between reading and rewriting the row")
	}
	if res.Encrypted != 0 {
		t.Fatalf("encrypted = %d, want 0: the row was changed under the migration", res.Encrypted)
	}
	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("ProfileByID: %v", err)
	}
	if p.APIKey != fresh || p.APIKeyUnreadable {
		t.Fatalf("the key saved during the migration was lost: is fresh = %v, is old = %v, unreadable = %v", p.APIKey == fresh, p.APIKey == old, p.APIKeyUnreadable)
	}
	if stored, hint := storedProfileKey(t, d, id); !secretbox.IsSealed(stored) || hint != "…"+fresh[len(fresh)-4:] {
		t.Fatalf("stored sealed = %v, hint = %q", secretbox.IsSealed(stored), hint)
	}
}
