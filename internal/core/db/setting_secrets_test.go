package db

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, second stage: secrets kept in the settings table (the web-search API
// keys). The fixtures are built at run time and are not credentials.

func fixtureSettingValue(tag string) string { return "fake-" + tag + "-value" }

func fixtureBoxFor(t *testing.T, first byte, purpose string) *secretbox.Box {
	t.Helper()
	master := make([]byte, secretbox.MinMasterLen)
	for i := range master {
		master[i] = first + byte(i)
	}
	b, err := secretbox.New(master, purpose)
	if err != nil {
		t.Fatalf("secretbox.New: %v", err)
	}
	return b
}

func settingDB(t *testing.T, first byte) *DB {
	t.Helper()
	d := &DB{}
	d.SetSettingSecretBox(fixtureBoxFor(t, first, SettingSecretPurpose))
	return d
}

func TestSettingSecretIsSealedAndReadsBack(t *testing.T) {
	d := settingDB(t, 0)
	value := fixtureSettingValue("round")
	stored, err := d.sealSettingSecret("t_key_a", value)
	if err != nil {
		t.Fatalf("sealSettingSecret: %v", err)
	}
	if !secretbox.IsSealed(stored) {
		t.Fatalf("the stored value is not sealed (no %q prefix)", secretbox.Prefix)
	}
	if strings.Contains(stored, value) {
		t.Fatal("the stored value contains the plaintext")
	}
	got, unreadable := d.openSettingSecret("t_key_a", stored)
	if got != value || unreadable {
		t.Fatalf("read back: matches = %v, unreadable = %v; want true, false", got == value, unreadable)
	}
	// An empty value stays empty: "not set" must not become a sealed blob.
	if empty, err := d.sealSettingSecret("t_key_a", ""); err != nil || empty != "" {
		t.Fatalf("an empty value was stored as %q (err = %v), want empty", empty, err)
	}
}

// A value sealed for one settings key does not open under another key.
func TestSettingSecretBoundToItsKey(t *testing.T) {
	d := settingDB(t, 0)
	stored, err := d.sealSettingSecret("t_key_a", fixtureSettingValue("bound"))
	if err != nil {
		t.Fatal(err)
	}
	got, unreadable := d.openSettingSecret("t_key_b", stored)
	if got != "" || !unreadable {
		t.Fatalf("a value sealed for t_key_a was read as t_key_b: empty = %v, unreadable = %v; want true, true", got == "", unreadable)
	}
}

// The purposes are separate subkeys: the LLM-profile box and the notification
// box do not open a settings secret, even with the same master key and context.
func TestSettingSecretNotOpenedByOtherPurposes(t *testing.T) {
	d := settingDB(t, 0)
	stored, err := d.sealSettingSecret("t_key_a", fixtureSettingValue("purpose"))
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []string{ProfileKeyPurpose, ChannelConfigPurpose} {
		if _, err := fixtureBoxFor(t, 0, purpose).Open(stored, settingSecretContext("t_key_a")); err == nil {
			t.Fatalf("the %q box opened a settings secret", purpose)
		}
	}
	if SettingSecretPurpose == ProfileKeyPurpose || SettingSecretPurpose == ChannelConfigPurpose || ChannelConfigPurpose == ProfileKeyPurpose {
		t.Fatal("two kinds of secrets share one purpose")
	}
}

func TestSettingSecretUnreadableWithOtherOrMissingMasterKey(t *testing.T) {
	writer := settingDB(t, 0)
	for name, reader := range map[string]*DB{"other master key": settingDB(t, 1), "no box": {}} {
		stored, err := writer.sealSettingSecret("t_key_a", fixtureSettingValue("lost"))
		if err != nil {
			t.Fatal(err)
		}
		got, unreadable := reader.openSettingSecret("t_key_a", stored)
		if got != "" || !unreadable {
			t.Fatalf("%s: empty = %v, unreadable = %v; want true, true", name, got == "", unreadable)
		}
	}
	// Damaged values behave the same and do not panic.
	for _, stored := range []string{secretbox.Prefix, secretbox.Prefix + "AAAA", secretbox.Prefix + strings.Repeat("!", 40)} {
		if got, unreadable := writer.openSettingSecret("t_key_a", stored); got != "" || !unreadable {
			t.Fatalf("damaged value: empty = %v, unreadable = %v; want true, true", got == "", unreadable)
		}
	}
}

// A sealed value that opens to nothing is not "not set": it is unreadable, so the
// settings page asks for the key again instead of showing no key at all.
func TestSettingSecretEmptyPlaintextIsUnreadable(t *testing.T) {
	d := settingDB(t, 0)
	stored, err := d.settingSecrets.Seal(nil, settingSecretContext("t_key_a"))
	if err != nil {
		t.Fatal(err)
	}
	if got, unreadable := d.openSettingSecret("t_key_a", stored); got != "" || !unreadable {
		t.Fatalf("a sealed empty value: empty = %v, unreadable = %v; want true, true", got == "", unreadable)
	}
}

// A value written before this stage is plaintext and keeps working until it is migrated.
func TestSettingSecretLegacyPlaintextStillReads(t *testing.T) {
	d := settingDB(t, 0)
	value := fixtureSettingValue("legacy")
	if got, unreadable := d.openSettingSecret("t_key_a", value); got != value || unreadable {
		t.Fatalf("legacy plaintext: matches = %v, unreadable = %v; want true, false", got == value, unreadable)
	}
	if got, unreadable := d.openSettingSecret("t_key_a", ""); got != "" || unreadable {
		t.Fatal("an unset value must not be reported as unreadable")
	}
}

func TestSetSecretSettingRejectsSealedLookingValue(t *testing.T) {
	// No database behind this DB: the value is rejected before any query.
	defer func() {
		if recover() != nil {
			t.Fatal("SetSecretSetting went on to the database with a sealed-looking value")
		}
	}()
	if err := (&DB{}).SetSecretSetting("t_key_a", secretbox.Prefix+"AAAA"); !errors.Is(err, ErrSettingSecretSealed) {
		t.Fatalf("err = %v, want ErrSettingSecretSealed", err)
	}
}

func TestEncryptLegacySecretSettingsNeedsABox(t *testing.T) {
	if _, err := (&DB{}).EncryptLegacySecretSettings(context.Background(), []string{"t_key_a"}); !errors.Is(err, ErrNoSettingSecretBox) {
		t.Fatalf("err = %v, want ErrNoSettingSecretBox", err)
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

func openSettingSecretsDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	d.SetSettingSecretBox(fixtureBoxFor(t, 0, SettingSecretPurpose))
	return d
}

// testSettingKey returns a settings key only this test uses, removed afterwards.
func testSettingKey(t *testing.T, d *DB, tag string) string {
	t.Helper()
	key := "t_secret_setting_" + tag
	t.Cleanup(func() { d.Exec(`DELETE FROM settings WHERE key=$1`, key) })
	return key
}

func storedSetting(t *testing.T, d *DB, key string) string {
	t.Helper()
	v, _, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("read the stored setting: %v", err)
	}
	return v
}

func TestSecretSettingStoresOnlyCiphertext(t *testing.T) {
	d := openSettingSecretsDB(t)
	key := testSettingKey(t, d, "store")
	value := fixtureSettingValue("store")
	if err := d.SetSecretSetting(key, value); err != nil {
		t.Fatal(err)
	}
	stored := storedSetting(t, d, key)
	if !secretbox.IsSealed(stored) || strings.Contains(stored, value) {
		t.Fatal("the settings row is not sealed, or it contains the plaintext")
	}
	if got, unreadable, err := d.GetSecretSetting(key); err != nil || got != value || unreadable {
		t.Fatalf("GetSecretSetting did not return the value (err = %v, unreadable = %v)", err, unreadable)
	}
	// Another master key (jwt.key replaced): unreadable, empty, never the ciphertext.
	d.SetSettingSecretBox(fixtureBoxFor(t, 1, SettingSecretPurpose))
	if got, unreadable, err := d.GetSecretSetting(key); err != nil || got != "" || !unreadable {
		t.Fatalf("after a master key change: empty = %v, unreadable = %v, err = %v; want true, true, nil", got == "", unreadable, err)
	}
	// Entering the value again recovers.
	if err := d.SetSecretSetting(key, value); err != nil {
		t.Fatal(err)
	}
	if got, unreadable, _ := d.GetSecretSetting(key); got != value || unreadable {
		t.Fatal("entering the value again did not recover the setting")
	}
	// Clearing stores an empty value, not a sealed one.
	if err := d.SetSecretSetting(key, ""); err != nil {
		t.Fatal(err)
	}
	if stored := storedSetting(t, d, key); stored != "" {
		t.Fatalf("a cleared setting is stored as %q, want empty", stored)
	}
	if got, unreadable, _ := d.GetSecretSetting(key); got != "" || unreadable {
		t.Fatal("a cleared setting is reported as set or unreadable")
	}
}

func TestEncryptLegacySecretSettingsMigratesOnceAndSurvivesInterruption(t *testing.T) {
	d := openSettingSecretsDB(t)
	ctx := context.Background()
	a, b, c := testSettingKey(t, d, "mig_a"), testSettingKey(t, d, "mig_b"), testSettingKey(t, d, "mig_c")
	lost := testSettingKey(t, d, "mig_lost")
	unset := testSettingKey(t, d, "mig_unset")
	va, vb, vc := fixtureSettingValue("a"), fixtureSettingValue("b"), fixtureSettingValue("c")
	for k, v := range map[string]string{a: va, b: vb, c: vc} {
		if err := d.SetSetting(k, v); err != nil { // the way older versions wrote them
			t.Fatal(err)
		}
	}
	// A value sealed under a master key that is gone.
	gone, err := settingDB(t, 9).sealSettingSecret(lost, fixtureSettingValue("gone"))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(lost, gone); err != nil {
		t.Fatal(err)
	}
	keys := []string{a, b, c, lost, unset}

	// Interrupted after the first row: that row is sealed, the others still read.
	stop := errors.New("interrupted")
	res, err := d.encryptLegacySecretSettings(ctx, keys, settingMigrationHooks{afterWrite: func(string) error { return stop }})
	if !errors.Is(err, stop) || res.Encrypted != 1 {
		t.Fatalf("interrupted run: encrypted = %d, err = %v; want 1 and the interruption", res.Encrypted, err)
	}
	for k, v := range map[string]string{a: va, b: vb, c: vc} {
		if got, unreadable, err := d.GetSecretSetting(k); err != nil || got != v || unreadable {
			t.Fatalf("after the interruption %s no longer reads (err = %v, unreadable = %v)", k, err, unreadable)
		}
	}
	if !secretbox.IsSealed(storedSetting(t, d, a)) || secretbox.IsSealed(storedSetting(t, d, b)) {
		t.Fatal("after the interruption: the first row should be sealed and the second still plaintext")
	}

	// While the next run works on row b, the operator saves another value there:
	// the run must not overwrite it with the value it read earlier.
	entered := fixtureSettingValue("entered")
	res, err = d.encryptLegacySecretSettings(ctx, keys, settingMigrationHooks{beforeWrite: func(key string) {
		if key == b {
			if err := d.SetSetting(b, entered); err != nil {
				t.Errorf("simulate the operator's save: %v", err)
			}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Encrypted != 1 { // only c; a was done, b changed underneath
		t.Fatalf("second run: encrypted = %d, want 1", res.Encrypted)
	}
	if got := storedSetting(t, d, b); got != entered {
		t.Fatal("the migration overwrote a value saved while it ran")
	}
	if len(res.Unreadable) != 1 || res.Unreadable[0] != lost {
		t.Fatalf("unreadable = %v, want [%s]", res.Unreadable, lost)
	}
	if storedSetting(t, d, lost) != gone {
		t.Fatal("the migration touched a value it cannot open")
	}

	// A third run seals what the operator entered; a fourth changes nothing.
	if res, err = d.EncryptLegacySecretSettings(ctx, keys); err != nil || res.Encrypted != 1 {
		t.Fatalf("third run: encrypted = %d, err = %v; want 1, nil", res.Encrypted, err)
	}
	before := map[string]string{}
	for _, k := range keys {
		before[k] = storedSetting(t, d, k)
	}
	if res, err = d.EncryptLegacySecretSettings(ctx, keys); err != nil || res.Encrypted != 0 {
		t.Fatalf("fourth run: encrypted = %d, err = %v; want 0, nil", res.Encrypted, err)
	}
	for _, k := range keys {
		if storedSetting(t, d, k) != before[k] {
			t.Fatalf("a run with nothing to do rewrote %s", k)
		}
	}
	for k, v := range map[string]string{a: va, b: entered, c: vc} {
		stored := storedSetting(t, d, k)
		if !secretbox.IsSealed(stored) || strings.Contains(stored, v) {
			t.Fatalf("%s is not sealed after the migration", k)
		}
		if got, unreadable, _ := d.GetSecretSetting(k); got != v || unreadable {
			t.Fatalf("%s does not read back after the migration", k)
		}
	}
	if _, ok, _ := d.GetSetting(unset); ok {
		t.Fatal("the migration created a row for a setting that was never set")
	}
}
