package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, second stage: notification_channels.config at rest. The fixtures are
// built at run time and are not credentials.

// fixtureChannelConfig returns a config whose destination and credential both carry tag.
func fixtureChannelConfig(tag string) (raw json.RawMessage, hook, secret string) {
	hook = "https://example.com/hook/fake-" + tag
	secret = "fake-" + tag + "-sign"
	raw, _ = json.Marshal(map[string]any{"webhook": hook, "secret": secret})
	return raw, hook, secret
}

func channelDB(t *testing.T, first byte) *DB {
	t.Helper()
	d := &DB{}
	d.SetChannelConfigBox(fixtureBoxFor(t, first, ChannelConfigPurpose))
	return d
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	ra, _ := json.Marshal(x)
	rb, _ := json.Marshal(y)
	return string(ra) == string(rb)
}

func TestChannelConfigIsSealedAndReadsBack(t *testing.T) {
	d := channelDB(t, 0)
	raw, hook, secret := fixtureChannelConfig("round")
	stored, err := d.sealChannelConfig(7, raw)
	if err != nil {
		t.Fatalf("sealChannelConfig: %v", err)
	}
	// The column is JSONB: the stored form must still be a JSON object.
	var envelope map[string]string
	if err := json.Unmarshal([]byte(stored), &envelope); err != nil || len(envelope) != 1 || !secretbox.IsSealed(envelope[sealedConfigKey]) {
		t.Fatalf("the stored form is not a one-key JSON envelope around a sealed value: %v", err)
	}
	if strings.Contains(stored, hook) || strings.Contains(stored, secret) || strings.Contains(stored, "webhook") {
		t.Fatal("the stored form contains the destination, the credential or a field name")
	}
	c := NotificationChannel{ID: 7, Config: json.RawMessage(stored)}
	d.openChannelConfig(&c)
	if c.ConfigUnreadable || !sameJSON(t, c.Config, raw) {
		t.Fatalf("read back: unreadable = %v, config matches = %v; want false, true", c.ConfigUnreadable, sameJSON(t, c.Config, raw))
	}
}

func TestChannelConfigBoundToItsRow(t *testing.T) {
	d := channelDB(t, 0)
	raw, _, _ := fixtureChannelConfig("row")
	stored, err := d.sealChannelConfig(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	c := NotificationChannel{ID: 8, Config: json.RawMessage(stored)}
	d.openChannelConfig(&c)
	if !c.ConfigUnreadable || string(c.Config) != `{}` {
		t.Fatalf("a config sealed for row 7 was read in row 8: unreadable = %v, config = %s; want true, {}", c.ConfigUnreadable, c.Config)
	}
}

// The master key was replaced or lost: the channel has an empty config and says
// so. The envelope is never handed on as if it were the config.
func TestChannelConfigUnreadableWithOtherOrMissingMasterKey(t *testing.T) {
	writer := channelDB(t, 0)
	raw, _, _ := fixtureChannelConfig("lost")
	for name, reader := range map[string]*DB{"other master key": channelDB(t, 1), "no box": {}} {
		stored, err := writer.sealChannelConfig(7, raw)
		if err != nil {
			t.Fatal(err)
		}
		c := NotificationChannel{ID: 7, Config: json.RawMessage(stored)}
		reader.openChannelConfig(&c)
		if !c.ConfigUnreadable || string(c.Config) != `{}` {
			t.Fatalf("%s: unreadable = %v, config = %s; want true, {}", name, c.ConfigUnreadable, c.Config)
		}
	}
}

func TestChannelConfigDamagedEnvelopeIsUnreadable(t *testing.T) {
	d := channelDB(t, 0)
	for _, stored := range []string{
		`{"_sealed":"` + secretbox.Prefix + `"}`,
		`{"_sealed":"` + secretbox.Prefix + `AAAA"}`,
		`{"_sealed":"not sealed"}`,
		`{"_sealed":7}`,
		`{"_sealed":"` + secretbox.Prefix + `AAAA","webhook":"https://example.com/hook/fake-extra"}`,
	} {
		c := NotificationChannel{ID: 7, Config: json.RawMessage(stored)}
		d.openChannelConfig(&c)
		if !c.ConfigUnreadable || string(c.Config) != `{}` {
			t.Fatalf("damaged envelope %s: unreadable = %v, config = %s; want true, {}", stored, c.ConfigUnreadable, c.Config)
		}
	}
	// A sealed value that opens to something other than a JSON object is not a config.
	notObject, err := d.channelConfigs.Seal([]byte(`"just a string"`), channelConfigContext(7))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, _ := json.Marshal(map[string]string{sealedConfigKey: notObject})
	c := NotificationChannel{ID: 7, Config: wrapped}
	d.openChannelConfig(&c)
	if !c.ConfigUnreadable || string(c.Config) != `{}` {
		t.Fatal("a sealed value that is not a JSON object was accepted as a config")
	}
}

// An envelope is exactly one key. A sealed value that opens is still not used when
// the envelope carries another key beside it: the other key is not dropped silently.
func TestChannelConfigEnvelopeWithExtraKeyIsUnreadable(t *testing.T) {
	d := channelDB(t, 0)
	raw, _, _ := fixtureChannelConfig("extra")
	stored, err := d.sealChannelConfig(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal([]byte(stored), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["webhook"] = "https://example.com/hook/fake-beside"
	withExtra, _ := json.Marshal(envelope)

	if sealed, isEnvelope := sealedJSONEnvelope(withExtra); !isEnvelope || sealed != "" {
		t.Fatalf("an envelope with another key: isEnvelope = %v, sealed is empty = %v; want true, true", isEnvelope, sealed == "")
	}
	c := NotificationChannel{ID: 7, Config: withExtra}
	d.openChannelConfig(&c)
	if !c.ConfigUnreadable || string(c.Config) != `{}` {
		t.Fatalf("an envelope with another key beside a sealed value that opens: unreadable = %v, config = %s; want true, {}", c.ConfigUnreadable, c.Config)
	}
}

// A row written before this stage holds the plaintext config and keeps working until it is migrated.
func TestChannelConfigLegacyPlaintextStillReads(t *testing.T) {
	d := channelDB(t, 0)
	raw, _, _ := fixtureChannelConfig("legacy")
	c := NotificationChannel{ID: 7, Config: append(json.RawMessage(nil), raw...)}
	d.openChannelConfig(&c)
	if c.ConfigUnreadable || !sameJSON(t, c.Config, raw) {
		t.Fatalf("legacy plaintext: unreadable = %v; want false and the same config", c.ConfigUnreadable)
	}
	empty := NotificationChannel{ID: 7, Config: json.RawMessage(`{}`)}
	d.openChannelConfig(&empty)
	if empty.ConfigUnreadable || string(empty.Config) != `{}` {
		t.Fatal("an empty config must not be reported as unreadable")
	}
}

func TestSaveNotificationChannelRejectsSealedLookingConfig(t *testing.T) {
	// No database behind this DB: the config is rejected before any query.
	defer func() {
		if recover() != nil {
			t.Fatal("SaveNotificationChannel went on to the database with a sealed-looking config")
		}
	}()
	_, err := (&DB{}).SaveNotificationChannel(context.Background(), &NotificationChannel{
		Name: "t-sealed-looking", Kind: notify.KindDingTalk,
		Config: json.RawMessage(`{"_sealed":"` + secretbox.Prefix + `AAAA"}`),
	})
	if !errors.Is(err, ErrChannelConfigSealed) {
		t.Fatalf("err = %v, want ErrChannelConfigSealed", err)
	}
}

func TestEncryptLegacyChannelConfigsNeedsABox(t *testing.T) {
	if _, err := (&DB{}).EncryptLegacyChannelConfigs(context.Background()); !errors.Is(err, ErrNoChannelConfigBox) {
		t.Fatalf("err = %v, want ErrNoChannelConfigBox", err)
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

func openChannelSecretsDB(t *testing.T) *DB {
	t.Helper()
	d := notifyTestDB(t)
	d.SetChannelConfigBox(fixtureBoxFor(t, 0, ChannelConfigPurpose))
	return d
}

func saveSecretChannel(t *testing.T, d *DB, name string, raw json.RawMessage) int64 {
	t.Helper()
	id, err := d.SaveNotificationChannel(context.Background(), &NotificationChannel{
		Name: name, Kind: notify.KindDingTalk, Mode: NotifyModeRealtime, Config: raw, RatePerMin: 100,
	})
	if err != nil {
		t.Fatalf("SaveNotificationChannel(%s): %v", name, err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) })
	return id
}

func storedChannelRow(t *testing.T, d *DB, id int64) (row, config string) {
	t.Helper()
	if err := d.QueryRow(`SELECT row_to_json(c)::text, c.config::text FROM notification_channels c WHERE id=$1`, id).Scan(&row, &config); err != nil {
		t.Fatalf("read the stored channel: %v", err)
	}
	return row, config
}

func isSealedConfigText(config string) bool {
	_, ok := sealedJSONEnvelope(json.RawMessage(config))
	return ok
}

// No column of the row holds the destination or the credential, on insert and on
// update, and every reader hands back the config itself.
func TestSaveNotificationChannelStoresOnlyCiphertext(t *testing.T) {
	d := openChannelSecretsDB(t)
	ctx := context.Background()
	raw, hook, secret := fixtureChannelConfig("insert")
	id := saveSecretChannel(t, d, "t-secret-channel-insert", raw)

	row, config := storedChannelRow(t, d, id)
	if strings.Contains(row, hook) || strings.Contains(row, secret) {
		t.Fatal("the row contains the destination or the credential after an insert")
	}
	if !isSealedConfigText(config) {
		t.Fatalf("config is not a sealed envelope after an insert")
	}
	got, err := d.NotificationChannelByID(ctx, id)
	if err != nil || got.ConfigUnreadable || !sameJSON(t, got.Config, raw) {
		t.Fatalf("NotificationChannelByID did not return the config (err = %v)", err)
	}

	next, nextHook, nextSecret := fixtureChannelConfig("update")
	got.Config = next
	if _, err := d.SaveNotificationChannel(ctx, got); err != nil {
		t.Fatal(err)
	}
	row2, config2 := storedChannelRow(t, d, id)
	if strings.Contains(row2, nextHook) || strings.Contains(row2, nextSecret) || !isSealedConfigText(config2) || config2 == config {
		t.Fatal("config is not freshly sealed after an update")
	}

	list, err := d.ListNotificationChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, c := range list {
		if isSealedConfigText(string(c.Config)) {
			t.Fatalf("ListNotificationChannels returned the envelope of channel %d", c.ID)
		}
		if c.ID == id {
			seen = !c.ConfigUnreadable && sameJSON(t, c.Config, next)
		}
	}
	if !seen {
		t.Fatal("ListNotificationChannels did not return the channel with its config")
	}

	// The delivery readers join the channel row: they must open it as well. The
	// package's tests share one database, so events other tests left pending fan
	// out to this channel too: every delivery is checked, and ours must be among them.
	eventID := addTestEvent(t, d, notify.EventFindingCreated, 3901, notify.Snapshot{Severity: "high", VulnClass: "XSS"})
	if _, _, err := d.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimRealtimeDeliveries(ctx, id, 100, time.Minute)
	if err != nil || !hasDeliveryFor(claimed, eventID) {
		t.Fatalf("claim: %d deliveries, err = %v; want one for event %d", len(claimed), err, eventID)
	}
	for _, dl := range claimed {
		if dl.Channel == nil || !sameJSON(t, dl.Channel.Config, next) {
			t.Fatal("a claimed delivery does not carry the opened config")
		}
	}
	history, _, err := d.ListNotificationDeliveries(ctx, NotificationDeliveryFilter{ChannelID: id}, 1, 100)
	if err != nil || !hasDeliveryFor(history, eventID) {
		t.Fatalf("history: %d deliveries, err = %v; want one for event %d", len(history), err, eventID)
	}
	for _, dl := range history {
		if dl.Channel == nil || isSealedConfigText(string(dl.Channel.Config)) {
			t.Fatal("the delivery history carries the envelope")
		}
	}
}

func hasDeliveryFor(deliveries []*NotificationDelivery, eventID int64) bool {
	for _, dl := range deliveries {
		if dl.EventID == eventID {
			return true
		}
	}
	return false
}

// A sealed config pasted into another row does not become that row's config.
func TestChannelConfigCopiedToAnotherRowDoesNotOpen(t *testing.T) {
	d := openChannelSecretsDB(t)
	ctx := context.Background()
	rawA, hookA, _ := fixtureChannelConfig("a")
	rawB, _, _ := fixtureChannelConfig("b")
	a := saveSecretChannel(t, d, "t-secret-channel-a", rawA)
	b := saveSecretChannel(t, d, "t-secret-channel-b", rawB)
	if _, err := d.Exec(`UPDATE notification_channels SET config=(SELECT config FROM notification_channels WHERE id=$1) WHERE id=$2`, a, b); err != nil {
		t.Fatal(err)
	}
	got, err := d.NotificationChannelByID(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ConfigUnreadable || string(got.Config) != `{}` || strings.Contains(string(got.Config), hookA) {
		t.Fatalf("row b read row a's config: unreadable = %v, config = %s; want true, {}", got.ConfigUnreadable, got.Config)
	}
	if other, err := d.NotificationChannelByID(ctx, a); err != nil || other.ConfigUnreadable {
		t.Fatalf("row a is reported as unreadable (err = %v)", err)
	}
	// Entering the config again recovers the row.
	got.Config = rawB
	if _, err := d.SaveNotificationChannel(ctx, got); err != nil {
		t.Fatal(err)
	}
	if again, err := d.NotificationChannelByID(ctx, b); err != nil || again.ConfigUnreadable || !sameJSON(t, again.Config, rawB) {
		t.Fatalf("entering the config again did not recover the channel (err = %v)", err)
	}
}

// An update that brings no new config (rename, enable, disable) must not replace a
// stored config this server cannot open: putting the old jwt.key back still recovers it.
func TestSaveUnreadableChannelKeepsStoredConfig(t *testing.T) {
	d := openChannelSecretsDB(t)
	ctx := context.Background()
	raw, _, _ := fixtureChannelConfig("keep")
	id := saveSecretChannel(t, d, "t-secret-channel-keep", raw)
	_, before := storedChannelRow(t, d, id)

	d.SetChannelConfigBox(fixtureBoxFor(t, 1, ChannelConfigPurpose)) // jwt.key was replaced
	got, err := d.NotificationChannelByID(ctx, id)
	if err != nil || !got.ConfigUnreadable {
		t.Fatalf("the channel should be unreadable (err = %v)", err)
	}
	got.Name = "t-secret-channel-kept"
	if _, err := d.SaveNotificationChannel(ctx, got); err != nil {
		t.Fatal(err)
	}
	if _, after := storedChannelRow(t, d, id); after != before {
		t.Fatal("saving an unreadable channel replaced its stored config")
	}
	d.SetChannelConfigBox(fixtureBoxFor(t, 0, ChannelConfigPurpose)) // the old jwt.key is back
	back, err := d.NotificationChannelByID(ctx, id)
	if err != nil || back.ConfigUnreadable || !sameJSON(t, back.Config, raw) || back.Name != "t-secret-channel-kept" {
		t.Fatalf("with the old key back the channel does not read its config again (err = %v)", err)
	}
}

func TestEncryptLegacyChannelConfigsMigratesOnceAndSurvivesInterruption(t *testing.T) {
	d := openChannelSecretsDB(t)
	ctx := context.Background()
	plain := &DB{DB: d.DB} // no box: writes the way older versions did
	rawA, hookA, _ := fixtureChannelConfig("mig-a")
	rawB, _, _ := fixtureChannelConfig("mig-b")
	rawC, _, _ := fixtureChannelConfig("mig-c")
	a := saveSecretChannel(t, plain, "t-secret-mig-a", rawA)
	b := saveSecretChannel(t, plain, "t-secret-mig-b", rawB)
	c := saveSecretChannel(t, plain, "t-secret-mig-c", rawC)
	lost := saveSecretChannel(t, plain, "t-secret-mig-lost", json.RawMessage(`{}`))
	gone, err := channelDB(t, 9).sealChannelConfig(lost, rawA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE notification_channels SET config=$1 WHERE id=$2`, gone, lost); err != nil {
		t.Fatal(err)
	}
	if row, _ := storedChannelRow(t, d, a); !strings.Contains(row, hookA) {
		t.Fatal("the fixture row is not plaintext; the test would prove nothing")
	}
	ids := []int64{a, b, c, lost}
	reads := func(id int64, want json.RawMessage) bool {
		got, err := d.NotificationChannelByID(ctx, id)
		return err == nil && !got.ConfigUnreadable && sameJSON(t, got.Config, want)
	}

	// Interrupted after the first row.
	stop := errors.New("interrupted")
	res, err := d.encryptLegacyChannelConfigs(ctx, ids, channelMigrationHooks{afterWrite: func(int64) error { return stop }})
	if !errors.Is(err, stop) || res.Encrypted != 1 {
		t.Fatalf("interrupted run: encrypted = %d, err = %v; want 1 and the interruption", res.Encrypted, err)
	}
	if !reads(a, rawA) || !reads(b, rawB) || !reads(c, rawC) {
		t.Fatal("after the interruption a channel no longer reads")
	}
	if _, config := storedChannelRow(t, d, a); !isSealedConfigText(config) {
		t.Fatal("after the interruption the first row should be sealed")
	}
	if _, config := storedChannelRow(t, d, b); isSealedConfigText(config) {
		t.Fatal("after the interruption the second row should still be plaintext")
	}

	// The operator saves row b while the next run works on it: not overwritten.
	entered, _, _ := fixtureChannelConfig("entered")
	res, err = d.encryptLegacyChannelConfigs(ctx, ids, channelMigrationHooks{beforeWrite: func(id int64) {
		if id == b {
			if _, err := d.Exec(`UPDATE notification_channels SET config=$1 WHERE id=$2`, string(entered), b); err != nil {
				t.Errorf("simulate the operator's save: %v", err)
			}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Encrypted != 1 { // only c
		t.Fatalf("second run: encrypted = %d, want 1", res.Encrypted)
	}
	if !reads(b, entered) {
		t.Fatal("the migration overwrote a config saved while it ran")
	}
	if len(res.Unreadable) != 1 || res.Unreadable[0] != "t-secret-mig-lost" {
		t.Fatalf("unreadable = %v, want [t-secret-mig-lost]", res.Unreadable)
	}
	if _, config := storedChannelRow(t, d, lost); !sameJSON(t, []byte(config), []byte(gone)) {
		t.Fatal("the migration touched a config it cannot open")
	}

	// A third run seals what the operator entered; a fourth changes nothing.
	if res, err = d.encryptLegacyChannelConfigs(ctx, ids, channelMigrationHooks{}); err != nil || res.Encrypted != 1 {
		t.Fatalf("third run: encrypted = %d, err = %v; want 1, nil", res.Encrypted, err)
	}
	before := map[int64]string{}
	for _, id := range ids {
		_, before[id] = storedChannelRow(t, d, id)
	}
	if res, err = d.encryptLegacyChannelConfigs(ctx, ids, channelMigrationHooks{}); err != nil || res.Encrypted != 0 {
		t.Fatalf("fourth run: encrypted = %d, err = %v; want 0, nil", res.Encrypted, err)
	}
	for _, id := range ids {
		if _, config := storedChannelRow(t, d, id); config != before[id] {
			t.Fatalf("a run with nothing to do rewrote channel %d", id)
		}
	}
	if !reads(a, rawA) || !reads(b, entered) || !reads(c, rawC) {
		t.Fatal("a channel does not read back after the migration")
	}
	for _, id := range []int64{a, b, c} {
		if row, config := storedChannelRow(t, d, id); !isSealedConfigText(config) || strings.Contains(row, "example.com") {
			t.Fatalf("channel %d is not sealed after the migration", id)
		}
	}
}

// A save of a channel whose config does not open keeps the stored config only
// when it brings no config; entering a config replaces it.
func TestKeepsStoredChannelConfigOnlyWithoutANewConfig(t *testing.T) {
	entered, _, _ := fixtureChannelConfig("entered")
	for name, tc := range map[string]struct {
		c    NotificationChannel
		want bool
	}{
		"unreadable, no config":      {NotificationChannel{ConfigUnreadable: true}, true},
		"unreadable, empty config":   {NotificationChannel{ConfigUnreadable: true, Config: json.RawMessage(`{}`)}, true},
		"unreadable, config entered": {NotificationChannel{ConfigUnreadable: true, Config: entered}, false},
		"readable, config":           {NotificationChannel{Config: entered}, false},
		"readable, empty config":     {NotificationChannel{Config: json.RawMessage(`{}`)}, false},
	} {
		if got := keepsStoredChannelConfig(&tc.c); got != tc.want {
			t.Errorf("%s: keep the stored config = %v, want %v", name, got, tc.want)
		}
	}
}
