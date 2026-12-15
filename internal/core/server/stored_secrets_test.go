package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, second stage: the web-search API keys and the notification channel
// configs. The fixtures are built at run time and are not credentials.

func fixtureFakeValue(tag string) string { return "fake-" + tag + "-value" }

func TestNotifyChannelDTOReportsUnreadableConfig(t *testing.T) {
	out, err := json.Marshal(toNotifyChannelDTO(&db.NotificationChannel{
		ID: 3, Name: "c", Kind: notify.KindDingTalk, Config: json.RawMessage(`{}`), ConfigUnreadable: true,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"config_unreadable":true`) {
		t.Fatalf("the channel does not report its unreadable config: %s", out)
	}
	hook := "https://example.com/hook/" + fixtureFakeValue("dto")
	raw, _ := json.Marshal(map[string]any{"webhook": hook})
	out, err = json.Marshal(toNotifyChannelDTO(&db.NotificationChannel{ID: 3, Name: "c", Kind: notify.KindDingTalk, Config: raw}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "config_unreadable") || strings.Contains(string(out), hook) {
		t.Fatalf("a readable channel reports config_unreadable, or the response carries the unmasked destination: %s", out)
	}
}

// An update without a config leaves a stored config that does not open alone, so
// the channel can still be renamed or switched off, and the old jwt.key recovers it.
func TestUnreadableChannelUpdateKeepsStoredConfig(t *testing.T) {
	unreadable := &db.NotificationChannel{ID: 3, Kind: notify.KindDingTalk, Config: json.RawMessage(`{}`), ConfigUnreadable: true}
	readable := &db.NotificationChannel{ID: 3, Kind: notify.KindDingTalk, Config: json.RawMessage(`{}`)}
	entered := map[string]any{"webhook": "https://example.com/hook/" + fixtureFakeValue("entered")}
	for name, tc := range map[string]struct {
		current  *db.NotificationChannel
		kind     string
		incoming map[string]any
		want     bool
	}{
		"unreadable, no config sent":    {unreadable, notify.KindDingTalk, nil, true},
		"unreadable, config entered":    {unreadable, notify.KindDingTalk, entered, false},
		"unreadable, kind changed":      {unreadable, notify.KindWeCom, nil, false},
		"readable, no config sent":      {readable, notify.KindDingTalk, nil, false},
		"unreadable, empty config sent": {unreadable, notify.KindDingTalk, map[string]any{}, true},
	} {
		if got := keepsUnreadableChannelConfig(tc.current, tc.kind, tc.incoming); got != tc.want {
			t.Errorf("%s: keep the stored config = %v, want %v", name, got, tc.want)
		}
	}
}

// The startup report names settings, channels and counts. A value never reaches
// the log, also not through an error the database layer returned.
func TestStoredSecretsMigrationLogNamesNotValues(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	logSettingSecretMigration(db.SettingSecretMigration{Encrypted: 2, Unreadable: []string{settingBraveKey}}, errors.New("simulated failure"))
	out := buf.String()
	for _, want := range []string{"2", settingBraveKey, "simulated failure", "jwt.key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the settings report lacks %q: %s", want, out)
		}
	}
	buf.Reset()
	logChannelConfigMigration(db.ChannelConfigMigration{Encrypted: 3, Unreadable: []string{"t-channel-lost"}}, errors.New("simulated failure"))
	out = buf.String()
	for _, want := range []string{"3", "t-channel-lost", "simulated failure", "jwt.key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the channel report lacks %q: %s", want, out)
		}
	}
	buf.Reset()
	logSettingSecretMigration(db.SettingSecretMigration{}, nil)
	logChannelConfigMigration(db.ChannelConfigMigration{}, nil)
	if buf.Len() != 0 {
		t.Fatalf("nothing to report, yet the log says: %s", buf.String())
	}
}

// A search key that looks sealed is refused before anything is saved: with no
// database behind the Manager, going on to save would panic on the nil pg.
func TestSetWebSearchRejectsSealedKeyBeforeSaving(t *testing.T) {
	sealedLooking := secretbox.Prefix + "AAAA"
	for name, keys := range map[string][2]*string{
		"brave":  {&sealedLooking, nil},
		"tavily": {nil, &sealedLooking},
	} {
		m := &Manager{}
		func() {
			defer func() {
				if recover() != nil {
					t.Fatalf("%s: SetWebSearch went on to save a sealed-looking key", name)
				}
			}()
			if err := m.SetWebSearch(true, "brave", keys[0], keys[1], nil); !errors.Is(err, db.ErrSettingSecretSealed) {
				t.Fatalf("%s: err = %v, want ErrSettingSecretSealed", name, err)
			}
		}()
		if m.webSearchOn || m.webSearchBackend != "" || m.braveKey != "" || m.tavilyKey != "" {
			t.Fatalf("%s: a refused request changed the settings in memory", name)
		}
	}
}

// The settings API answers a sealed-looking search key with 400 and the reason:
// it is an input error, not a server failure.
func TestPutSettingsRejectsSealedSearchKey(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, field := range []string{"brave_search_api_key", "tavily_search_api_key"} {
		body, _ := json.Marshal(map[string]string{field: secretbox.Prefix + "AAAA"})
		w := httptest.NewRecorder()
		func() {
			defer func() {
				if recover() != nil {
					t.Fatalf("%s: the settings API went on to save a sealed-looking key", field)
				}
			}()
			s.putSettings(w, httptest.NewRequest("PUT", "/api/settings", bytes.NewReader(body)))
		}()
		if w.Code != 400 || !strings.Contains(w.Body.String(), db.ErrSettingSecretSealed.Error()) {
			t.Fatalf("%s: %d %s; want 400 with the reason", field, w.Code, w.Body)
		}
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

// A server seals the search keys it stores. A server on another master key
// (jwt.key was replaced) reports "enter the key again", treats the key as not
// set, and no response or log line carries the key or the stored value.
func TestServerSealsSearchKeysAndAsksAgainAfterKeyChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	// The search keys are global settings of the shared test database: put back what was there.
	for _, k := range []string{settingBraveKey, settingTavilyKey} {
		prev, had, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if had {
				_ = m.pg.SetSetting(k, prev)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}()
	}

	var logs bytes.Buffer
	prevLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevLog)

	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	brave, tavily := fixtureFakeValue("brave"), fixtureFakeValue("tavily")
	on, backend, _, _, _ := m.WebSearch()
	if err := m.SetWebSearch(on, backend, &brave, &tavily, nil); err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{}
	for k, plain := range map[string]string{settingBraveKey: brave, settingTavilyKey: tavily} {
		v, _, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		if !secretbox.IsSealed(v) || strings.Contains(v, plain) {
			t.Fatalf("the settings row %s is not sealed although the server is running", k)
		}
		stored[k] = v
	}
	payload := func(srv *Server) (map[string]any, string) {
		raw, err := json.Marshal(srv.settingsPayload())
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out, string(raw)
	}
	p1, body1 := payload(s)
	if p1["brave_key_set"] != true || p1["tavily_key_set"] != true || p1["brave_key_unreadable"] == true || p1["tavily_key_unreadable"] == true {
		t.Fatalf("readable keys: %v", p1)
	}
	if _, _, gotBrave, gotTavily, _ := m.WebSearch(); gotBrave != brave || gotTavily != tavily {
		t.Fatal("the server does not use the keys it stored")
	}

	// A restart on the same master key reads the sealed values back.
	s = New(context.Background(), m, td, td, td)
	if _, _, gotBrave, gotTavily, _ := m.WebSearch(); gotBrave != brave || gotTavily != tavily {
		t.Fatal("after a restart the server does not read back the sealed keys")
	}

	// jwt.key was replaced: another directory, so New generates another master key.
	td2 := t.TempDir()
	s2 := New(context.Background(), m, td2, td2, td2)
	p2, body2 := payload(s2)
	if p2["brave_key_set"] != false || p2["tavily_key_set"] != false || p2["brave_key_unreadable"] != true || p2["tavily_key_unreadable"] != true {
		t.Fatalf("after a master key change the settings do not ask for the keys again: %v", p2)
	}
	if _, _, gotBrave, gotTavily, _ := m.WebSearch(); gotBrave != "" || gotTavily != "" {
		t.Fatal("a key that does not open is handed to the search tool")
	}
	if opts := m.WebSearchOpts(); opts.BraveKey != "" || opts.TavilyKey != "" {
		t.Fatal("a key that does not open reaches the agents")
	}
	s2.EncryptStoredSecrets(context.Background()) // must not touch what it cannot open
	for k, was := range stored {
		if v, _, _ := m.pg.GetSetting(k); v != was {
			t.Fatalf("the startup migration rewrote %s although it cannot open it", k)
		}
	}

	// Entering one key again recovers that key only.
	if err := m.SetWebSearch(on, backend, &brave, nil, nil); err != nil {
		t.Fatal(err)
	}
	p3, body3 := payload(s2)
	if p3["brave_key_set"] != true || p3["brave_key_unreadable"] == true || p3["tavily_key_unreadable"] != true {
		t.Fatalf("after entering the Brave key again: %v", p3)
	}

	for name, text := range map[string]string{"first payload": body1, "second payload": body2, "third payload": body3, "log": logs.String()} {
		for _, secret := range []string{brave, tavily, stored[settingBraveKey], stored[settingTavilyKey]} {
			if strings.Contains(text, secret) {
				t.Fatalf("the %s carries a key or its stored ciphertext", name)
			}
		}
	}
}

// A server seals the channel configs it stores. On another master key the channel
// reports "enter the config again"; nothing is sent with it, and its waiting
// deliveries fail with that reason instead of being retried.
func TestServerSealsChannelConfigAndAsksAgainAfterKeyChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx := context.Background()

	var logs bytes.Buffer
	prevLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevLog)

	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	hook := "https://example.com/hook/" + fixtureFakeValue("channel")
	secret := fixtureFakeValue("sign")
	raw, _ := json.Marshal(map[string]any{"webhook": hook, "secret": secret})
	id, err := m.pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name: "t-secrets-channel", Kind: notify.KindDingTalk, Mode: db.NotifyModeRealtime, Config: raw, RatePerMin: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) }()

	var row, stored string
	if err := m.pg.QueryRow(`SELECT row_to_json(c)::text, c.config::text FROM notification_channels c WHERE id=$1`, id).Scan(&row, &stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, hook) || strings.Contains(row, secret) {
		t.Fatal("the row contains the destination or the credential although the server is running")
	}

	entry := func(srv *Server) (map[string]any, string) {
		w := httptest.NewRecorder()
		srv.notifyListChannels(w, httptest.NewRequest("GET", "/api/notify/channels", nil))
		if w.Code != 200 {
			t.Fatalf("list channels: %d %s", w.Code, w.Body)
		}
		var out struct {
			Channels []map[string]any `json:"channels"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, c := range out.Channels {
			if c["name"] == "t-secrets-channel" {
				return c, w.Body.String()
			}
		}
		t.Fatal("the channel is missing from the list")
		return nil, ""
	}
	c1, body1 := entry(s)
	cfg1, _ := c1["config"].(map[string]any)
	if c1["config_unreadable"] != nil || !notify.IsMasked(cfg1["webhook"].(string)) || !notify.IsMasked(cfg1["secret"].(string)) {
		t.Fatalf("readable channel: the list should show the masked config as before: %v", c1)
	}

	// jwt.key was replaced.
	td2 := t.TempDir()
	s2 := New(ctx, m, td2, td2, td2)
	c2, body2 := entry(s2)
	if cfg2, _ := c2["config"].(map[string]any); c2["config_unreadable"] != true || len(cfg2) != 0 {
		t.Fatalf("after a master key change the channel does not ask for its config again: %v", c2)
	}

	// The test button refuses, with the reason, before anything is sent.
	req := httptest.NewRequest("POST", "/api/notify/channels/x/test", nil)
	req.SetPathValue("id", i64s(id))
	w := httptest.NewRecorder()
	s2.notifyTestChannel(w, req)
	if w.Code != 400 || !strings.Contains(w.Body.String(), notifyErrConfigUnreadable) {
		t.Fatalf("test of an unreadable channel: %d %s; want 400 with the reason", w.Code, w.Body)
	}

	// Switching the channel off works and leaves the stored config for the old key.
	patch := httptest.NewRequest("PATCH", "/api/notify/channels/x", strings.NewReader(`{"enabled":false}`))
	patch.SetPathValue("id", i64s(id))
	pw := httptest.NewRecorder()
	s2.notifyUpdateChannel(pw, patch)
	var after string
	if err := m.pg.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, id).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if pw.Code != 200 || after != stored {
		t.Fatalf("switching an unreadable channel off: %d %s, stored config unchanged = %v; want 200, true", pw.Code, pw.Body, after == stored)
	}
	on := httptest.NewRequest("PATCH", "/api/notify/channels/x", strings.NewReader(`{"enabled":true}`))
	on.SetPathValue("id", i64s(id))
	s2.notifyUpdateChannel(httptest.NewRecorder(), on)

	// A waiting delivery fails with the reason; it is not sent and not retried.
	eventID, err := m.pg.AddNotificationEvent(ctx, notify.EventFindingCreated, 3902, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: 3902, Severity: "high", VulnClass: "XSS", Name: "t-secrets-finding",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM notification_events WHERE id=$1`, eventID) }()
	if _, _, err := m.pg.FanOutPendingEvents(ctx, 100); err != nil {
		t.Fatal(err)
	}
	ch, err := m.pg.NotificationChannelByID(ctx, id)
	if err != nil || !ch.ConfigUnreadable {
		t.Fatalf("the channel should be unreadable for this server (err = %v)", err)
	}
	newNotifier(s2).stepRealtime(ctx, ch, 10, "https://liminwall.example")
	var state, lastErr string
	if err := m.pg.QueryRow(`SELECT state, COALESCE(last_error,'') FROM notification_deliveries WHERE channel_id=$1 AND event_id=$2`, id, eventID).Scan(&state, &lastErr); err != nil {
		t.Fatal(err)
	}
	if state != db.NotifyStateFailed || lastErr != errDeliveryChannelConfigUnreadable {
		t.Fatalf("delivery of an unreadable channel: state = %q, last_error = %q; want failed with the reason", state, lastErr)
	}

	for name, text := range map[string]string{"first list": body1, "second list": body2, "test response": w.Body.String(), "log": logs.String()} {
		if strings.Contains(text, hook) || strings.Contains(text, secret) {
			t.Fatalf("the %s carries the destination or the credential", name)
		}
		if strings.Contains(text, secretbox.Prefix) {
			t.Fatalf("the %s carries a stored ciphertext", name)
		}
	}
}

// The channel handlers answer a config that carries the envelope's key with 400
// and leave the stored config as it was. The update merges the key into the stored
// config, so only the database layer refuses it: this checks that the handler
// passes that refusal on as an input error.
func TestNotifyChannelHandlersRejectEnvelopeKey(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx := context.Background()
	td := t.TempDir()
	s := New(ctx, m, td, td, td)

	hook := "https://example.com/hook/" + fixtureFakeValue("envelope")
	raw, _ := json.Marshal(map[string]any{"webhook": hook})
	id, err := m.pg.SaveNotificationChannel(ctx, &db.NotificationChannel{
		Name: "t-envelope-key-channel", Kind: notify.KindDingTalk, Mode: db.NotifyModeRealtime, Config: raw, RatePerMin: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, id) }()
	storedConfig := func() string {
		var config string
		if err := m.pg.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, id).Scan(&config); err != nil {
			t.Fatal(err)
		}
		return config
	}
	storedEnabled := func() bool {
		var enabled bool
		if err := m.pg.QueryRow(`SELECT enabled FROM notification_channels WHERE id=$1`, id).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		return enabled
	}
	before := storedConfig()
	// The channel starts switched on, so a refused "switch off" that still turned
	// it off shows up below.
	if !storedEnabled() {
		t.Fatal("the channel under test starts switched off")
	}
	envelopeKey := `"_sealed":"` + secretbox.Prefix + `AAAA"`

	for name, body := range map[string]string{
		"update":                `{"config":{` + envelopeKey + `}}`,
		"update and switch off": `{"enabled":false,"config":{` + envelopeKey + `}}`,
	} {
		req := httptest.NewRequest("PATCH", "/api/notify/channels/x", strings.NewReader(body))
		req.SetPathValue("id", i64s(id))
		w := httptest.NewRecorder()
		s.notifyUpdateChannel(w, req)
		if w.Code != 400 || !strings.Contains(w.Body.String(), db.ErrChannelConfigSealed.Error()) {
			t.Fatalf("%s: %d %s; want 400 with the reason", name, w.Code, w.Body)
		}
		if after := storedConfig(); after != before {
			t.Fatalf("%s: a refused update changed the stored config", name)
		}
		if !storedEnabled() {
			t.Fatalf("%s: a refused update switched the channel off", name)
		}
	}

	create := `{"name":"t-envelope-key-new","kind":"` + notify.KindDingTalk + `","config":{"webhook":"` + hook + `",` + envelopeKey + `}}`
	w := httptest.NewRecorder()
	s.notifyCreateChannel(w, httptest.NewRequest("POST", "/api/notify/channels", strings.NewReader(create)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), db.ErrChannelConfigSealed.Error()) {
		t.Fatalf("create: %d %s; want 400 with the reason", w.Code, w.Body)
	}
	var created int
	if err := m.pg.QueryRow(`SELECT count(*) FROM notification_channels WHERE name='t-envelope-key-new'`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if created != 0 {
		_, _ = m.pg.Exec(`DELETE FROM notification_channels WHERE name='t-envelope-key-new'`)
		t.Fatal("a refused create left a channel behind")
	}
}

// A config that carries the envelope's key is an input error on create and on
// update alike: 400 with the reason, not 500. Other save failures stay 500.
func TestChannelSaveErrorStatus(t *testing.T) {
	w := httptest.NewRecorder()
	writeChannelSaveErr(w, fmt.Errorf("save: %w", db.ErrChannelConfigSealed))
	if w.Code != 400 || !strings.Contains(w.Body.String(), db.ErrChannelConfigSealed.Error()) {
		t.Fatalf("a config with the envelope's key: %d %s; want 400 with the reason", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	writeChannelSaveErr(w, errors.New("simulated failure"))
	if w.Code != 500 {
		t.Fatalf("another save failure: %d; want 500", w.Code)
	}
}
