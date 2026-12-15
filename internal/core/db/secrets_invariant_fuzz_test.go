package db

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

func invSecretBox(t *testing.T, purpose string) *secretbox.Box {
	t.Helper()
	b, err := secretbox.New(bytes.Repeat([]byte("k"), 32), purpose)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Invariant D1/S2 (object channel configs): any accepted JSON object config seals cleanly,
// round-trips byte-for-byte on the same row ID, and fails closed on any other row ID.
func FuzzInvChannelConfigSealRoundTrip(f *testing.F) {
	for _, s := range []string{`{}`, `{"url":"https://x","headers":{"A":"b"}}`, `{"_sealed":1}`} {
		f.Add([]byte(s), int64(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, id int64) {
		if !json.Valid(raw) {
			return
		}
		if _, isEnvelope := sealedJSONEnvelope(raw); isEnvelope {
			return
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || obj == nil {
			return
		}
		d := &DB{}
		d.SetChannelConfigBox(invSecretBox(t, ChannelConfigPurpose))
		stored, err := d.sealChannelConfig(id, raw)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stored, string(raw)) && len(raw) > 8 {
			t.Fatalf("plaintext in stored value")
		}
		c := NotificationChannel{ID: id, Config: json.RawMessage(stored)}
		d.openChannelConfig(&c)
		if c.ConfigUnreadable || !bytes.Equal(c.Config, raw) {
			t.Fatalf("accepted config %q did not read back (unreadable=%v, got %q)", raw, c.ConfigUnreadable, c.Config)
		}
		other := NotificationChannel{ID: id + 1, Config: json.RawMessage(stored)}
		d.openChannelConfig(&other)
		if !other.ConfigUnreadable || string(other.Config) != `{}` {
			t.Fatalf("envelope opened in another row")
		}
	})
}

// Invariant D2: settings secrets round-trip under their key, fail closed under any other key,
// and never return sealed ciphertext when no box is configured.
func FuzzInvSettingSecretRoundTrip(f *testing.F) {
	f.Add("brave_search_api_key", "tavily_search_api_key", "BSA-123")
	f.Add("k", "k2", "")
	f.Fuzz(func(t *testing.T, key, key2, value string) {
		if secretbox.IsSealed(value) {
			return
		}
		d := &DB{}
		d.SetSettingSecretBox(invSecretBox(t, SettingSecretPurpose))
		stored, err := d.sealSettingSecret(key, value)
		if err != nil {
			t.Fatal(err)
		}
		if value != "" && !secretbox.IsSealed(stored) {
			t.Fatalf("non-empty value stored unsealed")
		}
		got, unreadable := d.openSettingSecret(key, stored)
		if unreadable || got != value {
			t.Fatalf("round trip: %q -> %q (unreadable=%v)", value, got, unreadable)
		}
		if key2 != key && value != "" {
			if got, unreadable := d.openSettingSecret(key2, stored); !unreadable || got != "" {
				t.Fatalf("opened under another settings key")
			}
		}
		plain := &DB{}
		if s, _ := plain.sealSettingSecret(key, value); s != value {
			t.Fatalf("without a box the value changed")
		}
		if got, unreadable := plain.openSettingSecret(key, stored); value != "" && (!unreadable || got != "") {
			t.Fatalf("without a box a sealed value was returned: %q", got)
		}
	})
}

// Invariant D3: LLM profile keys round-trip under their row ID and fail closed under any other row ID.
func FuzzInvProfileKeyRoundTrip(f *testing.F) {
	f.Add(int64(1), int64(2), "sk-ant-xxxx")
	f.Fuzz(func(t *testing.T, id, id2 int64, key string) {
		if secretbox.IsSealed(key) {
			return
		}
		d := &DB{}
		d.SetProfileKeyBox(invSecretBox(t, ProfileKeyPurpose))
		stored, err := d.sealProfileKey(id, key)
		if err != nil {
			t.Fatal(err)
		}
		p := LLMProfile{ID: id, APIKey: stored}
		d.openProfileKey(&p)
		if p.APIKeyUnreadable || p.APIKey != key {
			t.Fatalf("round trip: %q -> %q", key, p.APIKey)
		}
		if id2 != id && key != "" {
			q := LLMProfile{ID: id2, APIKey: stored}
			d.openProfileKey(&q)
			if !q.APIKeyUnreadable || q.APIKey != "" {
				t.Fatalf("opened in another row")
			}
		}
	})
}
