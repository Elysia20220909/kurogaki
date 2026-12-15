package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// #208 property (2, DB):
//   - Any notification channel config carrying "_sealed" (with or without extra keys/values) is
//     rejected with ErrChannelConfigSealed before reaching the database, on create and update.
//   - Any setting secret starting with secretbox.Prefix ("enc:v1:") is rejected with
//     ErrSettingSecretSealed before reaching the database.
//   - Any sealed channel envelope carrying an extra key alongside a valid ciphertext is unreadable.
//   - Any sealed setting secret whose plaintext is empty is unreadable.
func TestPBT208SealedConfigAndEnvelopeInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(208, 1))
	valChoices := []any{
		secretbox.Prefix + "AAAA",
		"",
		"plain",
		123,
		true,
		nil,
		map[string]any{"nested": 1},
		[]any{"a", "b"},
	}

	// (a) SaveNotificationChannel rejects any config containing "_sealed" before DB (nil *sql.DB).
	for iter := range 100 {
		m := map[string]any{
			sealedConfigKey: valChoices[rng.IntN(len(valChoices))],
		}
		extra := rng.IntN(5)
		for j := range extra {
			m[fmt.Sprintf("k%d_%d", iter, j)] = valChoices[rng.IntN(len(valChoices))]
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		id := int64(0)
		if iter%2 == 1 {
			id = int64(iter)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d id=%d: SaveNotificationChannel touched nil DB on %s (panic: %v)", iter, id, raw, r)
				}
			}()
			_, saveErr := (&DB{}).SaveNotificationChannel(context.Background(), &NotificationChannel{
				ID:     id,
				Name:   "pbt",
				Kind:   "dingtalk",
				Config: raw,
			})
			if !errors.Is(saveErr, ErrChannelConfigSealed) {
				t.Fatalf("iter %d id=%d cfg=%s: err=%v, want ErrChannelConfigSealed", iter, id, raw, saveErr)
			}
		}()
	}

	// (b) SetSecretSetting rejects any value starting with secretbox.Prefix before DB.
	for iter := range 100 {
		suffixLen := rng.IntN(40)
		buf := make([]byte, suffixLen)
		for j := range buf {
			buf[j] = byte('!' + rng.IntN(90))
		}
		val := secretbox.Prefix + string(buf)
		key := fmt.Sprintf("pbt_setting_%d", iter)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: SetSecretSetting touched nil DB on %q (panic: %v)", iter, val, r)
				}
			}()
			if err := (&DB{}).SetSecretSetting(key, val); !errors.Is(err, ErrSettingSecretSealed) {
				t.Fatalf("iter %d val=%q: err=%v, want ErrSettingSecretSealed", iter, val, err)
			}
		}()
	}

	// (c) Valid ciphertext + any extra key in channel envelope -> unreadable.
	chDB := channelDB(t, 7)
	for iter := range 80 {
		rowID := int64(iter + 1)
		plainCfg, _, _ := fixtureChannelConfig(fmt.Sprintf("pbt-%d", iter))
		sealed, err := chDB.channelConfigs.Seal(plainCfg, channelConfigContext(rowID))
		if err != nil {
			t.Fatal(err)
		}
		env := map[string]any{
			sealedConfigKey:               sealed,
			fmt.Sprintf("extra_%d", iter): valChoices[rng.IntN(len(valChoices))],
		}
		rawEnv, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		ch := NotificationChannel{ID: rowID, Config: rawEnv}
		chDB.openChannelConfig(&ch)
		if !ch.ConfigUnreadable || string(ch.Config) != `{}` {
			t.Fatalf("iter %d: envelope with extra key opened! unreadable=%v config=%s", iter, ch.ConfigUnreadable, ch.Config)
		}
	}

	// (d) Sealed empty plaintext for any setting key -> unreadable.
	secDB := settingDB(t, 9)
	for iter := range 80 {
		key := fmt.Sprintf("empty_key_%d", iter)
		var empty []byte
		if iter%2 == 0 {
			empty = []byte{}
		}
		sealed, err := secDB.settingSecrets.Seal(empty, settingSecretContext(key))
		if err != nil {
			t.Fatal(err)
		}
		got, unreadable := secDB.openSettingSecret(key, sealed)
		if got != "" || !unreadable {
			t.Fatalf("iter %d key=%s: openSettingSecret(sealed empty) = (%q, %v), want (\"\", true)", iter, key, got, unreadable)
		}
	}
}
