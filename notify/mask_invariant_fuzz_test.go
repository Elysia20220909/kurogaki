package notify

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

var invKinds = []string{KindDingTalk, KindFeishu, KindWeCom, KindWebhook, KindTelegram, KindEmail}

func invObject(raw []byte) (map[string]any, bool) {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func jsonTrip(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func dropBlank(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		out[k] = v
	}
	return out
}

func invNotifySeeds(f *testing.F) {
	for _, s := range []string{
		`{"webhook":"https://oapi.dingtalk.com/robot/send?access_token=abcdef123456","secret":"SECabcdef"}`,
		`{"url":"https://h.example/x","headers":{"Authorization":"Bearer t"},"method":"POST"}`,
		`{"bot_token":"123:ABC","chat_id":"-1","base_url":""}`,
		`{"host":"smtp.a","port":587,"password":"pw","tls":true,"to":["a@b"]}`,
		`{"host":"smtp.a","port":587,"password":"1234567"}`,
		`{"url":"__masked__x","headers":"__masked__"}`,
	} {
		for i := range invKinds {
			f.Add([]byte(s), []byte(`{}`), uint8(i))
			f.Add([]byte(s), []byte(`{"url":"https://evil","host":"evil","base_url":"https://evil","webhook":"https://evil"}`), uint8(i))
			f.Add([]byte(s), []byte(`{"port":25,"tls":false,"password":"__masked__"}`), uint8(i))
		}
	}
}

// Invariant N1: saving back the masked config shown by the API keeps all stored values.
func FuzzInvMaskedRoundTripKeepsValues(f *testing.F) {
	invNotifySeeds(f)
	f.Fuzz(func(t *testing.T, storedRaw, _ []byte, k uint8) {
		stored, ok := invObject(storedRaw)
		if !ok {
			return
		}
		kind := invKinds[int(k)%len(invKinds)]
		shown := jsonTrip(MaskConfig(kind, stored))
		merged, err := PrepareConfigUpdate(kind, stored, shown)
		if err != nil {
			t.Fatalf("%s: masked round trip refused: %v\nstored=%s", kind, err, storedRaw)
		}
		if !reflect.DeepEqual(dropBlank(merged), dropBlank(stored)) {
			t.Fatalf("%s: value lost\nstored=%v\nmerged=%v", kind, stored, merged)
		}
	})
}

// Invariant N3: MaskConfig masks every secret key (hiding non-string secrets completely)
// and leaves non-secret keys untouched.
func FuzzInvMaskHidesSecrets(f *testing.F) {
	invNotifySeeds(f)
	f.Fuzz(func(t *testing.T, storedRaw, _ []byte, k uint8) {
		stored, ok := invObject(storedRaw)
		if !ok {
			return
		}
		kind := invKinds[int(k)%len(invKinds)]
		ch, _ := Get(kind)
		secret := map[string]bool{}
		for _, s := range ch.SecretKeys() {
			secret[s] = true
		}
		out := MaskConfig(kind, stored)
		if len(out) != len(stored) {
			t.Fatalf("keys changed")
		}
		for key, v := range stored {
			if !secret[key] {
				if !reflect.DeepEqual(out[key], v) {
					t.Fatalf("non-secret %q changed", key)
				}
				continue
			}
			shown, _ := out[key].(string)
			if !IsMasked(shown) {
				t.Fatalf("secret %q not masked: %v", key, out[key])
			}
			s, isStr := v.(string)
			if !isStr {
				if shown != MaskedPrefix {
					t.Fatalf("non-string secret %q leaked a hint: %q", key, shown)
				}
				continue
			}
			if len(s) > 0 && shown == MaskedPrefix+":…"+s {
				t.Fatalf("whole secret shown: %q", shown)
			}
		}
	})
}

func destSemantics(kind, key string, cfg map[string]any) any {
	switch {
	case kind == KindEmail && key == "port":
		return cfgInt(cfg, key)
	case kind == KindEmail && key == "tls":
		return cfgBool(cfg, key)
	default:
		return cfgString(cfg, key)
	}
}

// Invariant N2: an accepted update that changes a channel destination never carries over
// a stored secret without an explicit non-masked incoming value.
func FuzzInvDestinationChangeNeedsCredentials(f *testing.F) {
	invNotifySeeds(f)
	f.Fuzz(func(t *testing.T, storedRaw, incomingRaw []byte, k uint8) {
		stored, ok1 := invObject(storedRaw)
		incoming, ok2 := invObject(incomingRaw)
		if !ok1 || !ok2 {
			return
		}
		kind := invKinds[int(k)%len(invKinds)]
		merged, err := PrepareConfigUpdate(kind, stored, incoming)
		if err != nil {
			return
		}
		ch, _ := Get(kind)
		moved := []string{}
		for _, d := range ch.DestinationKeys() {
			if !reflect.DeepEqual(destSemantics(kind, d, merged), destSemantics(kind, d, stored)) {
				moved = append(moved, d)
			}
		}
		if len(moved) == 0 {
			return
		}
		for _, s := range ch.SecretKeys() {
			old, had := stored[s]
			if !had {
				continue
			}
			if os, isStr := old.(string); isStr && strings.TrimSpace(os) == "" {
				continue
			}
			now, has := merged[s]
			if has && reflect.DeepEqual(now, old) {
				in, mentioned := incoming[s]
				inStr, isStr := in.(string)
				if !mentioned || (isStr && IsMasked(inStr)) {
					t.Fatalf("%s: destination %v moved but stored %q was carried over\nstored=%s\nincoming=%s", kind, moved, s, storedRaw, incomingRaw)
				}
			}
		}
	})
}
