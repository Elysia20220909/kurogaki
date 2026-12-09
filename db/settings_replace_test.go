package db

import (
	"crypto/rand"
	"strings"
	"testing"
)

// TestReplaceSettingIfUnchanged covers the compare-and-swap that the password
// hash upgrade relies on (RFC 0007). It uses its own keys in the live settings
// table and removes them afterwards.
func TestReplaceSettingIfUnchanged(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Registered first, so it runs after the cleanup below has used d.
	t.Cleanup(func() { d.Close() })
	suffix := strings.ToLower(rand.Text())
	key, alsoKey := "test.replace."+suffix, "test.replace.also."+suffix
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, key, alsoKey); err != nil {
			t.Error(err)
		}
	})
	get := func(k string) string {
		t.Helper()
		value, _, err := d.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	if swapped, err := d.ReplaceSettingIfUnchanged(key, "first", "second", alsoKey, "note"); swapped || err != nil {
		t.Fatalf("missing key: swapped=%v err=%v", swapped, err)
	}
	if get(key) != "" || get(alsoKey) != "" {
		t.Fatal("a swap on a missing key wrote something")
	}

	if err := d.SetSetting(key, "first"); err != nil {
		t.Fatal(err)
	}
	if swapped, err := d.ReplaceSettingIfUnchanged(key, "other", "second", alsoKey, "note"); swapped || err != nil {
		t.Fatalf("stale old value: swapped=%v err=%v", swapped, err)
	}
	if get(key) != "first" || get(alsoKey) != "" {
		t.Fatal("a swap from a stale value wrote something")
	}

	if swapped, err := d.ReplaceSettingIfUnchanged(key, "first", "second", alsoKey, "note"); !swapped || err != nil {
		t.Fatalf("matching old value: swapped=%v err=%v", swapped, err)
	}
	if get(key) != "second" || get(alsoKey) != "note" {
		t.Fatalf("after the swap: %q and %q", get(key), get(alsoKey))
	}

	// The same swap again has lost its precondition, and must not touch alsoKey.
	if swapped, err := d.ReplaceSettingIfUnchanged(key, "first", "third", alsoKey, "later"); swapped || err != nil {
		t.Fatalf("repeated swap: swapped=%v err=%v", swapped, err)
	}
	if get(key) != "second" || get(alsoKey) != "note" {
		t.Fatal("a repeated swap wrote something")
	}

	// A second swap overwrites the earlier alsoKey value.
	if swapped, err := d.ReplaceSettingIfUnchanged(key, "second", "third", alsoKey, "later"); !swapped || err != nil {
		t.Fatalf("second swap: swapped=%v err=%v", swapped, err)
	}
	if get(key) != "third" || get(alsoKey) != "later" {
		t.Fatalf("after the second swap: %q and %q", get(key), get(alsoKey))
	}
}
