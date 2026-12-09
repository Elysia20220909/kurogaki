package server

import "testing"

func TestAuditTargetDropsInvalidNames(t *testing.T) {
	for _, s := range []string{"name@host", "https://item.invalid/?token=x", "item\x00.invalid", string([]byte{0xff}), "demo/thing"} {
		if auditTarget("socks5", s) != "(invalid)" {
			t.Fatal("unexpected identifying material")
		}
	}
	for _, s := range []string{"::1", "127.0.0.1", "example.invalid"} {
		if auditTarget("http", s) != s {
			t.Fatal(s)
		}
	}
}
