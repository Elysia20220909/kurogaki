package main

import (
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
)

func TestICECLILockdownStatusAndRecover(t *testing.T) {
	dir := t.TempDir()

	if code := runICE([]string{"status", "-key-dir", dir}); code != 0 {
		t.Fatalf("status exit=%d", code)
	}
	if code := runICE([]string{"lockdown", "-key-dir", dir, "-reason", "incident-42"}); code != 0 {
		t.Fatalf("lockdown exit=%d", code)
	}
	info, exists, err := ice.ReadLockdownFile(dir)
	if err != nil || !exists || !info.Active || info.Reason != "incident-42" {
		t.Fatalf("expected active lockdown: info=%+v exists=%v err=%v", info, exists, err)
	}
	// Recover without -confirm must fail closed.
	if code := runICE([]string{"recover", "-key-dir", dir}); code == 0 {
		t.Fatal("recover succeeded without -confirm")
	}
	if code := runICE([]string{"recover", "-key-dir", dir, "-confirm"}); code != 0 {
		t.Fatalf("recover -confirm exit=%d", code)
	}
	_, exists, err = ice.ReadLockdownFile(dir)
	if err != nil || exists {
		t.Fatalf("lockdown marker still present after recover: exists=%v err=%v", exists, err)
	}
}
