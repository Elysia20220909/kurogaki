package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteRotatedKeyFilePreservesBackupAndReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "jwt.key")
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if err := os.WriteFile(keyPath, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	bak, err := writeRotatedKeyFile(keyPath, oldKey, newKey)
	if err != nil {
		t.Fatalf("writeRotatedKeyFile: %v", err)
	}
	gotNew, err := os.ReadFile(keyPath)
	if err != nil || string(gotNew) != string(newKey) {
		t.Fatalf("jwt.key not replaced: err=%v len=%d", err, len(gotNew))
	}
	gotBak, err := os.ReadFile(bak)
	if err != nil || string(gotBak) != string(oldKey) {
		t.Fatalf("backup key mismatch: err=%v len=%d", err, len(gotBak))
	}
}

func TestGenerateMasterKeyLength(t *testing.T) {
	k, err := generateMasterKey()
	if err != nil || len(k) != 64 {
		t.Fatalf("generateMasterKey: err=%v len=%d", err, len(k))
	}
}
