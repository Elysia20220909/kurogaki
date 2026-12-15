package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envOf(dir string) func(string) string {
	return func(name string) string {
		if name == keyDirEnv {
			return dir
		}
		return ""
	}
}

// The fixture stands in for a jwt.key; it is built at run time and is not a credential.
func fixtureKeyFile(t *testing.T, dir string) []byte {
	t.Helper()
	content := []byte(strings.Repeat("k", 40))
	if err := os.WriteFile(filepath.Join(dir, "jwt.key"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return content
}

func TestKeyDirDefaultsToTheExecutableDir(t *testing.T) {
	base := t.TempDir()
	got, err := keyDir(envOf(""), base, filepath.Join(base, "data"))
	if err != nil || got != base {
		t.Fatalf("keyDir = %q, %v; want %q", got, err, base)
	}
}

// LIMINWALL_KEY_DIR names a folder that survives the container. The key the
// installation already uses moves along, so stored secrets stay readable.
func TestKeyDirFromEnvAdoptsTheExistingKey(t *testing.T) {
	base, keys := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	content := fixtureKeyFile(t, base)
	got, err := keyDir(envOf(keys), base, filepath.Join(base, "data"))
	if err != nil || got != keys {
		t.Fatalf("keyDir = %q, %v; want %q", got, err, keys)
	}
	adopted, err := os.ReadFile(filepath.Join(keys, "jwt.key"))
	if err != nil || !bytes.Equal(adopted, content) {
		t.Fatalf("the existing key was not carried into the key folder: %v", err)
	}
	if left, err := os.ReadFile(filepath.Join(base, "jwt.key")); err != nil || !bytes.Equal(left, content) {
		t.Fatalf("the original key file must stay until the new place is in use: %v", err)
	}
}

func TestKeyDirFromEnvKeepsTheKeyAlreadyThere(t *testing.T) {
	base, keys := t.TempDir(), t.TempDir()
	fixtureKeyFile(t, base)
	kept := []byte(strings.Repeat("p", 40))
	if err := os.WriteFile(filepath.Join(keys, "jwt.key"), kept, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := keyDir(envOf(keys), base, filepath.Join(base, "data"))
	if err != nil || got != keys {
		t.Fatalf("keyDir = %q, %v; want %q", got, err, keys)
	}
	if now, _ := os.ReadFile(filepath.Join(keys, "jwt.key")); !bytes.Equal(now, kept) {
		t.Fatal("the key in the key folder was overwritten")
	}
}

func TestKeyDirFromEnvWithoutAnyKeyJustCreatesTheFolder(t *testing.T) {
	base, keys := t.TempDir(), filepath.Join(t.TempDir(), "keys")
	got, err := keyDir(envOf(keys), base, filepath.Join(base, "data"))
	if err != nil || got != keys {
		t.Fatalf("keyDir = %q, %v; want %q", got, err, keys)
	}
	if info, err := os.Stat(keys); err != nil || !info.IsDir() {
		t.Fatalf("the key folder was not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(keys, "jwt.key")); !os.IsNotExist(err) {
		t.Fatal("keyDir must not invent a key; the server creates it")
	}
}

// The data directory is browsable from the UI and partly visible to the runner.
func TestKeyDirRefusesAFolderInsideTheDataDir(t *testing.T) {
	base := t.TempDir()
	for _, inside := range []string{filepath.Join(base, "data"), filepath.Join(base, "data", "keys")} {
		if got, err := keyDir(envOf(inside), base, filepath.Join(base, "data")); err == nil {
			t.Fatalf("keyDir accepted %q inside the data directory (returned %q)", inside, got)
		}
	}
}

func TestKeyDirRefusesARelativePath(t *testing.T) {
	if got, err := keyDir(envOf("keys"), t.TempDir(), t.TempDir()); err == nil {
		t.Fatalf("keyDir accepted a relative path (returned %q)", got)
	}
}
