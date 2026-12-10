package config

import (
	"github.com/Elysia20220909/kurogaki/internal/core/locale/localetest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assertJapanese(t *testing.T, label, s string) {
	t.Helper()
	localetest.Assert(t, label, s)
}

// TestPostgresDSNErrorLocalized pins the install-path startup message to Japanese.
// When neither KUROGAKI_PG_DSN nor a config file supplies a database, PostgresDSN
// returns an error that propagates verbatim (db.DSN → server.NewManager → the
// `log.Fatalf("open stores: %v", err)` in cmd/kurogaki/main.go). An operator who
// boots with missing config sees it first, so it must read as Japanese.
func TestPostgresDSNErrorLocalized(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KUROGAKI_PG_DSN", "")
	t.Setenv("KUROGAKI_CONFIG", filepath.Join(dir, "nope.json"))

	_, _, err := PostgresDSN()
	if err == nil {
		t.Fatal("missing config should error")
	}
	assertJapanese(t, "startup error", err.Error())

	// The identifiers an operator must act on stay verbatim (not translated).
	for _, want := range []string{"KUROGAKI_PG_DSN", "database", "dsn", "host/user/dbname"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("startup error should keep identifier %q verbatim: %q", want, err.Error())
		}
	}

	// What the operator actually sees after propagation (no %w wrapping anywhere
	// on the path), recorded so the message can be eyeballed in context.
	t.Logf("open stores: %v", err)
}

// TestPostgresDSNSourceLocalized pins the three source labels (logged at
// server/manager.go:361) to Japanese. They live in the same function as the
// startup error, so they are localized together to avoid a mixed-language file.
func TestPostgresDSNSourceLocalized(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	// env source
	t.Setenv("KUROGAKI_CONFIG", filepath.Join(dir, "nope.json"))
	t.Setenv("KUROGAKI_PG_DSN", "postgres://envwins/x")
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("env source: %v", err)
	} else {
		assertJapanese(t, "env source", source)
	}

	// config file dsn source
	t.Setenv("KUROGAKI_PG_DSN", "")
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUROGAKI_CONFIG", cfgPath)
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("dsn source: %v", err)
	} else {
		assertJapanese(t, "dsn source", source)
	}

	// config file fields source
	if err := os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","dbname":"d","user":"u"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, source, err := PostgresDSN(); err != nil {
		t.Fatalf("fields source: %v", err)
	} else {
		assertJapanese(t, "fields source", source)
	}
}
