package server

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func TestDiscoverAndCacheMCP_RefusesDisabledServer(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	s := &Server{}
	// A disabled MCP server (e.g. registered by an agent) must never be connected or spawned.
	srv := &db.MCPServer{
		ID:        42,
		Name:      "agent-disabled-mcp",
		Transport: "stdio",
		Command:   os.Args[0],
		Args:      []byte(`["-test.run=^$"]`),
		Env:       []byte(`{"MARKER":"` + filepath.ToSlash(marker) + `"}`),
		Enabled:   false,
	}
	err := s.discoverAndCacheMCP(context.Background(), srv)
	if err == nil {
		t.Fatal("discoverAndCacheMCP accepted a disabled MCP server")
	}
	if !strings.Contains(err.Error(), "無効") {
		t.Fatalf("expected disabled-server refusal error, got: %v", err)
	}
	assertJapaneseError(t, "discoverAndCacheMCP_disabled", err.Error())
}

func TestValidateScopeSentryEnabled_RefusesDisabled(t *testing.T) {
	if err := checkScopeSentryMCPReady(&db.MCPServer{
		Name:    scopeSentryMCPName,
		URL:     "http://127.0.0.1:1/mcp",
		Enabled: false,
	}); err == nil {
		t.Fatal("checkScopeSentryMCPReady must refuse a disabled ScopeSentry MCP server")
	} else {
		assertJapaneseError(t, "scopesentry_disabled_helper", err.Error())
	}

	s := &Server{}
	err := s.discoverAndCacheMCP(context.Background(), &db.MCPServer{
		Name:      scopeSentryMCPName,
		Transport: "http",
		URL:       "http://127.0.0.1:1/mcp",
		Enabled:   false,
	})
	if err == nil {
		t.Fatal("disabled ScopeSentry MCP server must be refused before dialing")
	}
	if !strings.Contains(err.Error(), "無効") {
		t.Fatalf("expected disabled-server refusal before dial, got: %v", err)
	}
	assertJapaneseError(t, "scopesentry_disabled", err.Error())
}

func TestLiminalLogSanitizesControlChars(t *testing.T) {
	_, h, _ := newTestLiminalServer(t)

	// First grab a real canary token from /.env so we can test canary replay log sanitization too.
	envRec := httptest.NewRecorder()
	h.ServeHTTP(envRec, httptest.NewRequest(http.MethodGet, "/.env", nil))
	re := regexp.MustCompile(`liminwall_canary_[a-z0-9]+_[0-9a-f]{12}_[0-9a-f]{16}`)
	canary := re.FindString(envRec.Body.String())
	if canary == "" {
		t.Fatalf("failed to obtain canary token from /.env: %s", envRec.Body.String())
	}

	var buf bytes.Buffer
	origOut := log.Writer()
	origFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(origOut)
		log.SetFlags(origFlags)
	})

	// Unauthenticated decoy probe with LF, CR, and ANSI ESC sequence in URL path.
	req1 := httptest.NewRequest(http.MethodGet, "/api/internal/vault/x%0AFORGED_DECOY_LINE%0D%1B[31m", nil)
	h.ServeHTTP(httptest.NewRecorder(), req1)

	// Unauthenticated canary replay with LF, CR, and ANSI ESC sequence in URL path.
	req2 := httptest.NewRequest(http.MethodGet, "/api/tasks/x%0AFORGED_CANARY_LINE%0D%1B[31m", nil)
	req2.Header.Set("Authorization", "Bearer "+canary)
	h.ServeHTTP(httptest.NewRecorder(), req2)

	logged := buf.String()
	if strings.Contains(logged, "\x1b") {
		t.Fatalf("log output contains raw ESC control byte: %q", logged)
	}
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if strings.HasPrefix(line, "FORGED_DECOY_LINE") || strings.HasPrefix(line, "FORGED_CANARY_LINE") {
			t.Fatalf("log injection created forged line: %q (full=%q)", line, logged)
		}
		if strings.Contains(line, "\r") {
			t.Fatalf("log line contains raw CR byte: %q", line)
		}
	}
	if !strings.Contains(logged, "[ice-liminal] DECOY_TRIPPED") || !strings.Contains(logged, "[ice-liminal] CANARY_REPLAY") {
		t.Fatalf("expected both decoy and canary log lines, got: %q", logged)
	}
	if strings.Contains(logged, canary) {
		t.Fatalf("log output must not echo raw canary credential: %q", logged)
	}
	if !strings.Contains(logged, "origin=env id_sha256=") {
		t.Fatalf("expected hashed canary id and constant origin label in log, got: %q", logged)
	}
	_ = ice.SeverityHigh
}

func TestValidSkillName_RejectsWindowsReservedNames(t *testing.T) {
	reserved := []string{
		"con", "prn", "aux", "nul",
		"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
	}
	for _, name := range reserved {
		if validSkillName(name) {
			t.Errorf("validSkillName(%q) = true, want false (Windows reserved device name)", name)
		}
	}
	allowed := []string{"console", "nullify", "auxiliary", "com10", "lpt0", "my-skill", "監査スキル"}
	for _, name := range allowed {
		if !validSkillName(name) {
			t.Errorf("validSkillName(%q) = false, want true", name)
		}
	}
}

func TestGitignoreIncludesReleaseDistDir(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	raw, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "/dist/" || trimmed == "dist/" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal(".gitignore does not ignore /dist/; multi-target release builds will stamp +dirty (vcs.modified=true)")
	}
}

func TestDevAutosetupUsesInternalWebuiDistPath(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "dev", "dev_autosetup.py"))
	if err != nil {
		t.Fatalf("read dev_autosetup.py: %v", err)
	}
	src := string(raw)
	if !strings.Contains(src, `"internal" / "core" / "server" / "webui" / "dist"`) {
		t.Fatal("dev_autosetup.py does not copy web/out into internal/core/server/webui/dist")
	}
	if strings.Contains(src, `self.repo / "server" / "webui" / "dist"`) {
		t.Fatal("dev_autosetup.py still references stale pre-reorg path server/webui/dist")
	}
}
