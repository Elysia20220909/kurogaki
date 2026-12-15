package runner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultBrowserTokenIsolation(t *testing.T) {
	dir := t.TempDir()
	sharedFile := filepath.Join(dir, "runner.token")
	browserFile := filepath.Join(dir, "browser.token")
	if err := os.WriteFile(sharedFile, []byte("shared-runner-secret\n"), 0o600); err != nil {
		t.Fatalf("write shared token file: %v", err)
	}
	if err := os.WriteFile(browserFile, []byte("browser-runner-secret\n"), 0o600); err != nil {
		t.Fatalf("write browser token file: %v", err)
	}

	// Never fall back to the shared runner token when dedicated browser token is unset.
	t.Setenv(TokenVar, "shared-env-secret")
	t.Setenv(TokenFileVar, sharedFile)
	t.Setenv(BrowserTokenVar, "")
	t.Setenv(BrowserTokenFileVar, "")
	if got := DefaultBrowserToken(); got != "" {
		t.Fatalf("DefaultBrowserToken() with only shared runner token set = %q, want empty", got)
	}

	// Reads from LIMINWALL_BROWSER_RUNNER_TOKEN_FILE when set.
	t.Setenv(BrowserTokenFileVar, browserFile)
	if got := DefaultBrowserToken(); got != "browser-runner-secret" {
		t.Fatalf("DefaultBrowserToken() from file = %q, want browser-runner-secret", got)
	}

	// Direct env var takes precedence over file.
	t.Setenv(BrowserTokenVar, "  browser-env-secret \n")
	if got := DefaultBrowserToken(); got != "browser-env-secret" {
		t.Fatalf("DefaultBrowserToken() from env = %q, want browser-env-secret", got)
	}

	// Missing file returns empty without falling back to shared token.
	t.Setenv(BrowserTokenVar, "")
	t.Setenv(BrowserTokenFileVar, filepath.Join(dir, "missing.token"))
	if got := DefaultBrowserToken(); got != "" {
		t.Fatalf("DefaultBrowserToken() with missing file = %q, want empty", got)
	}
}
