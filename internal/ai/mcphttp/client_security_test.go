package mcphttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateEndpointURLAndRedirectGuard(t *testing.T) {
	for _, bad := range []string{
		"",
		"file:///etc/passwd",
		"ftp://example.com/mcp",
		"https://user:secret@example.com/mcp",
		"http:///no-host",
	} {
		if _, err := New(context.Background(), "srv", bad, nil, false); err == nil {
			t.Fatalf("New(%q) unexpectedly succeeded", bad)
		}
		if _, err := NewSSE(context.Background(), "srv", bad, nil, false); err == nil {
			t.Fatalf("NewSSE(%q) unexpectedly succeeded", bad)
		}
	}

	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("cross-host redirect should have been blocked, reached %s", r.URL.String())
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	if _, err := New(context.Background(), "srv", redirector.URL, map[string]string{"Authorization": "Bearer secret"}, false); err == nil {
		t.Fatal("expected New to block cross-host redirect")
	}
}
