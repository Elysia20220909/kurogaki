package server

import (
	"archive/zip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestUploadSkillRejectsDotDotInRootPrefix(t *testing.T) {
	data := buildZip(t,
		zipFile{name: "evil/../demo/SKILL.md", body: "---\ndescription: x\n---\n", method: zip.Deflate},
	)
	dir := t.TempDir()
	rr, out := uploadZip(t, dir, "skill.zip", data)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body=%v)", rr.Code, out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("unexpected files created: %v", entries)
	}
}

func TestRunnerFolderRejectsTraversalAndSeparators(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "data")
	if err := os.MkdirAll(filepath.Join(dir, "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dir}}
	for _, cand := range []string{"..", ".", "../tasks", `..\tasks`, "tasks/sub", `tasks\sub`} {
		if got, ok := s.runnerFolder(cand); ok || got != "" {
			t.Fatalf("runnerFolder(%q) = (%q, %v), want (\"\", false)", cand, got, ok)
		}
	}
	if got, ok := s.runnerFolder("tasks"); !ok || got != "tasks" {
		t.Fatalf("runnerFolder(\"tasks\") = (%q, %v), want (\"tasks\", true)", got, ok)
	}
}

func TestIsRegularFileRejectsInvalidFSPaths(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html": {Data: []byte("ok")},
	}
	for _, bad := range []string{"../index.html", "./index.html", "/index.html", `sub\index.html`, "a/../index.html"} {
		if isRegularFile(fsys, bad) {
			t.Fatalf("isRegularFile(%q) = true, want false for invalid fs.FS path", bad)
		}
	}
	if !isRegularFile(fsys, "index.html") {
		t.Fatal("isRegularFile(\"index.html\") = false, want true")
	}
}

func TestPGListModelsRejectsSSRFTargets(t *testing.T) {
	s := &Server{}
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	badURLs := []string{
		"file:///etc/passwd",
		"ftp://example.com/v1",
		"https://user:pass@api.openai.com/v1",
		"http://evil.onion/v1",
		"http://169.254.169.254/latest/meta-data",
	}
	for _, raw := range badURLs {
		started := time.Now()
		body, _ := json.Marshal(map[string]any{
			"provider": "openai",
			"base_url": raw,
			"api_key":  "sk-test-123",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(string(body)))
		rr := httptest.NewRecorder()
		s.pgListModels(rr, req)
		if time.Since(started) > time.Second {
			t.Fatalf("pgListModels(%q) took %v; expected fast validation rejection without dialing", raw, time.Since(started))
		}
		var out map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		if rr.Code == http.StatusOK && out["ok"] == true {
			t.Fatalf("pgListModels(%q) unexpectedly reported ok=true", raw)
		}
	}
	if hit {
		t.Fatal("unexpected outbound hit")
	}
}

func TestCustomHTTPToolRejectsBadSchemeAndUserinfo(t *testing.T) {
	s := &Server{}
	for _, rawURL := range []string{
		"file:///etc/passwd",
		"ftp://example.com/resource",
		"https://user:pass@example.com/resource",
		"http:///no-host",
	} {
		execRaw, _ := json.Marshal(map[string]any{
			"method": "GET",
			"url":    rawURL,
		})
		res, err := s.runHTTPTool(t.Context(), execRaw, nil, nil)
		if err != nil {
			t.Fatalf("runHTTPTool(%q) returned err %v", rawURL, err)
		}
		if !res.IsError {
			t.Fatalf("runHTTPTool(%q) succeeded, expected error result", rawURL)
		}
	}
}

func TestAuthSetsHttpOnlyCookieAndSessionAndLogout(t *testing.T) {
	s := &Server{jwtKey: []byte("cookie-test-signing-key-32-bytes")}
	tok, err := signSessionJWT(s.jwtKey, "hash")
	if err != nil {
		t.Fatal(err)
	}

	rrCookie := httptest.NewRecorder()
	reqHTTP := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	s.setSessionCookie(rrCookie, reqHTTP, tok)
	cookies := rrCookie.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "liminwall_token" {
		t.Fatalf("expected liminwall_token cookie, got %+v", cookies)
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge <= 0 || c.Value != tok {
		t.Fatalf("unexpected session cookie attributes: %+v", c)
	}

	handler := s.Handler()
	reqValid := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	reqValid.AddCookie(&http.Cookie{Name: "liminwall_token", Value: tok})
	rrValid := httptest.NewRecorder()
	handler.ServeHTTP(rrValid, reqValid)
	if rrValid.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/session with valid cookie status = %d (%s)", rrValid.Code, rrValid.Body.String())
	}
	var validOut map[string]any
	if err := json.Unmarshal(rrValid.Body.Bytes(), &validOut); err != nil || validOut["authenticated"] != true {
		t.Fatalf("expected authenticated=true, got %s (%v)", rrValid.Body.String(), err)
	}

	reqAnon := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	rrAnon := httptest.NewRecorder()
	handler.ServeHTTP(rrAnon, reqAnon)
	if rrAnon.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/session unauthenticated status = %d", rrAnon.Code)
	}
	var anonOut map[string]any
	if err := json.Unmarshal(rrAnon.Body.Bytes(), &anonOut); err != nil || anonOut["authenticated"] != false {
		t.Fatalf("expected authenticated=false, got %s (%v)", rrAnon.Body.String(), err)
	}

	reqOut := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	rrOut := httptest.NewRecorder()
	handler.ServeHTTP(rrOut, reqOut)
	if rrOut.Code != http.StatusOK {
		t.Fatalf("POST /api/auth/logout status = %d", rrOut.Code)
	}
	outCookies := rrOut.Result().Cookies()
	if len(outCookies) != 1 || outCookies[0].Name != "liminwall_token" || !outCookies[0].HttpOnly || outCookies[0].MaxAge >= 0 {
		t.Fatalf("expected HttpOnly expired cookie on logout, got %+v", outCookies)
	}
}
