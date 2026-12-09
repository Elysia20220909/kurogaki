package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// fakeProxy answers every request itself and records what reached it, so a test can tell
// which proxy an HTTP tool call went through and with what credential.
type fakeProxy struct {
	*httptest.Server
	hits  int
	auth  string
	toURL string
}

func newFakeProxy(t *testing.T) *fakeProxy {
	t.Helper()
	p := &fakeProxy{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits++
		p.auth = r.Header.Get("Proxy-Authorization")
		p.toURL = r.URL.String() // a proxied plain-HTTP request carries the absolute target URL
		_, _ = w.Write([]byte("via proxy"))
	}))
	t.Cleanup(p.Close)
	return p
}

func basicUser(t *testing.T, header string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		t.Fatalf("Proxy-Authorization %q: %v", header, err)
	}
	user, _, _ := strings.Cut(string(raw), ":")
	return user
}

// recordingSession is the Bash env a task agent gets while traffic capture is on: the recording
// proxy carrying the task's credential, plus the recording CA.
func recordingSession(proxyURL string) *actool.ToolContext {
	withCred := strings.Replace(proxyURL, "http://", "http://task-7:secret@", 1)
	return &actool.ToolContext{Env: proxyEnvForTest(withCred, "/nonexistent/ca.pem")}
}

func proxyEnvForTest(proxy, ca string) []string {
	return []string{"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy, "SSL_CERT_FILE=" + ca}
}

func runHTTPToolForTest(t *testing.T, s *Server, spec map[string]any, tc *actool.ToolContext) {
	t.Helper()
	execRaw, _ := json.Marshal(spec)
	res, err := s.runHTTPTool(context.Background(), execRaw, map[string]any{}, tc)
	if err != nil || res.IsError {
		t.Fatalf("runHTTPTool: err=%v result=%+v", err, res)
	}
}

// While recording, an HTTP tool call goes through the session's recording proxy with the task's
// credential, so the proxy can hold it to the task's allow rules (RFC 0002 stage 2).
func TestHTTPToolUsesTaskRecordingProxy(t *testing.T) {
	rec := newFakeProxy(t)
	runHTTPToolForTest(t, &Server{}, map[string]any{"url": "http://target.invalid/x"}, recordingSession(rec.URL))
	if rec.hits != 1 {
		t.Fatalf("recording proxy hits = %d, want 1 (the call bypassed the task's proxy)", rec.hits)
	}
	if got := basicUser(t, rec.auth); got != "task-7" {
		t.Fatalf("proxy credential user = %q, want task-7", got)
	}
	if rec.toURL != "http://target.invalid/x" {
		t.Fatalf("proxied URL = %q", rec.toURL)
	}
}

// The tool's own proxy setting must not route around the recording proxy while recording.
func TestHTTPToolOwnProxyCannotBypassRecording(t *testing.T) {
	rec, other := newFakeProxy(t), newFakeProxy(t)
	spec := map[string]any{"url": "http://target.invalid/x", "proxy": other.URL}
	runHTTPToolForTest(t, &Server{}, spec, recordingSession(rec.URL))
	if rec.hits != 1 || other.hits != 0 {
		t.Fatalf("recording proxy hits = %d, tool's own proxy hits = %d; want 1 and 0", rec.hits, other.hits)
	}
}

// use_recording_proxy outside a session (the test button) uses the manager's proxy address as is:
// ProxyAddr already includes the scheme.
func TestHTTPToolUseRecordingProxyAddress(t *testing.T) {
	p := newFakeProxy(t)
	s := &Server{m: &Manager{globalProxy: p.URL}}
	runHTTPToolForTest(t, s, map[string]any{"url": "http://target.invalid/x", "use_recording_proxy": true}, nil)
	if p.hits != 1 {
		t.Fatalf("proxy hits = %d, want 1", p.hits)
	}
}

// With no recording proxy in the session (capture off), the tool's own proxy setting is kept.
func TestHTTPToolKeepsOwnProxyWhenNotRecording(t *testing.T) {
	own := newFakeProxy(t)
	spec := map[string]any{"url": "http://target.invalid/x", "proxy": own.URL}
	runHTTPToolForTest(t, &Server{}, spec, &actool.ToolContext{})
	if own.hits != 1 {
		t.Fatalf("tool's own proxy hits = %d, want 1", own.hits)
	}
}
