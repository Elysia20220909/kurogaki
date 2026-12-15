package server

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// testSetupToken is generated per run, so the tests carry no credential-shaped literals.
var testSetupToken = rand.Text()

// An uninitialized instance is claimed only with the setup token, so whoever reaches the port
// first cannot set the admin password.
func TestSetupTokenGatesInit(t *testing.T) {
	s, handler, _ := newAuthTestServer(t)
	s.setupToken = testSetupToken
	init := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(body)))
		return w
	}
	initialized := func() bool {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/status", nil))
		var out struct{ Initialized bool }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("status: %d", w.Code)
		}
		return out.Initialized
	}

	// Generated per run, so the test carries no credential-shaped literals.
	guess, first, second := rand.Text(), rand.Text(), rand.Text()
	for name, body := range map[string]string{
		"no token":    `{"password":"` + guess + `"}`,
		"wrong token": `{"password":"` + guess + `","setup_token":"` + rand.Text() + `"}`,
		"empty token": `{"password":"` + guess + `","setup_token":""}`,
	} {
		if w := init(body); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "token\"") {
			t.Errorf("%s: got %d, want 403 without a session", name, w.Code)
		}
	}
	if initialized() {
		t.Fatal("a refused init still set the password")
	}

	w := init(`{"password":"` + first + `","setup_token":"` + testSetupToken + `"}`)
	var out struct{ Token string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Token == "" {
		t.Fatalf("init with the setup token: got %d, want 200 with a session", w.Code)
	}
	if w := init(`{"password":"` + second + `","setup_token":"` + testSetupToken + `"}`); w.Code != http.StatusForbidden {
		t.Errorf("init after setup: got %d, want 403", w.Code)
	}
}

// A server that has no setup token (it could not make one) refuses init rather than allow it.
func TestInitWithoutSetupTokenConfiguredRefuses(t *testing.T) {
	_, handler, _ := newAuthTestServer(t) // setupToken left empty
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"`+rand.Text()+`","setup_token":""}`)))
	if w.Code != http.StatusForbidden {
		t.Errorf("got %d, want 403", w.Code)
	}
}

func TestNewSetupToken(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "LIMINWALL_SETUP_TOKEN" {
				return v
			}
			return ""
		}
	}
	chosen := rand.Text()
	got, fromEnv, err := newSetupToken(env("  " + chosen + "  "))
	if err != nil || got != chosen || !fromEnv {
		t.Errorf("from env: %q %v %v", got, fromEnv, err)
	}
	if _, _, err := newSetupToken(env("short")); err == nil {
		t.Error("a short LIMINWALL_SETUP_TOKEN was accepted")
	}
	a, fromEnv, err := newSetupToken(env(""))
	b, _, _ := newSetupToken(env(""))
	if err != nil || fromEnv || len(a) < setupTokenMinLen || a == b {
		t.Errorf("random tokens: %d chars, fromEnv=%v, distinct=%v, err=%v", len(a), fromEnv, a != b, err)
	}
}

func TestLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8787": true,
		"localhost:8787": true,
		"[::1]:8787":     true,
		":8787":          false,
		"0.0.0.0:8787":   false,
		"[::]:8787":      false,
		"10.0.0.5:8787":  false,
		"bad":            false,
	} {
		if got := loopbackListen(addr); got != want {
			t.Errorf("loopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

// DNS rebinding: a page whose name now points at the server sends same-origin requests carrying
// its own Host, so the API answers only to Hosts that cannot be rebound or that were configured.
func TestHostGuard(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	guard := HostGuard(next, ParseAllowedHosts(" Liminwall.example.com. , proxy.example.net:443 ,"))
	for _, c := range []struct {
		host, path string
		want       int
	}{
		{"localhost:8787", "/api/tasks", 200},
		{"127.0.0.1:8787", "/api/tasks", 200},
		{"[::1]:8787", "/api/tasks", 200},
		{"192.168.1.5:8787", "/api/tasks", 200}, // an address cannot be rebound
		{"app.localhost:8787", "/api/tasks", 200},
		{"liminwall.example.com", "/api/tasks", 200}, // configured, matched without case or trailing dot
		{"Proxy.Example.Net", "/api/auth/login", 200},
		{"attacker.example:8787", "/api/auth/login", 403},
		{"attacker.example:8787", "/api/auth/init", 403},
		{"localhost.attacker.example", "/api/tasks", 403},
		{"", "/api/tasks", 403},
		{"attacker.example:8787", "/", 200}, // the static UI holds no data
	} {
		r := httptest.NewRequest("GET", c.path, nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("Host %q %s: got %d, want %d", c.host, c.path, w.Code, c.want)
		}
	}
}
