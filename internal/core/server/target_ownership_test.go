package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/ownercheck"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// ownershipFixture serves the full handler (authentication included) over an isolated database,
// with a verifier whose DNS answers the test controls and which never touches the network.
func ownershipFixture(t *testing.T, txt map[string][]string) (*Server, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	dsn := os.Getenv("LIMINWALL_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("ownership-test-only-signing-key-32-bytes")}
	s.ownerCheck = &ownercheck.Verifier{
		LookupTXT: func(_ context.Context, name string) ([]string, error) { return txt[name], nil },
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return nil, errors.New("no network in this test")
		},
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	return s, func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
}

func decodeOwnership(t *testing.T, w *httptest.ResponseRecorder) ownershipView {
	t.Helper()
	var v ownershipView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return v
}

func TestTargetOwnershipAPI(t *testing.T) {
	txt := map[string][]string{}
	_, request := ownershipFixture(t, txt)

	// Start a DNS challenge: the answer says exactly what record to publish.
	w := request("POST", "/api/target-ownership", `{"kind":"domain","value":"Example.com","method":"dns"}`)
	if w.Code != 200 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	o := decodeOwnership(t, w)
	t.Cleanup(func() { request("DELETE", "/api/target-ownership/"+strconv.FormatInt(o.ID, 10), "") })
	if o.Value != "example.com" || o.VerifiedAt != nil {
		t.Fatalf("new challenge: %+v", o)
	}
	if o.Challenge.DNSName != "_aegisloop-challenge.example.com" || o.Challenge.DNSValue != "aegisloop-verify="+o.Token {
		t.Fatalf("challenge instructions: %+v", o.Challenge)
	}

	// Checking before the record exists fails, and the failure is kept.
	w = request("POST", "/api/target-ownership/"+strconv.FormatInt(o.ID, 10)+"/verify", "")
	if w.Code != 422 {
		t.Fatalf("verify without the record: %d %s", w.Code, w.Body.String())
	}
	if got := decodeOwnership(t, w); got.VerifiedAt != nil || got.LastError == "" {
		t.Fatalf("a failed check must be recorded: %+v", got)
	}

	// With the record published, the check passes.
	txt[o.Challenge.DNSName] = []string{o.Challenge.DNSValue}
	w = request("POST", "/api/target-ownership/"+strconv.FormatInt(o.ID, 10)+"/verify", "")
	if w.Code != 200 || decodeOwnership(t, w).VerifiedAt == nil {
		t.Fatalf("verify with the record: %d %s", w.Code, w.Body.String())
	}

	w = request("GET", "/api/target-ownership", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"value":"example.com"`) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}

	// An HTTP challenge says which URL must serve the token.
	w = request("POST", "/api/target-ownership", `{"kind":"ip","value":"203.0.113.7","method":"http"}`)
	if w.Code != 200 {
		t.Fatalf("create ip: %d %s", w.Code, w.Body.String())
	}
	ip := decodeOwnership(t, w)
	t.Cleanup(func() { request("DELETE", "/api/target-ownership/"+strconv.FormatInt(ip.ID, 10), "") })
	if ip.Challenge.URL != "http://203.0.113.7/.well-known/aegisloop-verify/"+ip.Token {
		t.Fatalf("ip challenge url: %q", ip.Challenge.URL)
	}

	for _, bad := range []string{
		`{"kind":"domain","value":"localhost","method":"dns"}`,
		`{"kind":"ip","value":"203.0.113.7","method":"dns"}`,
		`{"kind":"domain","value":"","method":"dns"}`,
		`not json`,
	} {
		if w := request("POST", "/api/target-ownership", bad); w.Code != 400 {
			t.Errorf("create %s: %d, want 400", bad, w.Code)
		}
	}
	if w := request("POST", "/api/target-ownership/999999999/verify", ""); w.Code != 404 {
		t.Errorf("verify a missing challenge: %d, want 404", w.Code)
	}
}

// Ownership only matters to attack simulations, which a defense-only build does not run.
func TestTargetOwnershipAPIAbsentInDefenseOnlyBuild(t *testing.T) {
	_, request := ownershipFixture(t, nil)
	DefenseOnly = true
	t.Cleanup(func() { DefenseOnly = false })
	if w := request("GET", "/api/target-ownership", ""); w.Code != 404 {
		t.Fatalf("defense-only build: %d, want 404", w.Code)
	}
}
