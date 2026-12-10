package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testSandbox(t *testing.T) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR("172.31.255.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// RFC 0004: a command in the runner has no business with the API, whatever the path.
func TestSandboxGuardRefusesTheSandbox(t *testing.T) {
	h := SandboxGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), testSandbox(t))
	for _, c := range []struct {
		from, path string
		want       int
	}{
		{"172.31.255.3:40000", "/api/health", http.StatusForbidden},
		{"172.31.255.3:40000", "/", http.StatusForbidden},
		{"not-an-address", "/api/health", http.StatusForbidden},
		{"127.0.0.1:40000", "/api/health", 204},
		{"172.31.254.3:40000", "/api/health", 204},
	} {
		req := httptest.NewRequest("GET", c.path, nil)
		req.RemoteAddr = c.from
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s %s: status %d, want %d", c.from, c.path, rec.Code, c.want)
		}
	}
	// Without a sandbox the guard is not there at all.
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.RemoteAddr = "172.31.255.3:40000"
	rec := httptest.NewRecorder()
	SandboxGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), nil).ServeHTTP(rec, req)
	if rec.Code != 204 {
		t.Errorf("no sandbox configured: status %d, want 204", rec.Code)
	}
}

// RFC 0004: with a sandbox, traffic is judged only while it is recorded, so recording cannot be
// switched off — and counts as on whatever the stored setting says.
func TestRecordingStaysOnWithSandbox(t *testing.T) {
	SandboxNet = testSandbox(t)
	defer func() { SandboxNet = nil }()
	m := &Manager{}
	if !m.TrafficEnabled() {
		t.Error("recording is off although a sandbox is configured")
	}
	if err := m.SetTrafficEnabled(false); err == nil {
		t.Error("switching recording off succeeded although a sandbox is configured")
	}
}
