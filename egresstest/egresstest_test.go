package egresstest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

// The guard's own tests dogfood it: a dial that escapes loopback fails this package too.
func TestMain(m *testing.M) { os.Exit(Run(m)) }

// fakeBase stands in for the real dialer. The guard must decide before calling it,
// so "base was not called" means no connection attempt and no DNS lookup happened.
type fakeBase struct {
	mu    sync.Mutex
	addrs []string
}

func (f *fakeBase) dial(_ context.Context, _, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs = append(f.addrs, addr)
	return nil, errors.New("fake base dialer: no real connection in this test")
}

func (f *fakeBase) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.addrs...)
}

func guardedTransport(g *guard) (*http.Transport, *fakeBase) {
	base := &fakeBase{}
	tr := &http.Transport{DialContext: base.dial}
	if g.log == nil {
		g.log = io.Discard
	}
	g.wrap(tr)
	return tr, base
}

func TestBlocksNonLoopbackIPWithoutDialing(t *testing.T) {
	g := &guard{}
	tr, base := guardedTransport(g)
	_, err := tr.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("dial to 192.0.2.1:443 = %v, want ErrBlocked", err)
	}
	if got := base.calls(); len(got) != 0 {
		t.Fatalf("base dialer was called for a blocked address: %v", got)
	}
	if got := g.blocked(); len(got) != 1 || got[0] != "192.0.2.1:443" {
		t.Fatalf("recorded violations = %v, want [192.0.2.1:443]", got)
	}
}

func TestBlocksHostnameWithoutResolving(t *testing.T) {
	g := &guard{}
	tr, base := guardedTransport(g)
	_, err := tr.DialContext(context.Background(), "tcp", "api.anthropic.com:443")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("dial to a public hostname = %v, want ErrBlocked", err)
	}
	if got := base.calls(); len(got) != 0 {
		t.Fatalf("base dialer (and so DNS) was reached for a blocked hostname: %v", got)
	}
}

func TestAllowsLoopbackDestinations(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:5432",
		"127.0.0.2:80",
		"[::1]:8080",
		"[::ffff:127.0.0.1]:80",
		"localhost:8787",
		"LocalHost.:8787",
		"db.localhost:5432",
	} {
		g := &guard{}
		tr, base := guardedTransport(g)
		_, err := tr.DialContext(context.Background(), "tcp", addr)
		if errors.Is(err, ErrBlocked) {
			t.Errorf("loopback %s was blocked", addr)
		}
		if got := base.calls(); len(got) != 1 || got[0] != addr {
			t.Errorf("loopback %s: base dialer calls = %v, want exactly that address", addr, got)
		}
		if v := g.blocked(); len(v) != 0 {
			t.Errorf("loopback %s recorded a violation: %v", addr, v)
		}
	}
}

func TestBlocksNonLoopbackLookalikes(t *testing.T) {
	for _, addr := range []string{
		"10.0.0.1:80",        // private, still leaves the host
		"169.254.169.254:80", // cloud metadata
		"0.0.0.0:80",
		"[::]:80",
		"localhost.example.com:80",
		"127.0.0.1.nip.io:80",
	} {
		g := &guard{}
		tr, base := guardedTransport(g)
		if _, err := tr.DialContext(context.Background(), "tcp", addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s = %v, want ErrBlocked", addr, err)
		}
		if got := base.calls(); len(got) != 0 {
			t.Errorf("%s reached the base dialer: %v", addr, got)
		}
	}
}

// A loopback proxy (for example a developer's local HTTPS_PROXY) would otherwise
// carry the request out while the dial itself only ever sees 127.0.0.1.
func TestProxyCheckBlocksNonLoopbackTargetBeforeProxy(t *testing.T) {
	g := &guard{log: io.Discard}
	base := &fakeBase{}
	proxyAsked := false
	tr := &http.Transport{
		DialContext: base.dial,
		Proxy: func(*http.Request) (*url.URL, error) {
			proxyAsked = true
			return url.Parse("http://127.0.0.1:3128")
		},
	}
	g.wrap(tr)
	_, err := (&http.Client{Transport: tr}).Get("http://example.com/")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("request to example.com through a loopback proxy = %v, want ErrBlocked", err)
	}
	if proxyAsked {
		t.Fatal("the original proxy function ran for a blocked target")
	}
	if got := base.calls(); len(got) != 0 {
		t.Fatalf("base dialer was called: %v", got)
	}
}

func TestProbeHostIsBlockedButNotRecorded(t *testing.T) {
	g := &guard{}
	tr, base := guardedTransport(g)
	if _, err := tr.DialContext(context.Background(), "tcp", ProbeHost+":80"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("probe dial = %v, want ErrBlocked", err)
	}
	if got := base.calls(); len(got) != 0 {
		t.Fatalf("probe reached the base dialer: %v", got)
	}
	if v := g.blocked(); len(v) != 0 {
		t.Fatalf("probe was recorded as a violation: %v", v)
	}
}

type fakeM func() int

func (f fakeM) Run() int { return f() }

// The rule this package exists for: a test that dials outside loopback fails the
// package even when the code under test swallows the dial error and the test passes.
func TestRunFailsPackageWhenADialWasBlocked(t *testing.T) {
	var report bytes.Buffer
	g := &guard{log: &report}
	tr, _ := guardedTransport(g)
	var stderr bytes.Buffer
	code := run(g, fakeM(func() int {
		_, _ = (&http.Client{Transport: tr}).Get("http://192.0.2.1/v1/messages") // error ignored on purpose
		return 0
	}), &stderr)
	if code == 0 {
		t.Fatal("run returned 0 although a test dialed 192.0.2.1")
	}
	if !strings.Contains(stderr.String(), "192.0.2.1:80") {
		t.Fatalf("summary does not name the blocked address:\n%s", stderr.String())
	}
	// The immediate report points at the code that dialed, not at the guard.
	if !strings.Contains(report.String(), "TestRunFailsPackageWhenADialWasBlocked") {
		t.Fatalf("blocked-connection report does not show the caller's stack:\n%s", report.String())
	}
}

func TestRunKeepsResultWhenNothingWasBlocked(t *testing.T) {
	for _, want := range []int{0, 3} {
		g := &guard{}
		var stderr bytes.Buffer
		if got := run(g, fakeM(func() int { return want }), &stderr); got != want {
			t.Errorf("run = %d, want %d", got, want)
		}
		if stderr.Len() != 0 {
			t.Errorf("unexpected stderr: %s", stderr.String())
		}
	}
}

// TestMain above installed the guard on http.DefaultTransport: loopback fakes still work
// and the probe proves the guard is in place.
func TestInstallGuardsDefaultClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback httptest server unreachable under the guard: %v", err)
	}
	resp.Body.Close()
	RequireGuarded(t, nil)
}
