//go:build localpagecheck

package traffic

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

const (
	localPageHost      = "liminwall-local-page.invalid"
	localPageAuthority = localPageHost + ":18080"
	localPageURL       = "http://" + localPageAuthority + "/index.html"
)

func localPageRequest(r *http.Request, runner netip.Addr) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && peer.Addr().Unmap() == runner && r.Method == http.MethodGet &&
		r.Host == localPageAuthority && r.URL.String() == localPageURL
}

// Observe the first status actually sent by the product's authorizer.
type challengeWriter struct {
	http.ResponseWriter
	status int
	realm  string
}

func (w *challengeWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status, w.realm = status, w.Header().Get("Proxy-Authenticate")
	}
	w.ResponseWriter.WriteHeader(status)
}

// scripts/verify-local-page.py runs just this fixture in a disposable container.
// Its origin is loopback-only. Only the fixture's hosts file maps localPageHost.
func TestLocalPageProxyFixture(t *testing.T) {
	runner, err := netip.ParseAddr(os.Getenv("LIMINWALL_VERIFY_RUNNER_IP"))
	if err != nil || !runner.Is4() || !runner.IsPrivate() {
		t.Fatal("run this fixture with scripts/verify-local-page.py")
	}
	var challenges, admitted, hits, outside atomic.Int32
	var invalid atomic.Bool
	marker := rand.Text()
	origin := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.Host != localPageAuthority || r.RequestURI != "/index.html" ||
				r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "" ||
				challenges.Load() != 1 || admitted.Load() != 1 {
				invalid.Store(true)
				http.Error(w, "unexpected origin request", http.StatusForbidden)
				return
			}
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			fmt.Fprintf(w, `<!doctype html><link rel="icon" href="data:,"><h1 data-run="%s">liminwall-check-target-ok</h1>`, marker)
		}),
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go origin.Serve(ln)

	tr, err := Open(t.TempDir(), ":18788")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	tr.SetSandboxNet(&net.IPNet{IP: net.IP(runner.AsSlice()), Mask: net.CIDRMask(32, 32)})
	// The page is served on loopback by design. This fixture checks the 407 handshake with a real
	// browser, not the address check (TestRecordingProxyRefusesLoopbackEvenWhenAllowed covers it).
	savedOwnSide := ownSide
	ownSide = func(*net.IPNet, net.IP) error { return nil }
	defer func() { ownSide = savedOwnSide }()
	const fixtureTask = 1
	tr.SetConnectGate(func(id int64, host string) error {
		if id == fixtureTask && host == localPageHost {
			return nil
		}
		return errors.New("outside local page")
	})
	tr.proxy.SetAuthProxy(func(w http.ResponseWriter, r *http.Request) (bool, error) {
		if !localPageRequest(r, runner) {
			outside.Add(1)
			http.Error(w, "outside local page", http.StatusForbidden)
			return false, errors.New("outside local page")
		}
		observed := &challengeWriter{ResponseWriter: w}
		allowed, err := tr.authorize(observed, r)
		if allowed {
			if challenges.Load() != 1 || hits.Load() != 0 {
				invalid.Store(true)
			}
			admitted.Add(1)
		} else if observed.status == http.StatusProxyAuthRequired && observed.realm == `Basic realm="liminwall"` && hits.Load() == 0 {
			challenges.Add(1)
		} else {
			invalid.Store(true)
		}
		return allowed, err
	})
	stopped := make(chan error, 1)
	go func() { stopped <- tr.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:18788", 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not start")
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Atomic handoff on a private tmpfs. No credential goes to the container log.
	credential, err := url.Parse(tr.TaskProxyAddr(fixtureTask))
	if err != nil || credential.User == nil {
		t.Fatal("could not create fixture credential")
	}
	password, _ := credential.User.Password()
	config, err := json.Marshal(map[string]string{
		"username": credential.User.Username(), "password": password, "marker": marker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/tmp/session.tmp", config, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename("/tmp/session.tmp", "/tmp/session.json"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(65 * time.Second)
	for {
		if _, err := os.Stat("/tmp/browser-done"); err == nil {
			break
		}
		select {
		case err := <-stopped:
			t.Fatalf("proxy stopped early: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("browser did not finish")
		}
	}
	if invalid.Load() || challenges.Load() != 1 || admitted.Load() != 1 || hits.Load() != 1 || outside.Load() != 0 {
		t.Fatalf("invalid=%v challenges=%d admitted=%d origin_hits=%d outside=%d", invalid.Load(), challenges.Load(), admitted.Load(), hits.Load(), outside.Load())
	}
	rows, err := tr.Search("", 0, 2)
	if err != nil || len(rows) != 1 || rows[0].URL != localPageURL || rows[0].Method != "GET" || rows[0].Status != 200 {
		t.Fatal("expected one recorded 200 for the fixed URL")
	}
	fmt.Printf("runner=%s challenge=407 realm=liminwall origin_before_auth=0 admitted=1 origin_after_auth=1 outside=0 captured=200 capture_id=%s\n", runner, rows[0].ID)
}
