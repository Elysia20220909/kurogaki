// Package egresstest keeps Go tests from reaching the network outside the
// machine. Tests talk to loopback fakes (httptest, a local PostgreSQL); a dial
// anywhere else is a bug, like the real Anthropic API calls fixed in PR #97.
//
// A package opts in from its TestMain:
//
//	func TestMain(m *testing.M) { os.Exit(egresstest.Run(m)) }
//
// Run guards http.DefaultTransport, so every client that uses it, or a Clone
// made after TestMain starts, can dial loopback only. A blocked dial returns
// ErrBlocked to the caller, is printed to stderr with a stack, and fails the
// package after the tests finish, even when the code under test swallowed the
// error and every test passed. The stack shows the caller when the request
// host is checked in Proxy; a transport whose Proxy was replaced is checked
// only at the dial, which net/http runs on its own goroutine.
//
// Transports built from scratch (&http.Transport{...}), clones taken before
// TestMain (package-level vars), clones that replace DialContext, and raw
// net.Dial calls are not covered unless the package passes the transport to
// Guard. A proxy that the code under test sets on its own transport is dialed
// like any host, so a loopback proxy (a test fake) is trusted with whatever it
// forwards.
package egresstest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// ErrBlocked is returned for a connection the guard refused.
var ErrBlocked = errors.New("egresstest: outbound connection blocked (tests may only connect to loopback)")

// ProbeHost is refused like any other outside host but is not recorded as a
// violation, so RequireGuarded can check the guard without failing the package.
// The .invalid TLD never resolves (RFC 6761), so it can never be a real target.
const ProbeHost = "egress-guard-probe.invalid"

// guard decides on the address alone, before the base dialer runs, so a
// refused host is never resolved through DNS either.
type guard struct {
	log        io.Writer // where each blocked connection is reported; nil means os.Stderr
	mu         sync.Mutex
	violations []string
}

var (
	defaultGuard guard
	installOnce  sync.Once
)

// Install guards http.DefaultTransport. It is safe to call more than once.
func Install() {
	installOnce.Do(func() {
		tr, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			panic(fmt.Sprintf("egresstest: http.DefaultTransport is %T, not *http.Transport", http.DefaultTransport))
		}
		defaultGuard.wrap(tr)
	})
}

// Guard adds the same check to a transport the package built for itself, such
// as a package-level client that cloned http.DefaultTransport at init. Call it
// from TestMain before Run; connections it blocks fail the package too.
func Guard(tr *http.Transport) { defaultGuard.wrap(tr) }

// Run installs the guard, runs the tests and returns their exit code, or 1 if
// any outbound connection was blocked while they ran.
func Run(m interface{ Run() int }) int {
	Install()
	return run(&defaultGuard, m, os.Stderr)
}

func run(g *guard, m interface{ Run() int }, stderr io.Writer) int {
	code := m.Run()
	blocked := g.blocked()
	if len(blocked) == 0 {
		return code
	}
	fmt.Fprintf(stderr, "egresstest: FAIL: %d outbound connection(s) were blocked: %s\n", len(blocked), strings.Join(blocked, ", "))
	fmt.Fprintln(stderr, "egresstest: tests may only connect to loopback; replace the real host with an httptest server")
	if code == 0 {
		code = 1
	}
	return code
}

// RequireGuarded fails t unless c (http.DefaultClient when nil) refuses to
// leave loopback. A package calls it to prove its TestMain installed the guard.
func RequireGuarded(t testing.TB, c *http.Client) {
	t.Helper()
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Get("http://" + ProbeHost + "/")
	if err == nil {
		resp.Body.Close()
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("egress guard not installed: a request to %s returned %v, want ErrBlocked", ProbeHost, err)
	}
}

func (g *guard) wrap(tr *http.Transport) {
	base := tr.DialContext
	if base == nil {
		base = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		if err := g.check(host, addr); err != nil {
			return nil, err
		}
		return base(ctx, network, addr)
	}

	// The dial only sees the proxy when one is configured, so a loopback proxy
	// would carry the request out unnoticed. Check the request's own host first.
	proxy := tr.Proxy
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if err := g.check(req.URL.Hostname(), requestAddr(req.URL)); err != nil {
			return nil, err
		}
		if proxy == nil {
			return nil, nil
		}
		return proxy(req)
	}
}

func (g *guard) check(host, target string) error {
	if isLoopback(host) {
		return nil
	}
	err := fmt.Errorf("%w: %s", ErrBlocked, target)
	if strings.EqualFold(host, ProbeHost) {
		return err
	}
	g.mu.Lock()
	g.violations = append(g.violations, target)
	g.mu.Unlock()
	log := g.log
	if log == nil {
		log = os.Stderr
	}
	fmt.Fprintf(log, "egresstest: blocked outbound connection to %s\n%s", target, callers())
	return err
}

// requestAddr is the host:port a request goes to, as the dial would see it.
func requestAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func (g *guard) blocked() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.violations...)
}

// isLoopback accepts loopback IP literals and the localhost names (RFC 6761).
// Any other name is refused without being resolved.
func isLoopback(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.Unmap().IsLoopback()
}

// callers formats the stack of the code that tried to connect, skipping the
// guard's own and net/... frames so the first line points at the caller.
func callers() string {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	var b strings.Builder
	for n := 0; n < 12; {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "net/") && !strings.Contains(f.Function, "egresstest.(*guard)") {
			fmt.Fprintf(&b, "\t%s\n\t\t%s:%d\n", f.Function, f.File, f.Line)
			n++
		}
		if !more {
			break
		}
	}
	return b.String()
}
