package traffic

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// RFC 0004: with a runner, the recording proxy dials for a task's requests from the server, which
// is also on the control network. Like the SOCKS5 gate, it must not dial the server's own side
// (loopback, the runner's network, the networks the server's interfaces are on), whatever the
// allow rules say, and it must dial exactly the address it checked.

// ownSideProxy is a running recording proxy in the runner setup. Task 7 may reach the hosts in
// allowed. Requests come from 127.0.0.1, which is not the runner's network: what decides whether
// the address is checked is the task credential, as for SOCKS5.
type ownSideProxy struct {
	tr     *Traffic
	addr   string // the proxy's host:port
	tagged string // the proxy URL with task 7's credential
}

func newOwnSideProxy(t *testing.T, allowed ...string) *ownSideProxy {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		tr, err := Open(t.TempDir(), addr)
		if err != nil {
			t.Fatal(err)
		}
		tr.SetConnectGate(func(taskID int64, host string) error {
			for _, a := range allowed {
				if taskID == 7 && host == a {
					return nil
				}
			}
			return errors.New("outside the allow rules")
		})
		_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
		tr.SetSandboxNet(sandbox)
		startErr := make(chan error, 1)
		go func() { startErr <- tr.Start() }()
		started := false
		for i := 0; i < 250; i++ {
			select {
			case err := <-startErr:
				lastErr = err
				i = 250 // retry with a fresh ephemeral port
			default:
				c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
				if err == nil {
					c.Close()
					started = true
					i = 250
				} else {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}
		if started {
			t.Cleanup(func() { tr.Close() })
			return &ownSideProxy{tr: tr, addr: addr, tagged: tr.TaskProxyAddr(7)}
		}
		tr.Close()
	}
	t.Fatalf("proxy did not start after retries: %v", lastErr)
	return nil
}

// client goes through the proxy at proxyURL. One client keeps its connection to the proxy alive
// between requests.
func proxyClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the proxy re-signs with its own CA
	}}
}

// getVia returns the status of a GET through c, or 0 when the request failed (a refused CONNECT).
func getVia(c *http.Client, target string) int {
	res, err := c.Get(target)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// connectTo sends CONNECT hostport to the proxy with task 7's credential and returns the
// connection and the proxy's status.
func (p *ownSideProxy) connectTo(t *testing.T, hostport string) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	u, _ := url.Parse(p.tagged)
	pw, _ := u.User.Password()
	c, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(15 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", hostport, hostport, auth)
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return c, br, 0
	}
	if res.StatusCode != http.StatusOK {
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
	return c, br, res.StatusCode
}

// countingServer is an HTTP target that counts the requests it serves.
type countingServer struct {
	*httptest.Server
	hits atomic.Int32
}

// newCountingServer serves on ln (127.0.0.1 when ln is nil), over TLS when secure.
func newCountingServer(t *testing.T, ln net.Listener, secure bool, h http.HandlerFunc) *countingServer {
	t.Helper()
	s := &countingServer{}
	if h == nil {
		h = func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "target") }
	}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		h(w, r)
	}))
	if ln != nil {
		s.Listener.Close()
		s.Listener = ln
	}
	if secure {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// hostIPv4 is a bindable non-loopback IPv4 address of this machine: an address on one of the
// networks the server's interfaces are on. Prefer UP interfaces and probe net.Listen so a down or
// virtual interface on CI/multi-homed hosts never makes tests flake. Tests that need one skip without it.
func hostIPv4(t *testing.T) net.IP {
	t.Helper()
	var candidates []net.IP
	if ifaces, err := net.Interfaces(); err == nil {
		for _, upOnly := range []bool{true, false} {
			for _, iface := range ifaces {
				isUp := iface.Flags&net.FlagUp != 0
				if isUp != upOnly {
					continue
				}
				addrs, err := iface.Addrs()
				if err != nil {
					continue
				}
				for _, a := range addrs {
					if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
						candidates = append(candidates, n.IP.To4())
					}
				}
			}
		}
	} else {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
				candidates = append(candidates, n.IP.To4())
			}
		}
	}
	for _, ip := range candidates {
		if ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0")); err == nil {
			_ = ln.Close()
			return ip
		}
	}
	t.Skip("this machine has no bindable non-loopback IPv4 address to listen on")
	return nil
}

// listenOn listens on ip, on a free port.
func listenOn(t *testing.T, ip net.IP) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// serverNetworksWithout stands in for the server's networks with ranges that hold neither ip nor
// loopback, so ip counts as outside the server's side.
func serverNetworksWithout(t *testing.T, ip net.IP) {
	t.Helper()
	_, control, _ := net.ParseCIDR("198.18.0.0/16") // benchmarking range: not this machine's
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	if control.Contains(ip) || sandbox.Contains(ip) {
		t.Skipf("%s falls in the stand-in ranges", ip)
	}
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return []*net.IPNet{control, sandbox}, nil })
}

// stubLookup stands in for DNS: each name resolves to the given address. It counts the lookups.
func stubLookup(t *testing.T, names map[string]string) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	saved := lookupIP
	lookupIP = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		n.Add(1)
		if a, ok := names[host]; ok {
			return []net.IPAddr{{IP: net.ParseIP(a)}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	t.Cleanup(func() { lookupIP = saved })
	return &n
}

func portOf(t *testing.T, hostport string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A service on a network the server is on (as postgres is on the control network) is not reached
// over HTTP, although the task's rules allow its address.
func TestRecordingProxyRefusesTheServersNetworksOverHTTP(t *testing.T) {
	ip := hostIPv4(t)
	svc := newCountingServer(t, listenOn(t, ip), false, nil)
	p := newOwnSideProxy(t, ip.String())
	if got := getVia(proxyClient(t, p.tagged), svc.URL); got != http.StatusForbidden {
		t.Errorf("GET %s (the server's own network): status %d, want 403", svc.URL, got)
	}
	if svc.hits.Load() != 0 {
		t.Error("the service on the server's own network was reached")
	}
}

// The same for a CONNECT tunnel: it is refused before it is opened.
func TestRecordingProxyRefusesTheServersNetworksOverCONNECT(t *testing.T) {
	ip := hostIPv4(t)
	svc := newCountingServer(t, listenOn(t, ip), true, nil)
	p := newOwnSideProxy(t, ip.String())
	hostport := strings.TrimPrefix(svc.URL, "https://")
	if _, _, got := p.connectTo(t, hostport); got != http.StatusForbidden {
		t.Errorf("CONNECT %s (the server's own network): status %d, want 403", hostport, got)
	}
	if got := getVia(proxyClient(t, p.tagged), svc.URL); got != 0 {
		t.Errorf("GET %s through a tunnel: status %d, want the tunnel refused", svc.URL, got)
	}
	if svc.hits.Load() != 0 {
		t.Error("the service on the server's own network was reached through a tunnel")
	}
}

// The server's loopback services see the proxy as a local caller. They are not a target, by
// address or by a name that resolves there, over HTTP or CONNECT.
func TestRecordingProxyRefusesLoopbackEvenWhenAllowed(t *testing.T) {
	plain := newCountingServer(t, nil, false, nil)
	secure := newCountingServer(t, nil, true, nil)
	serverNetworksWithout(t, net.ParseIP("127.0.0.1"))
	p := newOwnSideProxy(t, "127.0.0.1", "localhost")
	c := proxyClient(t, p.tagged)
	for _, target := range []string{
		plain.URL,
		strings.Replace(plain.URL, "127.0.0.1", "localhost", 1),
	} {
		if got := getVia(c, target); got != http.StatusForbidden {
			t.Errorf("GET %s (loopback): status %d, want 403", target, got)
		}
	}
	for _, hostport := range []string{
		strings.TrimPrefix(secure.URL, "https://"),
		"localhost:" + portOf(t, secure.Listener.Addr().String()),
	} {
		if _, _, got := p.connectTo(t, hostport); got != http.StatusForbidden {
			t.Errorf("CONNECT %s (loopback): status %d, want 403", hostport, got)
		}
	}
	if plain.hits.Load()+secure.hits.Load() != 0 {
		t.Error("a service on the server's loopback was reached")
	}
}

// The check does not shut the proxy: an allowed address outside the server's side is still
// reached, over HTTP and HTTPS.
func TestRecordingProxyStillReachesAllowedAddressesOutsideTheServersNetworks(t *testing.T) {
	ip := hostIPv4(t)
	plain := newCountingServer(t, listenOn(t, ip), false, nil)
	secure := newCountingServer(t, listenOn(t, ip), true, nil)
	serverNetworksWithout(t, ip)
	p := newOwnSideProxy(t, ip.String())
	c := proxyClient(t, p.tagged)
	for _, target := range []string{plain.URL, secure.URL} {
		if got := getVia(c, target); got != http.StatusOK {
			t.Errorf("GET %s (allowed, outside the server's networks): status %d, want 200", target, got)
		}
	}
	if plain.hits.Load() != 1 || secure.hits.Load() != 1 {
		t.Errorf("hits: plain %d, secure %d; want 1 each", plain.hits.Load(), secure.hits.Load())
	}
}

// A name is resolved once, and the proxy dials the address it checked: it does not resolve the
// name again (a name that changes its answer after the check is not followed). Here only the
// stand-in DNS knows the name, so a second lookup by the proxy's own dialer would fail.
func TestRecordingProxyDialsTheAddressItChecked(t *testing.T) {
	ip := hostIPv4(t)
	plain := newCountingServer(t, listenOn(t, ip), false, nil)
	secure := newCountingServer(t, listenOn(t, ip), true, nil)
	serverNetworksWithout(t, ip)
	const name = "app.liminwall-test.invalid"
	lookups := stubLookup(t, map[string]string{name: ip.String()})
	p := newOwnSideProxy(t, name)
	c := proxyClient(t, p.tagged)
	for _, target := range []string{
		"http://" + net.JoinHostPort(name, portOf(t, plain.Listener.Addr().String())) + "/",
		"https://" + net.JoinHostPort(name, portOf(t, secure.Listener.Addr().String())) + "/",
	} {
		if got := getVia(c, target); got != http.StatusOK {
			t.Errorf("GET %s (resolves to an allowed outside address): status %d, want 200", target, got)
		}
	}
	if plain.hits.Load() != 1 || secure.hits.Load() != 1 {
		t.Errorf("hits: plain %d, secure %d; want 1 each", plain.hits.Load(), secure.hits.Load())
	}
	if n := lookups.Load(); n != 2 {
		t.Errorf("%d lookups for 2 requests, want one each", n)
	}
}

// An allowed name that resolves to an address on the server's network is refused: what is
// judged is the address that would be dialed, not the name.
func TestRecordingProxyRefusesANameThatResolvesToTheServersNetwork(t *testing.T) {
	ip := hostIPv4(t)
	plain := newCountingServer(t, listenOn(t, ip), false, nil)
	secure := newCountingServer(t, listenOn(t, ip), true, nil)
	const name = "db.liminwall-test.invalid"
	stubLookup(t, map[string]string{name: ip.String()})
	p := newOwnSideProxy(t, name)
	target := "http://" + net.JoinHostPort(name, portOf(t, plain.Listener.Addr().String())) + "/"
	if got := getVia(proxyClient(t, p.tagged), target); got != http.StatusForbidden {
		t.Errorf("GET %s (resolves to the server's network): status %d, want 403", target, got)
	}
	hostport := net.JoinHostPort(name, portOf(t, secure.Listener.Addr().String()))
	if _, _, got := p.connectTo(t, hostport); got != http.StatusForbidden {
		t.Errorf("CONNECT %s (resolves to the server's network): status %d, want 403", hostport, got)
	}
	if plain.hits.Load()+secure.hits.Load() != 0 {
		t.Error("the service on the server's own network was reached by name")
	}
}

// When the server cannot tell which networks it is on, or its interfaces show none, the proxy
// dials nothing for a task.
func TestRecordingProxyRefusesWhenTheServersNetworksAreUnknown(t *testing.T) {
	for _, c := range []struct {
		name string
		nets func() ([]*net.IPNet, error)
	}{
		{"interfaces unreadable", func() ([]*net.IPNet, error) { return nil, errors.New("no interfaces") }},
		{"no network found", func() ([]*net.IPNet, error) { return nil, nil }},
	} {
		stubServerNetworks(t, c.nets)
		tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
		tr.SetConnectGate(func(int64, string) error { return nil }) // a gate that allows everything
		_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
		tr.SetSandboxNet(sandbox)
		tagged, _ := url.Parse(tr.TaskProxyAddr(3))
		pw, _ := tagged.User.Password()
		for _, r := range []struct{ method, target string }{
			{"GET", "http://198.18.0.5/"},
			{"CONNECT", "198.18.0.5:443"},
		} {
			req := httptest.NewRequest(r.method, r.target, nil)
			req.RemoteAddr = "172.31.255.3:40000"
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(tagged.User.Username()+":"+pw)))
			rec := httptest.NewRecorder()
			if ok, _ := tr.authorize(rec, req); ok || rec.Code != http.StatusForbidden {
				t.Errorf("%s, %s %s: authorize = %v (status %d), want a 403 refusal", c.name, r.method, r.target, ok, rec.Code)
			}
		}
	}
}

// The proxy does not follow redirects itself; the client sends the next request through it, and
// that request is checked like any other. An allowed site cannot redirect a task to loopback.
func TestRecordingProxyRefusesARedirectToTheServersOwnSide(t *testing.T) {
	ip := hostIPv4(t)
	inside := newCountingServer(t, nil, false, nil)
	outside := newCountingServer(t, listenOn(t, ip), false, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inside.URL+"/admin", http.StatusFound)
	})
	serverNetworksWithout(t, ip)
	p := newOwnSideProxy(t, ip.String(), "127.0.0.1")
	if got := getVia(proxyClient(t, p.tagged), outside.URL); got != http.StatusForbidden {
		t.Errorf("redirect from %s to loopback: final status %d, want 403", outside.URL, got)
	}
	if outside.hits.Load() != 1 {
		t.Errorf("the allowed site was reached %d times, want 1", outside.hits.Load())
	}
	if inside.hits.Load() != 0 {
		t.Error("the redirect reached the server's loopback")
	}
}

// A client keeps one connection to the proxy for plain HTTP requests to different hosts. Each
// request is checked on its own: an earlier allowed request does not let a later one through.
func TestRecordingProxyChecksEachRequestOnAKeptAliveConnection(t *testing.T) {
	ip := hostIPv4(t)
	inside := newCountingServer(t, nil, false, nil)
	outside := newCountingServer(t, listenOn(t, ip), false, nil)
	serverNetworksWithout(t, ip)
	p := newOwnSideProxy(t, ip.String(), "127.0.0.1")
	c := proxyClient(t, p.tagged)
	if got := getVia(c, outside.URL); got != http.StatusOK {
		t.Fatalf("first request (allowed, outside): status %d, want 200", got)
	}
	if got := getVia(c, inside.URL); got != http.StatusForbidden {
		t.Errorf("second request on the same connection (loopback): status %d, want 403", got)
	}
	if inside.hits.Load() != 0 || outside.hits.Load() != 1 {
		t.Errorf("hits: loopback %d, outside %d; want 0 and 1", inside.hits.Load(), outside.hits.Load())
	}
}

// Inside an intercepted HTTPS tunnel, go-mitmproxy opens a new connection for a WebSocket
// upgrade, to the inner request's Host header. That dial is checked too: a tunnel opened to an
// allowed name does not become a way to another address.
func TestRecordingProxyDoesNotDialTheInnerHostOfAWebSocketUpgrade(t *testing.T) {
	var accepted atomic.Int32
	inside, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inside.Close() })
	go func() {
		for {
			c, err := inside.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	// The tunnel's own target: allowed, outside the server's networks, and reached (go-mitmproxy
	// dials it before it answers the CONNECT, to copy its certificate).
	ip := hostIPv4(t)
	outside := newCountingServer(t, listenOn(t, ip), true, nil)
	serverNetworksWithout(t, ip)
	p := newOwnSideProxy(t, ip.String())
	hostport := outside.Listener.Addr().String()
	c, br, status := p.connectTo(t, hostport)
	if status != http.StatusOK {
		t.Fatalf("CONNECT %s (allowed): status %d, want 200", hostport, status)
	}
	tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS with the proxy: %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", inside.Addr())
	// Wait for the proxy's answer, whatever it is: by then it has dialed, or decided not to.
	if res, err := http.ReadResponse(bufio.NewReader(tc), nil); err == nil {
		res.Body.Close()
	}
	if accepted.Load() != 0 {
		t.Errorf("the proxy dialed %s, the Host of a WebSocket upgrade inside a tunnel to %s", inside.Addr(), hostport)
	}
}

// bufferedConn reads first what a bufio.Reader already took from the connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// With a global egress proxy, the egress proxy is asked for the checked address, not the name:
// it would otherwise resolve the name again, after the check.
func TestRecordingProxyHandsTheCheckedAddressToTheEgressProxy(t *testing.T) {
	asked := make(chan string, 1)
	egress, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { egress.Close() })
	go func() {
		c, err := egress.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			asked <- ""
			return
		}
		asked <- req.Host
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
	}()
	const name = "app.liminwall-test.invalid"
	serverNetworksWithout(t, net.ParseIP("198.19.0.7"))
	stubLookup(t, map[string]string{name: "198.19.0.7"})
	p := newOwnSideProxy(t, name)
	if err := p.tr.SetUpstreamProxy("http://" + egress.Addr().String()); err != nil {
		t.Fatal(err)
	}
	getVia(proxyClient(t, p.tagged), "http://"+name+":8080/")
	select {
	case got := <-asked:
		if got != "198.19.0.7:8080" {
			t.Errorf("the egress proxy was asked for %q, want the checked address 198.19.0.7:8080", got)
		}
	case <-time.After(10 * time.Second):
		t.Error("the egress proxy was never asked")
	}
}

// Requests without a credential (the asset probes, a person using the proxy by hand) are not
// judged at all (RFC 0002, stage 2), and the address check does not change that. With a runner,
// a chat names itself and is refused (chat_gate_test.go).
func TestRecordingProxyLeavesRequestsWithoutATaskCredentialAlone(t *testing.T) {
	svc := newCountingServer(t, nil, false, nil)
	p := newOwnSideProxy(t)
	if got := getVia(proxyClient(t, p.tr.ProxyAddr()), svc.URL); got != http.StatusOK {
		t.Errorf("GET %s without a task credential: status %d, want 200 (unchanged)", svc.URL, got)
	}
	if svc.hits.Load() != 1 {
		t.Errorf("hits %d, want 1", svc.hits.Load())
	}
}

// Holding the dial to the checked address does not change what is recorded or sent: the record
// and the target's Host header keep the name the client asked for.
func TestRecordingProxyRecordsTheNameNotTheCheckedAddress(t *testing.T) {
	ip := hostIPv4(t)
	var host atomic.Value
	svc := newCountingServer(t, listenOn(t, ip), false, func(w http.ResponseWriter, r *http.Request) {
		host.Store(r.Host)
		io.WriteString(w, "target")
	})
	serverNetworksWithout(t, ip)
	const name = "app.liminwall-test.invalid"
	stubLookup(t, map[string]string{name: ip.String()})
	p := newOwnSideProxy(t, name)
	authority := net.JoinHostPort(name, portOf(t, svc.Listener.Addr().String()))
	if got := getVia(proxyClient(t, p.tagged), "http://"+authority+"/page"); got != http.StatusOK {
		t.Fatalf("GET through the proxy: status %d, want 200", got)
	}
	if got, _ := host.Load().(string); got != authority {
		t.Errorf("the target saw Host %q, want %q", got, authority)
	}
	rows, err := p.tr.Search("", 0, 5)
	if err != nil || len(rows) != 1 || rows[0].URL != "http://"+authority+"/page" {
		t.Errorf("recorded %+v (%v), want one row for http://%s/page", rows, err, authority)
	}
}
