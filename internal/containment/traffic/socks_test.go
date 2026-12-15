package traffic

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// socksFixture is a SOCKS5 gate in front of one TCP target on 127.0.0.1. Task 7 may reach the
// names in allowed; hits counts the connections that arrived at the target.
type socksFixture struct {
	tr     *Traffic
	socks  string // the gate's address
	target string // the target's address (127.0.0.1:port)
	hits   atomic.Int32
	user   string
	secret string
}

func newSOCKSFixture(t *testing.T, allowed ...string) *socksFixture {
	t.Helper()
	f := &socksFixture{}
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	f.target = target.Addr().String()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			f.hits.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }() // echo
		}
	}()

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetConnectGate(func(taskID int64, host string) error {
		for _, a := range allowed {
			if taskID == 7 && host == a {
				return nil
			}
		}
		return errors.New("outside the allow rules")
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go tr.ServeSOCKS(ln)
	f.tr, f.socks = tr, ln.Addr().String()
	u, _ := url.Parse(tr.TaskProxyAddr(7))
	f.user = u.User.Username()
	f.secret, _ = u.User.Password()
	return f
}

// echo connects to addr through the gate with the given credential (nil: none) and reports
// whether a byte made the round trip to the target.
func (f *socksFixture) echo(t *testing.T, auth *proxy.Auth, addr string) bool {
	t.Helper()
	d, err := proxy.SOCKS5("tcp", f.socks, auth, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	_, err = io.ReadFull(c, make([]byte, 1))
	return err == nil
}

// RFC 0004, test 6: the SOCKS5 gate connects a task to what its allow rules allow, and to
// nothing else. Without a valid task credential it connects to nothing.
func TestSOCKSConnectsOnlyWhatTheTaskGateAllows(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1")
	_, port, _ := net.SplitHostPort(f.target)
	good := &proxy.Auth{User: f.user, Password: f.secret}
	for _, c := range []struct {
		name    string
		auth    *proxy.Auth
		addr    string
		reaches bool
	}{
		{"allowed address", good, f.target, true},
		{"name outside the gate (same target)", good, "localhost:" + port, false},
		{"no credential", nil, f.target, false},
		{"wrong secret", &proxy.Auth{User: f.user, Password: f.secret + "0"}, f.target, false},
		{"another task's name with this task's secret", &proxy.Auth{User: "task-8", Password: f.secret}, f.target, false},
		{"not a task name", &proxy.Auth{User: "7", Password: f.secret}, f.target, false},
	} {
		before := f.hits.Load()
		if got := f.echo(t, c.auth, c.addr); got != c.reaches {
			t.Errorf("%s: connected = %v, want %v", c.name, got, c.reaches)
		}
		if reached := f.hits.Load() > before; reached != c.reaches {
			t.Errorf("%s: target reached = %v, want %v", c.name, reached, c.reaches)
		}
	}
}

// Tor hidden services stay refused for everyone, whatever the task's rules say.
func TestSOCKSRefusesOnion(t *testing.T) {
	const onion = "exampleexampleexampleexampleexampleexampleexampleexample.onion"
	f := newSOCKSFixture(t, onion)
	if f.echo(t, &proxy.Auth{User: f.user, Password: f.secret}, onion+":80") {
		t.Error("connected to a .onion name")
	}
	// Refused as a hidden service, before anything tries to resolve the name.
	if _, err := f.tr.socksTarget(7, onion); err == nil || !strings.Contains(err.Error(), "Tor") {
		t.Errorf("reason = %v, want the .onion refusal", err)
	}
}

// Only CONNECT is served. BIND and UDP ASSOCIATE would open ways that nothing judges.
func TestSOCKSServesOnlyConnect(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1")
	_, port, _ := net.SplitHostPort(f.target)
	p, _ := strconv.Atoi(port)
	for _, cmd := range []byte{2, 3} { // BIND, UDP ASSOCIATE
		c, err := net.Dial("tcp", f.socks)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := []byte{5, 1, 2, 1, byte(len(f.user))}
		msg = append(append(msg, f.user...), byte(len(f.secret)))
		msg = append(append(msg, f.secret...), 5, cmd, 0, 1, 127, 0, 0, 1, byte(p>>8), byte(p))
		c.Write(msg)
		reply := make([]byte, 2+2+2) // method choice, auth result, start of the request's reply
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatalf("command %d: %v", cmd, err)
		}
		if reply[3] != 0 || reply[5] != socksBadCommand {
			t.Errorf("command %d: auth result %d, reply code %d; want 0 and %d", cmd, reply[3], reply[5], socksBadCommand)
		}
		c.Close()
	}
	if f.hits.Load() != 0 {
		t.Error("the target was reached by a command other than CONNECT")
	}
}

// With a runner, the gate's own side of the network is not a target: an allow rule (or a name
// that resolves there) must not turn the gate into a way to the server's loopback services or
// back into the runner's network.
func TestSOCKSRefusesTheServersOwnAddressesWithARunner(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1", "localhost")
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	_, port, _ := net.SplitHostPort(f.target)
	good := &proxy.Auth{User: f.user, Password: f.secret}
	for _, addr := range []string{f.target, "localhost:" + port} {
		if f.echo(t, good, addr) {
			t.Errorf("connected to %s (the server itself) although the task's rules allow the name", addr)
		}
	}
	if f.hits.Load() != 0 {
		t.Error("the target on the server's loopback was reached")
	}
}

// stubServerNetworks stands in for the networks the server's interfaces are on, for one test.
func stubServerNetworks(t *testing.T, nets func() ([]*net.IPNet, error)) {
	t.Helper()
	saved := serverNetworks
	serverNetworks = nets
	t.Cleanup(func() { serverNetworks = saved })
}

// With a runner, the networks the server is on (the control network with postgres and the
// server itself, and any other network attached to it) are never a target, even when an allow
// rule covers the address.
func TestSOCKSRefusesTheServersNetworksEvenWhenAllowed(t *testing.T) {
	const inside = "10.99.0.5"
	f := newSOCKSFixture(t, inside)
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	_, control, _ := net.ParseCIDR("10.99.0.0/16")
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return []*net.IPNet{control, sandbox}, nil })
	if ip, err := f.tr.socksTarget(7, inside); err == nil {
		t.Errorf("%s is on the server's control network, but the gate would dial %v", inside, ip)
	}
}

// The check against the server's networks does not shut the gate: an allowed address outside
// them is still dialed.
func TestSOCKSStillDialsAllowedAddressesOutsideTheServersNetworks(t *testing.T) {
	const outside = "10.100.0.5"
	f := newSOCKSFixture(t, outside)
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	_, control, _ := net.ParseCIDR("10.99.0.0/16")
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return []*net.IPNet{control, sandbox}, nil })
	if ip, err := f.tr.socksTarget(7, outside); err != nil || !ip.Equal(net.ParseIP(outside)) {
		t.Errorf("%s (allowed, outside the server's networks): %v, %v; want it dialed", outside, ip, err)
	}
}

// The interfaces are read for each connection: a network attached while the server runs
// (docker network connect) is refused from the next connection on.
func TestSOCKSRereadsTheServersNetworksForEachConnection(t *testing.T) {
	const target = "10.99.0.5"
	f := newSOCKSFixture(t, target)
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	_, attached, _ := net.ParseCIDR("10.99.0.0/16")
	nets := []*net.IPNet{sandbox}
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return nets, nil })
	if ip, err := f.tr.socksTarget(7, target); err != nil || !ip.Equal(net.ParseIP(target)) {
		t.Fatalf("%s (allowed, before its network is attached): %v, %v; want it dialed", target, ip, err)
	}
	nets = []*net.IPNet{sandbox, attached}
	if ip, err := f.tr.socksTarget(7, target); err == nil {
		t.Errorf("%s is on a network attached to the server since the last connection, but the gate would dial %v", target, ip)
	}
}

// Under a runner the server is always on some network (at least the runner's). An empty list
// means the interfaces could not be read properly, so the gate connects to nothing rather than
// treating every address as outside the server's networks.
func TestSOCKSRefusesWhenTheServerSeemsToBeOnNoNetwork(t *testing.T) {
	const target = "10.100.0.5"
	f := newSOCKSFixture(t, target)
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return nil, nil })
	if ip, err := f.tr.socksTarget(7, target); err == nil {
		t.Errorf("the server's interfaces show no network, but the gate would dial %v", ip)
	}
}

// When the server cannot tell which networks it is on, the gate connects to nothing.
func TestSOCKSRefusesWhenTheServersNetworksAreUnknown(t *testing.T) {
	const target = "10.100.0.5"
	f := newSOCKSFixture(t, target)
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	stubServerNetworks(t, func() ([]*net.IPNet, error) { return nil, errors.New("no interfaces") })
	if ip, err := f.tr.socksTarget(7, target); err == nil {
		t.Errorf("the server's networks are unknown, but the gate would dial %v", ip)
	}
}

// The same through the gate, with this machine's real interfaces: a service listening on the
// server's own non-loopback address (as postgres does on the control network) is not reached,
// although the task's rules allow that address.
func TestSOCKSDoesNotReachAServiceOnTheServersNetwork(t *testing.T) {
	var ip net.IP
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			ip = n.IP
			break
		}
	}
	if ip == nil {
		t.Skip("this machine has no non-loopback IPv4 address to listen on")
	}
	svc, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	var hits atomic.Int32
	go func() {
		for {
			c, err := svc.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	f := newSOCKSFixture(t, ip.String())
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	f.tr.SetSandboxNet(sandbox)
	if f.echo(t, &proxy.Auth{User: f.user, Password: f.secret}, svc.Addr().String()) {
		t.Errorf("connected to %s, a service on the server's own network", svc.Addr())
	}
	if hits.Load() != 0 {
		t.Error("the service on the server's own network was reached")
	}
}

// The gate dials targets itself. While a global egress proxy is set it would go around that
// proxy, so it connects to nothing.
func TestSOCKSRefusesWhileAnEgressProxyIsSet(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1")
	if err := f.tr.SetUpstreamProxy("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if f.echo(t, &proxy.Auth{User: f.user, Password: f.secret}, f.target) {
		t.Error("connected directly although an egress proxy is set")
	}
}

// The image offers the gate to commands as "proxychains": a wrapper that takes the task's
// credential from HTTP_PROXY. This runs the real proxychains4, where it is installed (CI).
func TestProxychainsWrapperUsesTheTasksCredential(t *testing.T) {
	if _, err := os.Stat("/usr/bin/proxychains4"); err != nil {
		t.Skip("proxychains4 is not installed here")
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "through the gate") }))
	defer web.Close()
	// --noproxy: curl must connect by itself, so that proxychains carries the connection.
	curl := []string{"curl", "--silent", "--max-time", "10", "--noproxy", "*", web.URL}
	// run runs command through the wrapper and f's gate, with httpProxy as the command's HTTP_PROXY.
	run := func(f *socksFixture, httpProxy string, command []string) (string, error) {
		_, socksPort, _ := net.SplitHostPort(f.socks)
		cmd := exec.Command("sh", append([]string{"../../../scripts/dev/proxychains-task.sh"}, command...)...)
		cmd.Env = append(os.Environ(), "LIMINWALL_SOCKS_PORT="+socksPort, "HTTP_PROXY="+httpProxy)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	allowing := newSOCKSFixture(t, "127.0.0.1")
	refusing := newSOCKSFixture(t) // the same target, and a task whose rules allow nothing
	// Every program the command starts reads the configuration again, so curl started by a shell
	// goes through the gate too, even when the shell closed the descriptors it inherited (as
	// Python's subprocess does by default).
	for name, command := range map[string][]string{
		"curl":            curl,
		"curl in a shell": append([]string{"sh", "-c", `"$@"`, "sh"}, curl...),
		"curl in a shell that closed its descriptors": append([]string{"sh", "-c", `exec 3<&- 4<&- 5<&- 6<&- 7<&- 8<&- 9<&-; "$@"`, "sh"}, curl...),
	} {
		if out, err := run(allowing, allowing.tr.TaskProxyAddr(7), command); err != nil || !strings.Contains(out, "through the gate") {
			t.Errorf("%s, allowed target: %q, %v", name, out, err)
		}
		if out, err := run(refusing, refusing.tr.TaskProxyAddr(7), command); err == nil {
			t.Errorf("%s, target outside the gate: the command succeeded: %q", name, out)
		}
	}
	if out, err := run(allowing, "http://127.0.0.1:8788", curl); err == nil || strings.Contains(out, "through the gate") {
		t.Errorf("no task credential: %q, %v; want a refusal", out, err)
	}
}

// While the global egress proxy is blocked (stored, but its password does not open: RFC 0006),
// dialing directly would go around it just the same, so the gate connects to nothing.
func TestSOCKSRefusesWhileTheEgressProxyIsBlocked(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1")
	f.tr.BlockUpstreamProxy()
	if f.echo(t, &proxy.Auth{User: f.user, Password: f.secret}, f.target) {
		t.Error("connected directly although the egress proxy is blocked")
	}
}
