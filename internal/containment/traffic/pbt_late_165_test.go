package traffic

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"testing"
)

func pbtRandIP(rng *rand.Rand) net.IP {
	switch rng.IntN(10) {
	case 0: // IPv4 loopback 127.0.0.0/8
		return net.IPv4(127, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256)))
	case 1: // IPv4 unspecified
		return net.IPv4zero
	case 2: // IPv4 link-local 169.254.0.0/16
		return net.IPv4(169, 254, byte(rng.IntN(256)), byte(rng.IntN(256)))
	case 3: // IPv6 loopback
		return net.IPv6loopback
	case 4: // IPv6 unspecified
		return net.IPv6unspecified
	case 5: // IPv6 link-local fe80::/10
		b := make(net.IP, 16)
		b[0] = 0xfe
		b[1] = 0x80 | byte(rng.IntN(0x40))
		for i := 2; i < 16; i++ {
			b[i] = byte(rng.IntN(256))
		}
		return b
	case 6: // inside sandbox 172.31.255.0/24
		return net.IPv4(172, 31, 255, byte(rng.IntN(256)))
	case 7: // public IPv4 (203.0.113.0/24 or 198.51.100.0/24 or random non-special)
		return net.IPv4(203, 0, 113, byte(rng.IntN(256)))
	case 8: // private IPv4 10.x.y.z
		return net.IPv4(10, byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256)))
	default: // public IPv6 2001:db8::/32
		b := make(net.IP, 16)
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		for i := 4; i < 16; i++ {
			b[i] = byte(rng.IntN(256))
		}
		return b
	}
}

// #165 property (1): ownSide rejects loopback, unspecified, link-local, and sandbox IPs
// regardless of serverNetworks; rejects any IP inside serverNetworks; allows IPs outside all;
// and fails closed when serverNetworks fails or returns empty.
func TestPBT165OwnSideProperties(t *testing.T) {
	orig := serverNetworks
	t.Cleanup(func() { serverNetworks = orig })

	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	rng := rand.New(rand.NewPCG(165, 1))

	candidateNets := []string{
		"10.0.0.0/16",
		"10.1.0.0/16",
		"172.18.0.0/16",
		"192.168.10.0/24",
		"203.0.113.0/25",
		"2001:db8:0:1::/64",
	}
	parsedPool := make([]*net.IPNet, len(candidateNets))
	for i, c := range candidateNets {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		parsedPool[i] = n
	}

	for iter := range 400 {
		ip := pbtRandIP(rng)
		alwaysOwn := ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || sandbox.Contains(ip)

		// Pick a random non-empty subset of serverNetworks.
		var nets []*net.IPNet
		for _, n := range parsedPool {
			if rng.IntN(2) == 0 {
				nets = append(nets, n)
			}
		}
		if len(nets) == 0 {
			nets = []*net.IPNet{parsedPool[rng.IntN(len(parsedPool))]}
		}

		// Case A: normal serverNetworks response.
		serverNetworks = func() ([]*net.IPNet, error) { return nets, nil }
		inAny := false
		for _, n := range nets {
			if n.Contains(ip) {
				inAny = true
				break
			}
		}
		err := ownSide(sandbox, ip)
		wantErr := alwaysOwn || inAny
		if (err != nil) != wantErr {
			t.Fatalf("iter %d ip=%s alwaysOwn=%v inAny=%v: ownSide err=%v, wantErr=%v", iter, ip, alwaysOwn, inAny, err, wantErr)
		}

		// Case B: serverNetworks returns error -> always fail closed.
		serverNetworks = func() ([]*net.IPNet, error) { return nil, errors.New("ifaddrs failed") }
		if err := ownSide(sandbox, ip); err == nil {
			t.Fatalf("iter %d ip=%s: serverNetworks error must fail closed", iter, ip)
		}

		// Case C: serverNetworks returns empty slice -> always fail closed.
		serverNetworks = func() ([]*net.IPNet, error) { return nil, nil }
		if err := ownSide(sandbox, ip); err == nil {
			t.Fatalf("iter %d ip=%s: empty serverNetworks must fail closed", iter, ip)
		}
	}
}

// #165 properties (2) & (3): dialAddr fills scheme default ports; pinDial rewrites req.URL.Host
// to the checked IP:port without mutating Host header or the caller's URL, refuses mismatched WSS
// targets, and refuses unchecked requests from inside sandbox.
func TestPBT165PinDialAndDialAddrProperties(t *testing.T) {
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	rng := rand.New(rand.NewPCG(165, 2))

	schemes := []struct {
		name        string
		defaultPort string
	}{
		{"http", "80"},
		{"ws", "80"},
		{"https", "443"},
		{"wss", "443"},
	}

	for iter := range 250 {
		sc := schemes[rng.IntN(len(schemes))]
		host := fmt.Sprintf("host-%d.example.test", rng.IntN(1000))
		explicitPort := ""
		wantPort := sc.defaultPort
		if rng.IntN(2) == 0 {
			explicitPort = fmt.Sprintf("%d", 1024+rng.IntN(60000))
			wantPort = explicitPort
		}
		hostPort := host
		if explicitPort != "" {
			hostPort = net.JoinHostPort(host, explicitPort)
		}
		u := &url.URL{Scheme: sc.name, Host: hostPort, Path: fmt.Sprintf("/p/%d", iter)}

		// Property (3): dialAddr fills default port by scheme.
		wantAddr := net.JoinHostPort(host, wantPort)
		if got := dialAddr(u); got != wantAddr {
			t.Fatalf("iter %d: dialAddr(%s) = %q, want %q", iter, u, got, wantAddr)
		}

		pinnedIP := net.IPv4(198, 51, 100, byte(1+rng.IntN(250)))
		tr := &Traffic{sandbox: sandbox}

		// Property (2a): checkedTarget in ctx rewrites req.URL.Host to pinnedIP:port,
		// leaving req.Host and the original url.URL untouched.
		origURL := *u
		req := &http.Request{
			Method:     http.MethodGet,
			URL:        u,
			Host:       hostPort,
			RemoteAddr: fmt.Sprintf("172.31.255.%d:%d", 1+rng.IntN(250), 10000+iter),
		}
		ct := &checkedTarget{addr: wantAddr, ip: pinnedIP}
		req = req.WithContext(context.WithValue(context.Background(), checkedTargetKey{}, ct))
		if err := tr.pinDial(req); err != nil {
			t.Fatalf("iter %d: pinDial(ctx target) err = %v", iter, err)
		}
		wantDial := net.JoinHostPort(pinnedIP.String(), wantPort)
		if req.URL.Host != wantDial {
			t.Fatalf("iter %d: req.URL.Host = %q, want %q", iter, req.URL.Host, wantDial)
		}
		if req.Host != hostPort {
			t.Fatalf("iter %d: req.Host mutated to %q, want %q", iter, req.Host, hostPort)
		}
		if u.Host != origURL.Host {
			t.Fatalf("iter %d: original *url.URL mutated to %q, want %q", iter, u.Host, origURL.Host)
		}

		// Property (2b): no ctx target, recorded target exists (WSS inside tunnel):
		// mismatched dialAddr MUST fail; matching dialAddr MUST pin.
		remote := fmt.Sprintf("172.31.255.%d:%d", 1+rng.IntN(250), 20000+iter)
		tr.checked.Store(remote, ct)

		otherHost := fmt.Sprintf("other-%d.example.test", rng.IntN(1000)+1001)
		mismatchURL := &url.URL{Scheme: "wss", Host: otherHost, Path: "/ws"}
		mismatchReq := &http.Request{Method: http.MethodGet, URL: mismatchURL, Host: otherHost, RemoteAddr: remote}
		if err := tr.pinDial(mismatchReq); err == nil {
			t.Fatalf("iter %d: pinDial accepted mismatched WSS target %s (checked %s)", iter, dialAddr(mismatchURL), ct.addr)
		}

		matchURL := &url.URL{Scheme: sc.name, Host: hostPort, Path: "/ws"}
		matchReq := &http.Request{Method: http.MethodGet, URL: matchURL, Host: hostPort, RemoteAddr: remote}
		if err := tr.pinDial(matchReq); err != nil {
			t.Fatalf("iter %d: pinDial rejected matching recorded target: %v", iter, err)
		}
		if matchReq.URL.Host != wantDial {
			t.Fatalf("iter %d: recorded pinDial req.URL.Host = %q, want %q", iter, matchReq.URL.Host, wantDial)
		}

		// Property (2c): no ctx target and no recorded entry from inside sandbox -> MUST fail.
		uncheckedRemote := fmt.Sprintf("172.31.255.%d:%d", 1+rng.IntN(250), 30000+iter)
		uncheckedReq := &http.Request{Method: http.MethodGet, URL: &origURL, Host: hostPort, RemoteAddr: uncheckedRemote}
		if err := tr.pinDial(uncheckedReq); err == nil {
			t.Fatalf("iter %d: pinDial accepted unchecked sandbox request from %s", iter, uncheckedRemote)
		}

		// Outside sandbox without recorded entry -> allowed (unjudged request).
		outsideReq := &http.Request{Method: http.MethodGet, URL: &origURL, Host: hostPort, RemoteAddr: "127.0.0.1:40000"}
		if err := tr.pinDial(outsideReq); err != nil {
			t.Fatalf("iter %d: pinDial rejected outside unrecorded request: %v", iter, err)
		}
	}
}
