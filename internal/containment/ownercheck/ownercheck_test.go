package ownercheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const token = "0123456789abcdef0123456789abcdef01234567"

func TestChallengeNames(t *testing.T) {
	if got := ChallengeName("example.com"); got != "_aegisloop-challenge.example.com" {
		t.Errorf("ChallengeName = %q", got)
	}
	if got := ChallengeValue(token); got != "aegisloop-verify="+token {
		t.Errorf("ChallengeValue = %q", got)
	}
	if got := ChallengePath(token); got != "/.well-known/aegisloop-verify/"+token {
		t.Errorf("ChallengePath = %q", got)
	}
}

func dnsVerifier(records map[string][]string, err error) (*Verifier, *[]string) {
	var asked []string
	v := &Verifier{LookupTXT: func(_ context.Context, name string) ([]string, error) {
		asked = append(asked, name)
		return records[name], err
	}}
	return v, &asked
}

func TestVerifyDNS(t *testing.T) {
	name := ChallengeName("example.com")
	for _, c := range []struct {
		desc    string
		records map[string][]string
		err     error
		ok      bool
	}{
		{"the record is there", map[string][]string{name: {"v=spf1 -all", ChallengeValue(token)}}, nil, true},
		{"no record", nil, nil, false},
		{"another token", map[string][]string{name: {ChallengeValue("other")}}, nil, false},
		{"the token without its prefix", map[string][]string{name: {token}}, nil, false},
		{"the record on the domain itself, not the challenge name", map[string][]string{"example.com": {ChallengeValue(token)}}, nil, false},
		{"the lookup fails", map[string][]string{name: {ChallengeValue(token)}}, errors.New("SERVFAIL"), false},
	} {
		v, asked := dnsVerifier(c.records, c.err)
		err := v.VerifyDNS(context.Background(), "example.com", token)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.desc, err, c.ok)
		}
		if len(*asked) != 1 || (*asked)[0] != name {
			t.Errorf("%s: asked %v, want only %s", c.desc, *asked, name)
		}
	}
}

// httpVerifier sends every connection to srv, and resolves names to resolveTo.
func httpVerifier(srv *httptest.Server, resolveTo string, dialed *int) *Verifier {
	return &Verifier{
		LookupIP: func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP(resolveTo)}, nil },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			*dialed++
			if strings.HasSuffix(addr, ":443") {
				return nil, errors.New("no TLS in this test")
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
		AddrAllowed: func(ip net.IP) bool { return !ip.IsPrivate() }, // loopback stands in for a public server
	}
}

func fileServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *string) {
	t.Helper()
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &path
}

func TestVerifyHTTP(t *testing.T) {
	serve := func(body string, code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != ChallengePath(token) {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	for _, c := range []struct {
		desc    string
		handler http.HandlerFunc
		ok      bool
	}{
		{"the file holds the token", serve(token+"\n", 200), true},
		{"another token", serve("other", 200), false},
		{"not found", serve(token, 404), false},
		{"the token buried in a page", serve("<p>"+token+"</p>", 200), false},
		// Following the redirect would succeed, so only refusing to follow it fails the check.
		{"a redirect is not followed", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				_, _ = w.Write([]byte(token))
				return
			}
			http.Redirect(w, r, "/moved", http.StatusFound)
		}, false},
	} {
		srv, path := fileServer(t, c.handler)
		dialed := 0
		err := httpVerifier(srv, "127.0.0.1", &dialed).VerifyHTTP(context.Background(), "app.example.com", token)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.desc, err, c.ok)
		}
		if *path != ChallengePath(token) {
			t.Errorf("%s: requested %q", c.desc, *path)
		}
	}
}

func TestVerifyHTTPRefusesPrivateAddresses(t *testing.T) {
	srv, _ := fileServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(token)) })
	for _, c := range []struct{ host, resolveTo string }{
		{"app.example.com", "10.0.0.5"},        // a public name pointed at a private address
		{"app.example.com", "169.254.169.254"}, // cloud metadata
		{"10.0.0.5", ""},                       // a private address given directly
	} {
		dialed := 0
		v := httpVerifier(srv, c.resolveTo, &dialed)
		v.AddrAllowed = nil // the real rule: public addresses only
		if err := v.VerifyHTTP(context.Background(), c.host, token); err == nil {
			t.Errorf("%s -> %s: verified, want refused", c.host, c.resolveTo)
		}
		if dialed != 0 {
			t.Errorf("%s -> %s: dialed %d times, want none", c.host, c.resolveTo, dialed)
		}
	}
}

// An IP is fetched over plain HTTP at that address, with no name lookup.
func TestVerifyHTTPForAnIP(t *testing.T) {
	srv, _ := fileServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(token)) })
	dialed := 0
	v := httpVerifier(srv, "", &dialed)
	v.LookupIP = func(context.Context, string) ([]net.IP, error) {
		t.Fatal("an IP must not be looked up")
		return nil, nil
	}
	if err := v.VerifyHTTP(context.Background(), "203.0.113.7", token); err != nil {
		t.Fatalf("VerifyHTTP: %v", err)
	}
	if dialed != 1 {
		t.Errorf("dialed %d times, want 1 (plain HTTP only: a certificate would not name the IP)", dialed)
	}
}

// HTTPS is tried first, against the name's real certificate.
func TestVerifyHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(token)) }))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	plainDials := 0
	v := &Verifier{
		LookupIP: func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasSuffix(addr, ":443") {
				plainDials++
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
		AddrAllowed: func(net.IP) bool { return true },
		TLSConfig:   &tls.Config{RootCAs: pool},
	}
	// httptest's certificate is issued for example.com.
	if err := v.VerifyHTTP(context.Background(), "example.com", token); err != nil {
		t.Fatalf("VerifyHTTP over TLS: %v", err)
	}
	if plainDials != 0 {
		t.Errorf("fell back to plain HTTP %d times", plainDials)
	}
}

func TestPublicAddress(t *testing.T) {
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true}, {"2001:4860::8888", true},
		{"10.0.0.1", false}, {"127.0.0.1", false}, {"169.254.169.254", false},
		{"::1", false}, {"fd00::1", false}, {"0.0.0.0", false}, {"100.64.0.1", false}, {"224.0.0.1", false},
	} {
		if got := PublicAddress(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("PublicAddress(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

// IANA の特殊用途のアドレス（Special-Purpose Address Registry）と、IPv4 を埋め込んだ IPv6 は、
// 公開のアドレスとして扱わない。埋め込まれた IPv4 が内部のアドレスでも、変換の装置を経て届きうるため。
func TestPublicAddressRefusesSpecialPurposeAndEmbeddedIPv4(t *testing.T) {
	for _, c := range []struct{ ip, why string }{
		{"0.1.2.3", "0.0.0.0/8 this network"},
		{"192.0.0.8", "192.0.0.0/24 IETF protocol assignments"},
		{"192.0.2.1", "192.0.2.0/24 TEST-NET-1"},
		{"198.51.100.1", "198.51.100.0/24 TEST-NET-2"},
		{"203.0.113.7", "203.0.113.0/24 TEST-NET-3"},
		{"192.88.99.1", "192.88.99.0/24 6to4 relay anycast (deprecated)"},
		{"198.18.0.1", "198.18.0.0/15 benchmarking"},
		{"198.19.255.255", "198.18.0.0/15 benchmarking, last address"},
		{"240.0.0.1", "240.0.0.0/4 reserved"},
		{"255.255.255.255", "limited broadcast"},
		{"::a00:1", "::/96 IPv4-compatible (deprecated) of 10.0.0.1"},
		{"64:ff9b::a00:1", "64:ff9b::/96 NAT64 of 10.0.0.1"},
		{"64:ff9b::808:808", "64:ff9b::/96 NAT64, even of a public IPv4"},
		{"64:ff9b:1::a00:1", "64:ff9b:1::/48 local-use NAT64"},
		{"100::1", "100::/64 discard-only"},
		{"2001::1", "2001::/32 Teredo"},
		{"2001:2::1", "2001:2::/48 benchmarking"},
		{"2001:db8::1", "2001:db8::/32 documentation"},
		{"2002:a00:1::1", "2002::/16 6to4 of 10.0.0.1"},
		{"3fff::1", "3fff::/20 documentation"},
		{"5f00::1", "5f00::/16 SRv6 SIDs"},
		{"fec0::1", "fec0::/10 site-local (deprecated)"},
		{"4000::1", "outside 2000::/3, the only global unicast block"},
	} {
		if PublicAddress(net.ParseIP(c.ip)) {
			t.Errorf("PublicAddress(%s) = true, want false (%s)", c.ip, c.why)
		}
	}
	// 範囲のすぐ外の、ふつうの公開のアドレスは通す。
	for _, ip := range []string{
		"1.1.1.1", "100.63.255.255", "100.128.0.0", "198.17.255.255", "198.20.0.0", "223.255.255.254",
		"::ffff:8.8.8.8", "2001:200::1", "2606:4700::1111", "2a00:1450::1",
	} {
		if !PublicAddress(net.ParseIP(ip)) {
			t.Errorf("PublicAddress(%s) = false, want true", ip)
		}
	}
	if PublicAddress(net.IP{1, 2, 3}) {
		t.Error("PublicAddress accepted a malformed address")
	}
}
