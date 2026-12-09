package db

import (
	"strings"
	"testing"
	"time"
)

func TestHostNeedsOwnership(t *testing.T) {
	for _, c := range []struct {
		host string
		want bool
	}{
		// Public names and addresses need their ownership verified.
		{"example.com", true},
		{"app.example.com", true},
		{"APP.Example.COM.", true},
		{"8.8.8.8", true},
		{"192.0.2.1", true}, // documentation range, but not private
		{"2001:4860::8888", true},
		{"[2001:4860::8888]", true},
		{"example.com:8443", true},
		// Names a domain owner can point anywhere are judged by the name, never by DNS.
		{"internal.example.com", true},
		// Private and loopback addresses, and names that cannot be public, need none.
		{"10.1.2.3", false},
		{"172.16.0.1", false},
		{"192.168.1.10", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"::1", false},
		{"[::1]:8080", false},
		{"fd00::1", false},
		{"localhost", false},
		{"app.localhost", false},
		{"juice-shop.test", false},
		{"site.example", false},
		{"nothing.invalid", false},
		{"db.internal", false},
		{"nas.home.arpa", false},
		{"purple-lab-splunk", false}, // a Docker service name has no dot
		// Integer and hex spellings of an IPv4 address have no dot but are addresses; the
		// resolver turns them into one, so they need proof like the dotted form.
		{"134744072", true},  // 8.8.8.8
		{"0x8080808", true},  // 8.8.8.8
		{"0X08080808", true}, // 8.8.8.8
		{"2130706433", true}, // 127.0.0.1, but whether private is not judged from this spelling
		{"0x7f000001", true},
		{"deadbeef", false}, // hex without 0x is a name, not an address
		// Not a host at all: refuse rather than exempt.
		{"", true},
	} {
		if got := HostNeedsOwnership(c.host); got != c.want {
			t.Errorf("HostNeedsOwnership(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func verified(kind, value, method string, age time.Duration) TargetOwnership {
	at := time.Now().Add(-age)
	return TargetOwnership{Kind: kind, Value: value, Method: method, VerifiedAt: &at}
}

func TestOwnedTargetsCovers(t *testing.T) {
	owned := OwnedTargets{
		verified("domain", "example.com", "dns", time.Hour),
		verified("domain", "files.example.org", "http", time.Hour),
		verified("ip", "203.0.113.7", "http", time.Hour),
		verified("domain", "old.example.net", "dns", OwnershipValidity+time.Hour),
		{Kind: "domain", Value: "pending.example.net", Method: "dns"}, // never verified
	}
	for _, c := range []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"app.example.com", true}, // DNS ownership covers subdomains
		{"APP.Example.Com.", true},
		{"example.com:443", true},
		{"badexample.com", false}, // a suffix, not a subdomain
		{"example.com.evil.test", false},
		{"files.example.org", true},
		{"www.files.example.org", false}, // HTTP ownership covers that host only
		{"203.0.113.7", true},
		{"203.0.113.8", false},
		{"old.example.net", false},     // expired
		{"pending.example.net", false}, // not verified yet
		{"", false},
	} {
		if got := owned.Covers(c.host); got != c.want {
			t.Errorf("Covers(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func allowRules(rs ...AssetInterceptRule) []AssetInterceptRule {
	for i := range rs {
		rs[i].Action = "allow"
	}
	return rs
}

// RFC 0002 stage 4: an allow rule opens a public target only once its ownership is verified.
func TestAssetGateRequiresOwnershipForPublicTargets(t *testing.T) {
	owned := OwnedTargets{
		verified("domain", "example.com", "dns", time.Hour),
		verified("ip", "203.0.113.7", "http", time.Hour),
		verified("domain", "files.example.org", "http", time.Hour),
	}
	fuzzy := allowRules(rule("fuzzy_domain", "example", true), rule("cidr", "0.0.0.0/0", true), rule("fuzzy_url", "example", true))
	for _, c := range []struct {
		name               string
		domains, ips, urls []string
		want               bool
	}{
		{"an owned domain", []string{"app.example.com"}, nil, nil, true},
		{"a fuzzy rule cannot open an unowned public name", []string{"example.evil.com"}, nil, nil, false},
		{"an owned IP", nil, []string{"203.0.113.7"}, nil, true},
		{"an unowned public IP inside a wide CIDR rule", nil, []string{"198.51.100.1"}, nil, false},
		{"a private IP needs no ownership", nil, []string{"10.0.0.5"}, nil, true},
		{"an unowned public URL", nil, nil, []string{"https://example.evil.com/login"}, false},
		{"an owned URL", nil, nil, []string{"https://app.example.com/login"}, true},
		{"an owned name with an unowned address still registers", []string{"app.example.com"}, []string{"198.51.100.1"}, nil, true},
		{"a private address cannot carry an unowned public name", []string{"victim.example.net"}, []string{"10.0.0.5"}, nil, false},
		{"a private address cannot carry an unowned public one", nil, []string{"10.0.0.5", "198.51.100.1"}, nil, false},
		{"a reserved name cannot carry an unowned public address", []string{"example-app.test"}, []string{"198.51.100.1"}, nil, false},
		{"an owned name cannot carry an unowned one", []string{"app.example.com", "example.evil.net"}, nil, nil, false},
		{"an owned URL cannot carry an unowned name", []string{"example.evil.net"}, nil, []string{"https://app.example.com/"}, false},
		{"an owned name with a private address", []string{"app.example.com"}, []string{"10.0.0.5"}, nil, true},
		// A stored asset also lists its derived root domain; a host proven by its own file still opens.
		{"the root domain beside its owned host", []string{"files.example.org", "example.org"}, nil, nil, true},
		{"the root domain beside an unowned host", []string{"app.example.net", "example.net"}, nil, nil, false},
		{"an unparseable URL refuses", []string{"app.example.com"}, nil, []string{"http://[bad"}, false},
	} {
		d := EvaluateAssetGate(nil, fuzzy, owned, c.domains, c.ips, c.urls)
		if d.Allowed != c.want {
			t.Errorf("%s: allowed = %v, want %v (%s)", c.name, d.Allowed, c.want, d.Reason)
		}
		if !d.Allowed && !strings.Contains(d.Reason, "所有") {
			t.Errorf("%s: the reason should say ownership is missing: %q", c.name, d.Reason)
		}
	}
}

func TestValidateOwnershipTargetRefusesIntegerSpelling(t *testing.T) {
	for _, v := range []string{"134744072", "0x8080808"} {
		if _, err := validateOwnershipTarget("domain", v, "dns"); err == nil {
			t.Errorf("domain %q was accepted; an IPv4 address spelled as one label cannot be proven", v)
		}
	}
	if _, err := validateOwnershipTarget("domain", "deadbeef.example.com", "dns"); err != nil {
		t.Errorf("an ordinary domain was refused: %v", err)
	}
}

func TestConnectGateRequiresOwnershipForPublicHosts(t *testing.T) {
	owned := OwnedTargets{verified("domain", "example.com", "dns", time.Hour)}
	allow := allowRules(rule("fuzzy_domain", "example", true), rule("cidr", "0.0.0.0/0", true))
	for _, c := range []struct {
		host string
		want bool
	}{
		{"app.example.com", true},
		{"example.evil.com", false},
		{"198.51.100.1", false},
		{"10.0.0.5", true},
		{"134744072", false}, // 8.8.8.8 spelled as an integer
	} {
		if got := EvaluateConnectGate(nil, allow, owned, c.host).Allowed; got != c.want {
			t.Errorf("connect %s: allowed = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestTargetOwnershipStore(t *testing.T) {
	d := defensiveDB(t) // any isolated PostgreSQL database
	a, err := d.CreateTargetOwnership("domain", "Example.COM.", "dns")
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTargetOwnership("ip", "203.0.113.7", "http")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTargetOwnership(a.ID); _ = d.DeleteTargetOwnership(b.ID) })
	if a.Value != "example.com" {
		t.Errorf("value not normalized: %q", a.Value)
	}
	if len(a.Token) < 32 || a.Token == b.Token {
		t.Errorf("tokens must be long and distinct: %q %q", a.Token, b.Token)
	}
	if a.VerifiedAt != nil {
		t.Fatal("a new challenge must not be verified")
	}
	if owned, err := d.VerifiedOwnerships(); err != nil || owned.Covers("example.com") {
		t.Fatalf("an unverified challenge must not count: %v", err)
	}
	if err := d.RecordOwnershipCheck(a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordOwnershipCheck(b.ID, errFake("no file")); err != nil {
		t.Fatal(err)
	}
	owned, err := d.VerifiedOwnerships()
	if err != nil {
		t.Fatal(err)
	}
	if !owned.Covers("www.example.com") || owned.Covers("203.0.113.7") {
		t.Errorf("verified set wrong: %+v", owned)
	}
	got, err := d.GetTargetOwnership(b.ID)
	if err != nil || got.LastError != "no file" || got.LastCheckedAt == nil || got.VerifiedAt != nil {
		t.Errorf("a failed check must be recorded: %+v %v", got, err)
	}
	if err := d.DeleteTargetOwnership(a.ID); err != nil {
		t.Fatal(err)
	}
	if owned, _ := d.VerifiedOwnerships(); owned.Covers("example.com") {
		t.Error("a deleted ownership must stop counting at once")
	}
	for _, bad := range [][3]string{
		{"domain", "10.0.0.1", "dns"},    // not a domain
		{"ip", "example.com", "http"},    // not an IP
		{"ip", "203.0.113.7", "dns"},     // DNS cannot prove an IP
		{"domain", "localhost", "dns"},   // needs no ownership
		{"ip", "192.168.0.1", "http"},    // needs no ownership
		{"domain", "a b.com", "dns"},     // not a name
		{"domain", "example.com", "ftp"}, // unknown method
	} {
		if _, err := d.CreateTargetOwnership(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("CreateTargetOwnership%v should be refused", bad)
		}
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }
