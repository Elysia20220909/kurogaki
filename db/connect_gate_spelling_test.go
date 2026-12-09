package db

import (
	"strings"
	"testing"
	"time"
)

// #232: the connect gate answers for the host, not for how it is spelled. A trailing dot, upper
// case or a Unicode spelling of the same name must not slip past a block rule, and an IPv6 literal
// is judged like any other address.

func spellingOwned() OwnedTargets {
	return OwnedTargets{
		verified("domain", "target.com", "dns", time.Hour),
		verified("ip", "2001:db8::1", "http", time.Hour),
	}
}

func TestConnectGateBlockRulesHoldForEverySpelling(t *testing.T) {
	allow := allowRules(rule("fuzzy_domain", "target.com", true))
	spellings := []string{
		"admin.target.com",
		"admin.target.com.", // fully qualified
		"ADMIN.Target.COM.", // case
		"ａｄｍｉｎ.target.com",  // full-width letters, which IDNA maps to "admin"
	}
	for _, block := range []AssetInterceptRule{
		rule("exact_domain", "admin.target.com", true),
		rule("exact_url", "https://admin.target.com/", true),
		rule("fuzzy_url", "https://admin.target.com/", true),
		rule("fuzzy_domain", "admin.", true),
	} {
		for _, host := range spellings {
			if d := EvaluateConnectGate([]AssetInterceptRule{block}, allow, spellingOwned(), host); d.Allowed {
				t.Errorf("block %s %q: %q was allowed", block.Kind, block.Pattern, host)
			}
		}
		// The block rule stops only its own host: a sibling the allow rule opens still connects.
		for _, host := range []string{"www.target.com", "www.target.com."} {
			if d := EvaluateConnectGate([]AssetInterceptRule{block}, allow, spellingOwned(), host); !d.Allowed {
				t.Errorf("block %s %q: %q was refused: %s", block.Kind, block.Pattern, host, d.Reason)
			}
		}
	}
}

// A rule written in another spelling of the host still matches it, so normalizing the host at the
// gate does not let a block rule with a trailing dot or upper case fall away.
func TestExactRulesMatchEquivalentSpellings(t *testing.T) {
	for _, c := range []struct {
		block AssetInterceptRule
		host  string
	}{
		{rule("exact_domain", "Admin.Target.com.", true), "admin.target.com"},
		{rule("exact_url", "https://Admin.Target.com./", true), "admin.target.com"},
		{rule("exact_ip", "2001:DB8::1", true), "2001:db8::1"},
		{rule("exact_ip", "2001:db8:0:0::1", true), "2001:DB8::1"},
		{rule("exact_ip", "10.0.0.5", true), "::ffff:10.0.0.5"},
		{rule("fuzzy_ip", "2001:DB8:", true), "2001:db8::1"},
	} {
		allow := allowRules(rule("fuzzy_domain", "target.com", true), rule("cidr", "2001:db8::/32", true), rule("cidr", "10.0.0.0/8", true))
		if d := EvaluateConnectGate(nil, allow, spellingOwned(), c.host); !d.Allowed {
			t.Errorf("without a block rule %q was refused: %s", c.host, d.Reason)
		}
		if d := EvaluateConnectGate([]AssetInterceptRule{c.block}, allow, spellingOwned(), c.host); d.Allowed {
			t.Errorf("block %s %q: %q was allowed", c.block.Kind, c.block.Pattern, c.host)
		}
	}
	// The asset gate shares the matching: an asset spelled with a trailing dot is blocked as well.
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("exact_domain", "admin.target.com", true)}, []string{"admin.target.com."}, nil, nil); !ok {
		t.Error("exact_domain did not match the fully qualified spelling of its name")
	}
}

func TestConnectGateOpensIPv6Literals(t *testing.T) {
	for _, c := range []struct {
		host  string
		allow AssetInterceptRule
		want  bool
	}{
		{"fd00::5", rule("cidr", "fd00::/8", true), true},
		{"[fd00::5]", rule("cidr", "fd00::/8", true), true},
		{"::ffff:10.0.0.5", rule("cidr", "10.0.0.0/24", true), true},
		{"2001:db8::1", rule("exact_ip", "2001:db8::1", true), true}, // ownership verified
		{"2001:DB8:0:0::1", rule("cidr", "2001:db8::/32", true), true},
		{"2001:db8::2", rule("cidr", "2001:db8::/32", true), false}, // public, not owned
		{"fe80::1", rule("cidr", "fd00::/8", true), false},          // outside the allow rule
	} {
		d := EvaluateConnectGate(nil, allowRules(c.allow), spellingOwned(), c.host)
		if d.Allowed != c.want {
			t.Errorf("%q with allow %s %q: allowed = %v (%s), want %v", c.host, c.allow.Kind, c.allow.Pattern, d.Allowed, d.Reason, c.want)
		}
	}
	// An allow rule's URL with an IPv6 host opens that host too.
	if d := EvaluateConnectGate(nil, allowRules(rule("exact_url", "http://[fd00::5]:8080/app", true)), nil, "fd00::5"); !d.Allowed {
		t.Errorf("exact_url on an IPv6 host refused its own host: %s", d.Reason)
	}
}

func TestNormalizeHostSpellings(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"Admin.Target.COM.", "admin.target.com"},
		{"admin.target.com:443", "admin.target.com"},
		{"ａｄｍｉｎ.target.com", "admin.target.com"},
		{"bücher.example", "xn--bcher-kva.example"},
		{"[2001:DB8:0:0::1]", "2001:db8::1"},
		{"[2001:db8::1]:8443", "2001:db8::1"},
		{"::ffff:10.0.0.5", "10.0.0.5"},
		{"admin.target.com..", ""}, // not a name a resolver reads
		{"a‍.example", ""},         // IDNA refuses a lone joiner
		{"", ""},
	} {
		if got := normalizeHost(c.in); got != c.want {
			t.Errorf("normalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestOwnershipCoversEquivalentIPSpellings(t *testing.T) {
	owned := OwnedTargets{verified("ip", "2001:db8:0:0::7", "http", time.Hour)} // stored before IPs were normalized
	for _, h := range []string{"2001:db8::7", "2001:DB8::7", "[2001:db8::7]:443"} {
		if !owned.Covers(h) {
			t.Errorf("Covers(%q) = false; the ownership of the same address was verified", h)
		}
	}
}

func TestValidateOwnershipTargetKeepsDomainsASCII(t *testing.T) {
	// Normalizing names with IDNA for the gates does not widen what can be registered.
	for _, v := range []string{"bücher.example.com", "ｅxample.com"} {
		if _, err := validateOwnershipTarget("domain", v, "dns"); err == nil {
			t.Errorf("domain %q was accepted", v)
		}
	}
	if v, err := validateOwnershipTarget("ip", "2001:DB8:0:0::7", "http"); err != nil || v != "2001:db8::7" {
		t.Errorf("ip = %q, %v; want the standard spelling", v, err)
	}
}

// FuzzConnectGateSpelling: the gate gives a host and its normalized spelling the same answer,
// whatever the rules, and normalizing twice changes nothing.
func FuzzConnectGateSpelling(f *testing.F) {
	for _, s := range []struct {
		host   string
		bk, ak uint8
		bp, ap string
	}{
		{"admin.target.com.", 0, 3, "admin.target.com", "target.com"},
		{"ADMIN.target.com", 2, 3, "https://admin.target.com/", "target.com"},
		{"admin.target.com.", 5, 3, "https://admin.target.com/", "target.com"},
		{"ａdmin.target.com", 3, 3, "admin", "target.com"},
		{"fd00::5", 4, 6, "fd00::9", "fd00::/8"},
		{"[2001:DB8::1]", 1, 6, "2001:db8::1", "2001:db8::/32"},
		{"::ffff:10.0.0.5", 1, 6, "10.0.0.5", "10.0.0.0/8"},
		{"www.target.com..", 0, 3, "x", "target.com"},
	} {
		f.Add(s.host, s.bk, s.ak, s.bp, s.ap)
	}
	kinds := []string{"exact_domain", "exact_ip", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "cidr"}
	f.Fuzz(func(t *testing.T, host string, bk, ak uint8, bp, ap string) {
		n := normalizeHost(host)
		if again := normalizeHost(n); again != n {
			t.Fatalf("normalizeHost is not stable: %q -> %q -> %q", host, n, again)
		}
		block := []AssetInterceptRule{rule(kinds[int(bk)%len(kinds)], bp, true)}
		allow := allowRules(rule(kinds[int(ak)%len(kinds)], ap, true))
		owned := spellingOwned()
		if n != "" && !strings.HasSuffix(n, ".onion") {
			owned = append(owned, verified("domain", n, "dns", time.Hour))
		}
		a := EvaluateConnectGate(block, allow, owned, host)
		b := EvaluateConnectGate(block, allow, owned, n)
		if a != b {
			t.Errorf("%q and its normalized spelling %q differ: %+v vs %+v (block %v, allow %v)", host, n, a, b, block, allow)
		}
	})
}
