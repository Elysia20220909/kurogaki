package db

import (
	"fmt"
	"math/rand"
	"net"
	"testing"
	"testing/quick"
	"time"
)

// PR #55: Pure property tests for EvaluateConnectGate (zero enabled allow rules
// always denies every host) and EvaluateAssetGate (block rule always dominates
// allow rule; unmatched allow rule denies).

func genPBTAssetHost(r *rand.Rand) string {
	switch r.Intn(5) {
	case 0:
		return fmt.Sprintf("sub%d.app%d.example.test", r.Intn(100), r.Intn(100))
	case 1:
		return fmt.Sprintf("10.%d.%d.%d", r.Intn(256), r.Intn(256), 1+r.Intn(254))
	case 2:
		return fmt.Sprintf("192.168.%d.%d", r.Intn(256), 1+r.Intn(254))
	case 3:
		return fmt.Sprintf("203.0.113.%d", 1+r.Intn(254))
	default:
		return fmt.Sprintf("2001:db8::%x", 1+r.Intn(0xffff))
	}
}

func TestEvaluateConnectGateZeroAllowRulesProperty(t *testing.T) {
	kinds := []string{"exact_domain", "exact_ip", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "cidr"}
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(5501)),
	}
	prop := func(seed int64, disabledCount uint8, blockCount uint8) bool {
		r := rand.New(rand.NewSource(seed))
		host := genPBTAssetHost(r)

		// Build allowRules with 0 enabled rules (empty or all disabled, even matching host).
		allow := make([]AssetInterceptRule, int(disabledCount%6))
		for i := range allow {
			pat := host
			k := kinds[r.Intn(len(kinds))]
			if k == "cidr" {
				pat = "0.0.0.0/0"
			} else if k == "exact_url" || k == "fuzzy_url" {
				pat = "https://" + host + "/"
			}
			allow[i] = AssetInterceptRule{Enabled: false, Kind: k, Pattern: pat}
		}

		// Arbitrary block rules (enabled or disabled).
		block := make([]AssetInterceptRule, int(blockCount%4))
		for i := range block {
			block[i] = AssetInterceptRule{
				Enabled: r.Intn(2) == 0,
				Kind:    kinds[r.Intn(len(kinds))],
				Pattern: genPBTAssetHost(r),
			}
		}

		// Even with verified ownership covering host, 0 enabled allow rules must deny.
		now := time.Now()
		owned := OwnedTargets{
			{Kind: "domain", Value: host, Method: "dns", VerifiedAt: &now},
			{Kind: "ip", Value: host, Method: "http", VerifiedAt: &now},
		}
		dec := EvaluateConnectGate(block, allow, owned, host)
		if dec.Allowed {
			t.Logf("EvaluateConnectGate allowed host %q with 0 enabled allow rules (allow=%+v)", host, allow)
			return false
		}
		if dec.Reason != ErrNoTaskAllowRules.Error() {
			t.Logf("reason = %q, want %q", dec.Reason, ErrNoTaskAllowRules.Error())
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestEvaluateAssetGateBlockDominatesAllowProperty(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(5502)),
	}
	prop := func(seed int64, blockKind uint8) bool {
		r := rand.New(rand.NewSource(seed))
		domain := fmt.Sprintf("host%d.zone%d.internal", r.Intn(500), r.Intn(50))
		ipOctet2 := r.Intn(256)
		ipOctet3 := 1 + r.Intn(254)
		ip := fmt.Sprintf("10.%d.%d.%d", r.Intn(256), ipOctet2, ipOctet3)
		urlStr := fmt.Sprintf("https://%s/api/v%d/items", domain, r.Intn(10))

		domains := []string{domain}
		ips := []string{ip}
		urls := []string{urlStr}

		// Broad allow rules that match all three candidates (RFC1918 + .internal are non-public).
		allow := []AssetInterceptRule{
			{Enabled: true, Kind: "exact_domain", Pattern: domain},
			{Enabled: true, Kind: "exact_ip", Pattern: ip},
			{Enabled: true, Kind: "exact_url", Pattern: urlStr},
			{Enabled: true, Kind: "fuzzy_domain", Pattern: "internal"},
			{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8"},
		}
		now := time.Now()
		owned := OwnedTargets{
			{Kind: "domain", Value: domain, Method: "dns", VerifiedAt: &now},
			{Kind: "ip", Value: ip, Method: "http", VerifiedAt: &now},
		}

		// Construct a matching enabled block rule of each kind.
		var blockRule AssetInterceptRule
		switch blockKind % 7 {
		case 0:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: domain}
		case 1:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "exact_ip", Pattern: ip}
		case 2:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "exact_url", Pattern: urlStr}
		case 3:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "fuzzy_domain", Pattern: domain[:6]}
		case 4:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "fuzzy_ip", Pattern: ip[:6]}
		case 5:
			blockRule = AssetInterceptRule{Enabled: true, Kind: "fuzzy_url", Pattern: "/api/v"}
		case 6:
			parsed := net.ParseIP(ip).To4()
			cidr := fmt.Sprintf("%d.%d.0.0/16", parsed[0], parsed[1])
			blockRule = AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: cidr}
		}

		// Block rule must ALWAYS deny, regardless of allow rules.
		if dec := EvaluateAssetGate([]AssetInterceptRule{blockRule}, allow, owned, domains, ips, urls); dec.Allowed {
			t.Logf("block rule %+v was overridden by allow rules for (%v, %v, %v)", blockRule, domains, ips, urls)
			return false
		}

		// Unmatched enabled allow rule must also deny.
		unmatchedAllow := []AssetInterceptRule{
			{Enabled: true, Kind: "exact_domain", Pattern: "unrelated.other.internal"},
		}
		if dec := EvaluateAssetGate(nil, unmatchedAllow, owned, domains, ips, urls); dec.Allowed {
			t.Logf("asset outside allow rules was allowed: %v %v %v", domains, ips, urls)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestAssetGateRulesZeroAllowRulesPG(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no postgres config (%v)", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTaskWithOptions("pbt-zero-allow", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Assets()
	if _, _, _, err := store.AssetGateRules(task.ID); err != ErrNoTaskAllowRules {
		t.Fatalf("AssetGateRules(task without allow rules) err = %v, want ErrNoTaskAllowRules", err)
	}
}
