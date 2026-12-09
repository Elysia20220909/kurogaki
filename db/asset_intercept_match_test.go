package db

import (
	"testing"
	"time"
)

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"内置模糊政府域名命中", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"模糊教育域名命中", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"全等域名命中大小写不敏感", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"全等域名不命中子域", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"全等IP命中", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"模糊IP前缀命中", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR 命中", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR 不命中", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"全等URL命中", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"模糊URL命中路径", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"禁用规则不命中", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"无规则不命中", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"空pattern不命中", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("命中 = %v, 期望 %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("命中值 = %q, 期望 %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	// 1. 命中拦截规则 → 拒绝（拦截原因优先）。
	if d := EvaluateAssetGate(block, allow, nil, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("命中拦截规则应被拒绝")
	}

	// 2. 未命中拦截、有允许规则但不命中 → 拒绝（不允许）。
	d := EvaluateAssetGate(block, allow, nil, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("有白名单且不命中应被拒绝")
	}
	if d.Reason == "" {
		t.Fatal("拒绝应带原因")
	}

	// 3. 未命中拦截、命中允许规则（公开的目标须已确认所有）→ 放行。
	owned := OwnedTargets{verified("domain", "example.com", "dns", time.Hour)}
	if d := EvaluateAssetGate(block, allow, owned, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("命中白名单应放行")
	}

	// 4. 无允许规则（白名单未启用）→ 未命中拦截即放行。
	if d := EvaluateAssetGate(block, nil, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("无白名单时未命中拦截应放行")
	}

	// 5. 允许规则全部禁用 → 视为白名单未启用，放行。
	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("白名单全禁用时应放行")
	}

	// 6. 拦截优先于允许：同一目标既命中拦截又命中允许 → 拒绝。
	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		nil, []string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("拦截应优先于允许")
	}
}

func TestAssetInterceptCandidates(t *testing.T) {
	// 只带 URL 的服务资产：host 应被拆出并归入域名候选，从而被 fuzzy_domain 命中。
	a := &Asset{Type: "service", URL: "https://portal.beijing.gov.cn:8443/app"}
	domains, _, urls := a.interceptCandidates()
	if len(urls) != 1 || urls[0] != a.URL {
		t.Fatalf("urls = %v", urls)
	}
	found := false
	for _, d := range domains {
		if d == "portal.beijing.gov.cn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("URL host 未拆入域名候选: %v", domains)
	}
	r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}, domains, nil, urls)
	if !ok {
		t.Fatalf("仅带 URL 的政府服务资产应被 fuzzy_domain 命中, rule=%+v", r)
	}

	// URL host 是 IP 时应归入 IP 候选，可被 CIDR 命中。
	b := &Asset{Type: "service", URL: "http://10.1.2.3/x"}
	_, ips, _ := b.interceptCandidates()
	if r, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("cidr", "10.0.0.0/8", true)}, nil, ips, nil); !ok {
		t.Fatalf("URL 中的 IP 应被 CIDR 命中, ips=%v rule=%+v", ips, r)
	}
}

// The proxy sees only a host when a connection opens (HTTPS hides the path), so it judges hosts.
func TestEvaluateConnectGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allowRule := func(kind, pattern string) []AssetInterceptRule {
		r := rule(kind, pattern, true)
		r.Action = "allow"
		return []AssetInterceptRule{r}
	}
	for _, c := range []struct {
		name  string
		allow []AssetInterceptRule
		host  string
		want  bool
	}{
		{"domain rule allows its host", allowRule("exact_domain", "app.example.test"), "app.example.test", true},
		{"domain rule refuses another host", allowRule("exact_domain", "app.example.test"), "other.example.test", false},
		{"cidr rule allows an address inside", allowRule("cidr", "10.0.0.0/8"), "10.1.2.3", true},
		{"cidr rule refuses an address outside", allowRule("cidr", "10.0.0.0/8"), "192.0.2.1", false},
		{"a URL rule allows connecting to its own host", allowRule("exact_url", "https://app.example.test/login"), "app.example.test", true},
		{"a URL rule refuses another host", allowRule("exact_url", "https://app.example.test/login"), "evil.example.test", false},
		{"fuzzy URL rule naming the host allows it", allowRule("fuzzy_url", "app.example.test"), "app.example.test", true},
		{"a block rule wins over an allow rule", allowRule("fuzzy_domain", "gov.cn"), "www.beijing.gov.cn", false},
		{"no allow rule refuses everything", nil, "app.example.test", false},
	} {
		if got := EvaluateConnectGate(block, c.allow, nil, c.host).Allowed; got != c.want {
			t.Errorf("%s: allowed = %v, want %v", c.name, got, c.want)
		}
	}
}

// Tor hidden services are refused in code, not by a rule: no allow rule can open them.
func TestOnionHostsAlwaysRefused(t *testing.T) {
	allowAll := func(kind, pattern string) []AssetInterceptRule {
		r := rule(kind, pattern, true)
		r.Action = "allow"
		return []AssetInterceptRule{r}
	}
	// Allow rules that match every case below, so only the onion check can refuse.
	everything := append(allowAll("fuzzy_domain", "o"), allowAll("fuzzy_url", "o")...)
	for _, c := range []struct {
		name               string
		domains, ips, urls []string
		want               bool
	}{
		{"onion domain", []string{"abcdefexample.onion"}, nil, nil, false},
		{"onion domain, any case and trailing dot", []string{"ABC.Onion."}, nil, nil, false},
		{"onion URL", nil, nil, []string{"http://abcdefexample.onion/login"}, false},
		{"onion URL with a port", nil, nil, []string{"https://abc.onion:8443/"}, false},
		{"a name that only contains the word", []string{"onion.example.test"}, nil, nil, true},
		{"a name that only ends with the letters", []string{"scallion.example.test", "notonion"}, nil, nil, true},
	} {
		if got := EvaluateAssetGate(nil, everything, nil, c.domains, c.ips, c.urls).Allowed; got != c.want {
			t.Errorf("asset gate, %s: allowed = %v, want %v", c.name, got, c.want)
		}
	}
	if EvaluateConnectGate(nil, allowAll("fuzzy_domain", "onion"), nil, "abcdefexample.onion").Allowed {
		t.Error("connect gate allowed an onion host")
	}
	if !EvaluateConnectGate(nil, allowAll("fuzzy_domain", "onion"), nil, "onion.example.test").Allowed {
		t.Error("connect gate refused an ordinary host that an allow rule matches")
	}
}
