package db

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
)

// 资产拦截规则的匹配/执行层。asset_intercept.go 只负责规则存储，这里负责把
// 「目标资产」的域名/IP/URL 与启用中的规则做匹配。供 agent 工具（add_intent、
// insert_assets）在下发意图 / 插入资产前调用，命中则拒绝。

// AssetInterceptKindLabel 返回 kind 的中文标签，用于给 agent 的说明消息。
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "域名(全等)"
	case "exact_ip":
		return "IP(全等)"
	case "exact_url":
		return "URL(全等)"
	case "fuzzy_domain":
		return "域名(模糊)"
	case "fuzzy_ip":
		return "IP(模糊)"
	case "fuzzy_url":
		return "URL(模糊)"
	case "cidr":
		return "CIDR 网段"
	}
	return kind
}

// Reason 返回一条可读的命中原因，形如：命中资产拦截规则 [域名(模糊): .gov.cn]（备注）。
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("命中资产拦截规则 [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += "（" + note + "）"
	}
	return s
}

// matchOne 判断单条启用规则是否命中给定的域名/IP/URL 候选串，返回命中的具体值。
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		for _, d := range domains {
			if strings.EqualFold(strings.TrimSpace(d), p) || sameSpelledHost(d, p) {
				return d, true
			}
		}
	case "exact_ip":
		for _, ip := range ips {
			if strings.TrimSpace(ip) == p || sameSpelledHost(ip, p) {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p || sameSpelledURL(u, p) {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := strings.ToLower(p)
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		lp := strings.ToLower(p) // IPv6 hex digits come in either case
		for _, ip := range ips {
			if ip != "" && strings.Contains(strings.ToLower(ip), lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if pip := net.ParseIP(strings.TrimSpace(ip)); pip != nil && ipnet.Contains(pip) {
				return ip, true
			}
		}
	}
	return "", false
}

// sameSpelledHost reports whether a and b are two spellings of one host (see canonicalHost).
func sameSpelledHost(a, b string) bool {
	c := canonicalHost(a)
	return c != "" && c == canonicalHost(b)
}

// sameSpelledURL reports whether a and b are one URL with their hosts spelled differently.
func sameSpelledURL(a, b string) bool {
	c := canonicalURL(a)
	return c != "" && c == canonicalURL(b)
}

// canonicalURL is raw with its scheme and host in canonical spelling, or "" when raw has no
// readable host.
func canonicalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	h := canonicalHost(u.Hostname())
	if h == "" {
		return ""
	}
	u.Host = hostPort(h, u.Port())
	return u.String()
}

// hostPort joins a canonical host and an optional port as a URL's host, bracketing an IPv6 address.
func hostPort(host, port string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return host
}

// MatchAssetInterceptRules 返回第一条命中给定 域名/IP/URL 候选串的启用规则，及命中的具体值。
// 供 insert_assets 用原始输入（尚未落库的 assetInputItem）匹配。
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates 提取一个已落库资产用于拦截匹配的 域名/IP/URL 候选串。
// URL 的 host 会被拆出并归类，使「只带 URL」的服务类资产也能被 域名/IP 规则命中。
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel 返回资产的简短标识，用于给 agent 的说明消息。
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("资产#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule 判断规则集里是否存在任一启用规则。
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision 是「先拦截后允许」闸门对一组候选串的判定结果。
type AssetGateDecision struct {
	Allowed bool
	Reason  string // 被拒原因（不含资产标识）；Allowed=true 时为空
}

// EvaluateAssetGate 执行任务级闸门判定：
//  1. 命中任一启用的 blockRules → 拒绝（拦截原因）。
//  2. 否则若 allowRules 存在启用项且都不命中 → 拒绝（不在允许范围）。
//  3. 公开的目标还须已确认所有（owned，RFC 0002 段階 4）：只有「命中允许规则且非公开或已确认所有」
//     的候选串才能放行；且资产指向的其他公开目标也须已确认所有（见 OwnedTargets.coversPublic）。
//  4. 否则放行。
//
// allowRules 为空/无启用项时，允许闸门不生效（即不启用白名单，全部放行），
// 避免「未配置允许规则」把所有资产挡掉。任务的闸门由 AssetGateRules 保证一定带允许规则。
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, owned OwnedTargets, domains, ips, urls []string) AssetGateDecision {
	// Tor hidden services first (package torpolicy's fixed floor), in code rather than as a rule,
	// so no allow rule can open them. HostIsOnion reads a bare host and a full URL alike.
	for _, candidate := range append(append([]string{}, domains...), urls...) {
		if torpolicy.HostIsOnion(candidate) {
			return AssetGateDecision{Allowed: false, Reason: onionRefusal}
		}
	}
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: notAllowedRefusal}
		}
		// Each candidate on its own, so a fuzzy rule cannot open an unowned name by also
		// matching an owned one on the same asset; and no unowned public target may ride along.
		if !allowedOwnedCandidate(allowRules, owned, domains, ips, urls) || !owned.coversPublic(domains, ips, urls) {
			return AssetGateDecision{Allowed: false, Reason: ownershipRefusal}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// allowedOwnedCandidate reports whether some candidate is matched by an allow rule and is either
// not public or covered by a verified ownership.
func allowedOwnedCandidate(allowRules []AssetInterceptRule, owned OwnedTargets, domains, ips, urls []string) bool {
	try := func(d, i, u []string, c string) bool {
		if !owned.permits(c) {
			return false
		}
		_, _, ok := MatchAssetInterceptRules(allowRules, d, i, u)
		return ok
	}
	for _, c := range domains {
		if try([]string{c}, nil, nil, c) {
			return true
		}
	}
	for _, c := range ips {
		if try(nil, []string{c}, nil, c) {
			return true
		}
	}
	for _, c := range urls {
		if try(nil, nil, []string{c}, c) {
			return true
		}
	}
	return false
}

// notAllowedRefusal goes to the agent as the reason when no allow rule matches.
const notAllowedRefusal = "不在任务允许(白名单)范围内，不允许测试"

// ownershipRefusal goes to the agent as the reason, like the other gate reasons.
const ownershipRefusal = "公开的目标须先在平台上确认所有权(DNS TXT 或网站文件)后才允许测试；该目标未确认所有，不允许测试。请停止测试并告知用户"

// onionRefusal goes to the agent as the reason, like the other gate reasons.
const onionRefusal = "Tor 隐藏服务(.onion)不允许测试"

// EvaluateConnectGate judges a task's connection to host (a domain or an IP) for the recording
// proxy, which sees no path when an HTTPS connection opens. So:
//   - a task with no enabled allow rule may connect nowhere;
//   - a URL-kind allow rule allows connecting to its own host;
//   - shortcut: URL-kind block rules with a path are not judged here, only host/IP/CIDR ones —
//     judge the full URL after interception if path-level blocking of traffic is ever needed.
//
// host is judged in its canonical spelling (normalizeHost), so a trailing dot, upper case or a
// Unicode spelling of a blocked name is blocked too (#232). Callers dial the host as given: for a
// name that only changes how the same name is written, and a spelling the resolver does not
// read as that name fails to resolve rather than reaching somewhere else.
func EvaluateConnectGate(blockRules, allowRules []AssetInterceptRule, owned OwnedTargets, host string) AssetGateDecision {
	if !hasEnabledRule(allowRules) {
		return AssetGateDecision{Allowed: false, Reason: ErrNoTaskAllowRules.Error()}
	}
	host = normalizeHost(host)
	if host == "" {
		return AssetGateDecision{Allowed: false, Reason: notAllowedRefusal}
	}
	var domains, ips []string
	if net.ParseIP(host) != nil {
		ips = []string{host}
	} else {
		domains = []string{host}
	}
	urls := []string{"http://" + hostPort(host, "") + "/", "https://" + hostPort(host, "") + "/"}
	for _, r := range allowRules {
		if r.Kind != "exact_url" && r.Kind != "fuzzy_url" {
			continue
		}
		if u, err := url.Parse(strings.TrimSpace(r.Pattern)); err == nil && normalizeHost(u.Hostname()) == host {
			urls = append(urls, r.Pattern)
		}
	}
	return EvaluateAssetGate(blockRules, allowRules, owned, domains, ips, urls)
}

// CheckConnect is the recording proxy's judge (traffic.SetConnectGate): nil when the task may
// connect to host, otherwise the reason. Rules it cannot read refuse the connection.
func (s *AssetStore) CheckConnect(taskID int64, host string) error {
	blockRules, allowRules, owned, err := s.AssetGateRules(taskID)
	if err != nil {
		return err
	}
	if d := EvaluateConnectGate(blockRules, allowRules, owned, host); !d.Allowed {
		return &ScopeDenial{Reason: d.Reason}
	}
	return nil
}

// AssetInterceptHit 描述一个被闸门拒绝的资产（拦截命中 或 不在允许范围）。
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // 可读原因
}

// Describe 返回一条可读的说明：资产信息 + 原因。
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ErrNoTaskAllowRules is what the gate answers for a task nobody gave an enabled allow rule.
// The text goes to the agent as a tool result, so it says what to do next.
var ErrNoTaskAllowRules = errors.New("本任务没有启用的允许(白名单)规则，平台不允许测试任何资产。请停止测试并告知用户：需要先在任务的资产允许规则中添加已授权的目标")

// AssetGateRules loads what the asset gate judges with: block = global ∪ task-level block,
// allow = task-level allow. A read error is returned, never swallowed: a gate that cannot
// read its rules cannot judge, so callers must refuse rather than let assets through.
// A task must carry an enabled allow rule (people write those; agents cannot), so a task
// without one gets ErrNoTaskAllowRules instead of an allow-everything gate. owned is the set of
// verified ownerships (RFC 0002 stage 4), shared by every task.
func (s *AssetStore) AssetGateRules(taskID int64) (block, allow []AssetInterceptRule, owned OwnedTargets, err error) {
	block, err = s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, nil, err
	}
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, nil, nil, err
		}
		if !hasEnabledRule(ta) {
			return nil, nil, nil, ErrNoTaskAllowRules
		}
		block = append(block, tb...)
		allow = ta
	}
	owned, err = s.db.VerifiedOwnerships()
	if err != nil {
		return nil, nil, nil, err
	}
	return block, allow, owned, nil
}

// CheckAssetsIntercept 按 id 载入资产，逐个执行「先拦截后允许」闸门判定，返回所有
// 被拒的资产。拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow（仅本任务）。
// 无 id 时快速返回。用全局 GetByIDs（不受任务范围过滤）以保证拦截不被 scope 削弱。
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, allowRules, owned, err := s.AssetGateRules(taskID)
	if err != nil {
		return nil, err
	}
	// 既无拦截规则、也无启用的允许规则 → 无需判定，全部放行。
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(blockRules, allowRules, owned, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
