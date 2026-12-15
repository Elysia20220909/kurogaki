package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// agentTextCase は、画面とエージェントの両方に返るエラー 1 つ分の期待である。
type agentTextCase struct {
	name  string
	err   error
	agent string // エージェントが読む Error()。原文のまま 1 バイトも変えない。
}

// assertAgentTextSplit は、Error() が原文と 1 バイトも違わず、locale.Display が日本語になることを確かめる。
func assertAgentTextSplit(t *testing.T, cases []agentTextCase) {
	t.Helper()
	for _, c := range cases {
		if c.err == nil {
			t.Errorf("%s: エラーを期待しましたが nil でした", c.name)
			continue
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.name, got, c.agent)
		}
		shown := locale.Display(c.err)
		localetest.Assert(t, c.name, shown)
		if !hasKana(shown) {
			t.Errorf("%s: 画面の文言にかながありません: %q", c.name, shown)
		}
	}
}

func scopeErr(input ScopeInput) error {
	_, err := ParseScopeInput(input)
	return err
}

func autoScopeErr(line string) error {
	_, err := ParseAutoScopeLine(line)
	return err
}

func scopeLineErr(line string) error {
	_, err := ParseScopeLine(line)
	return err
}

// 範囲の解析のエラーは、画面（企業・タスクの範囲の API）とエージェントの道具（add_scope・
// add_task_scope）の両方に返る。DB は使わない。
func TestScopeParseErrorsSplitAgentAndDisplayText(t *testing.T) {
	assertAgentTextSplit(t, []agentTextCase{
		{"kind_mismatch", scopeErr(ScopeInput{Kind: "ip", Value: "example.com"}), `"example.com" 不是有效的 ip 范围`},
		{"icp_empty", scopeErr(ScopeInput{Kind: "icp", Value: " "}), "ICP 不能为空"},
		{"keyword_empty", scopeErr(ScopeInput{Kind: "keyword", Value: " "}), "企业关键词不能为空"},
		{"unknown_kind", scopeErr(ScopeInput{Kind: "bogus", Value: "x"}), "不支持的范围类型: bogus"},
		{"auto_empty", autoScopeErr("  "), "空行"},
		{"auto_bad_cidr", autoScopeErr("10.0.0.1/99"), "无效 CIDR: 10.0.0.1/99"},
		{"auto_bad_ip", autoScopeErr("999.1.1.1"), "无效 IP: 999.1.1.1"},
		{"line_empty", scopeLineErr(""), "空行"},
		{"line_wide_v4", scopeLineErr("10.0.0.0/8"), "网段过宽(IPv4 需 >= /16): 10.0.0.0/8"},
		{"line_wide_v6", scopeLineErr("2001::/16"), "网段过宽(IPv6 需 >= /32): 2001::/16"},
		{"line_unrecognized", scopeLineErr("bad host!"), "无法识别为有效域名/IP/CIDR: bad host!"},
		{"line_bad_ip", scopeLineErr("999.1.1.1"), "无效 IP: 999.1.1.1"},
		{"line_ip_range", scopeLineErr("1.2.3.4-1.2.3.9"), "IP 段请用 CIDR 表示(如 1.2.3.0/24): 1.2.3.4-1.2.3.9"},
		{"line_bare_tld", scopeLineErr("co.uk"), "不能用裸 TLD 作为范围: co.uk"},
		{"onion_scope", scopeErr(ScopeInput{Kind: "domain", Value: "abcdefghijklmnop.onion"}), "不允许将 .onion（Tor 隐藏服务）加入范围：无法确认其归属或授权"},
	})
}

// parseScopeInputs は、1 行ごとのエラーを「入力値: 原因」の形にする。エージェント（add_scope の
// errors）には従来の fmt.Sprintf("%s: %v") と同じ文字列を、画面には原因を日本語にした文言を返す。
func TestParseScopeInputsSplitsAgentAndDisplayText(t *testing.T) {
	rules, invalid, errs := parseScopeInputs([]ScopeInput{
		{Kind: "domain", Value: "example.com"},
		{Kind: "domain", Value: "co.uk"},
	})
	if len(rules) != 1 || invalid != 1 || len(errs) != 1 {
		t.Fatalf("rules=%d invalid=%d errs=%v", len(rules), invalid, errs)
	}
	wantAgent := fmt.Sprintf("%s: %v", "co.uk", errors.New("不能用裸 TLD 作为范围: co.uk"))
	assertAgentTextSplit(t, []agentTextCase{
		{"scope_line", errs[0], wantAgent},
	})
	if shown := locale.Display(errs[0]); !strings.HasPrefix(shown, "co.uk: ") {
		t.Errorf("画面の文言の先頭に入力値がありません: %q", shown)
	}
	// エージェント（AddScope / AddScopeInputs）が受け取る []string は原文のままである。
	agentMsgs := errorStrings(errs)
	if len(agentMsgs) != 1 || agentMsgs[0] != wantAgent {
		t.Errorf("errorStrings = %q, want [%q]", agentMsgs, wantAgent)
	}
}

// 企業範囲の入力長検証・無効ルール拒否・帰属再計算エラーは、画面（/api/companies*）と
// エージェント（add_company_scope）の両方に届く。Error() と Message は原文のまま、
// locale.Display だけを日本語にし、CompanyScopeValidationError と %w の鎖を保つ。
func TestCompanyScopeValidationAndRecomputeErrorsSplitAgentAndDisplayText(t *testing.T) {
	overRaw := strings.Repeat("a", MaxCompanyScopeRawRunes+1)
	overVal := strings.Repeat("b", MaxCompanyScopeValueRunes+1)

	boundsErr := ValidateCompanyScopeInputBounds([]ScopeInput{{Kind: "keyword", Value: overRaw}})
	parsedRawErr := validateParsedScopeBounds([]ParsedScope{{Kind: "keyword", Raw: overRaw}})
	parsedValErr := validateParsedScopeBounds([]ParsedScope{{Kind: "keyword", Value: overVal}})
	_, invalid, updateValidationErrs, updateInvalidErr := (&CompanyStore{}).UpdateScopeInputsChecked(
		1, []ScopeInput{{Kind: "domain", Value: "co.uk"}}, "test",
	)
	if invalid != 1 || len(updateValidationErrs) != 1 {
		t.Fatalf("UpdateScopeInputsChecked invalid=%d errs=%v", invalid, updateValidationErrs)
	}

	for name, err := range map[string]error{
		"input_bounds":  boundsErr,
		"parsed_raw":    parsedRawErr,
		"parsed_value":  parsedValErr,
		"update_reject": updateInvalidErr,
	} {
		var validationErr *CompanyScopeValidationError
		if !errors.As(err, &validationErr) {
			t.Fatalf("%s: errors.As(*CompanyScopeValidationError) = false: %v", name, err)
		}
	}

	cause := errors.New("boom")
	addRecomputeErr := addScopeRecomputeAttributionErr(cause)
	updateRecomputeErr := updateScopeRecomputeAttributionErr(cause)
	if !errors.Is(addRecomputeErr, cause) || !errors.Is(updateRecomputeErr, cause) {
		t.Fatalf("再計算エラーが元の原因を %%w で包んでいません: add=%v update=%v", addRecomputeErr, updateRecomputeErr)
	}

	assertAgentTextSplit(t, []agentTextCase{
		{"input_bounds", boundsErr, fmt.Sprintf("企业范围第 %d 条原始值过长: 最多 %d 个字符", 1, MaxCompanyScopeRawRunes)},
		{"parsed_raw", parsedRawErr, fmt.Sprintf("企业范围第 %d 条原始值过长: 最多 %d 个字符", 1, MaxCompanyScopeRawRunes)},
		{"parsed_value", parsedValErr, fmt.Sprintf("企业范围第 %d 条规范化值过长: 最多 %d 个字符", 1, MaxCompanyScopeValueRunes)},
		{"update_reject", updateInvalidErr, "企业范围包含 1 条无效规则，未覆盖原有范围"},
		{"update_item", updateValidationErrs[0], "co.uk: 不能用裸 TLD 作为范围: co.uk"},
		{"add_recompute", addRecomputeErr, "重新计算企业归属失败: boom"},
		{"update_recompute", updateRecomputeErr, "重新计算企业归属失败: boom"},
	})
}

// AddAgentScope の検証エラーは、画面（POST /api/tasks/{id}/scope）とエージェントの道具
// （add_task_scope）の両方に返る。DB に触れる前に返るものと、企業未発見エラーを確かめる。
func TestAddAgentScopeErrorsSplitAgentAndDisplayText(t *testing.T) {
	store := &AssetStore{}
	add := func(taskID int64, kind, value string) error {
		_, err := store.AddAgentScope(taskID, kind, value, "", "agent")
		return err
	}
	assertAgentTextSplit(t, []agentTextCase{
		{"task_id_required", add(0, "root_domain", "example.com"), "需要 task_id"},
		{"value_required", add(1, "root_domain", "  "), "value 不能为空"},
		{"onion_scope", add(1, "root_domain", "abcdefghijklmnop.onion"), "不允许将 .onion（Tor 隐藏服务）加入范围：无法确认其归属或授权"},
		{"company_store_disabled", add(1, "company", "acme"), "company store 未启用"},
		{"company_not_found", companyNotFoundScopeErr("acme"), "company 不存在: acme（先用 list_companies 确认，或建好企业）"},
		{"bad_root_domain", add(1, "root_domain", ":"), "无效根域: :"},
		{"bad_subdomain", add(1, "subdomain", ":"), "无效子域: :"},
		{"bad_ip", add(1, "ip", "not-an-ip"), "无效 ip/cidr: not-an-ip"},
		{"bad_cidr", add(1, "cidr", "1.2.3.4/99"), "无效 ip/cidr: 1.2.3.4/99"},
		{"unknown_kind", add(1, "bogus", "x"), "不支持的 kind: bogus（company/root_domain/subdomain/ip/cidr/icp/keyword）"},
	})
}

// RegisterTaskAssetScopes のエラーは HTTP の応答（POST /api/tasks/{id}/assets）にだけ出る。
// 範囲の解析エラーや上限エラーを包むときも、画面には日本語を出し、errors.Is の判定は変えない。
func TestRegisterTaskAssetScopesInvalidScopeIsJapanese(t *testing.T) {
	_, err := (&AssetStore{}).RegisterTaskAssetScopes(1, []ScopeInput{
		{Kind: "domain", Value: "example.com"},
		{Kind: "domain", Value: "co.uk"},
	})
	if !errors.Is(err, ErrTaskAssetInvalid) {
		t.Fatalf("err = %v, ErrTaskAssetInvalid を包んでいません", err)
	}
	msg := err.Error()
	localetest.Assert(t, "task_asset_scope_invalid", msg)
	if !hasKana(msg) || !strings.Contains(msg, "2") || !strings.Contains(msg, "co.uk") {
		t.Errorf("何件目のどの値かが日本語で分かりません: %q", msg)
	}

	_, boundsErr := (&AssetStore{}).RegisterTaskAssetScopes(1, []ScopeInput{
		{Kind: "keyword", Value: strings.Repeat("a", MaxCompanyScopeRawRunes+1)},
	})
	if !errors.Is(boundsErr, ErrTaskAssetInvalid) {
		t.Fatalf("boundsErr = %v, ErrTaskAssetInvalid を包んでいません", boundsErr)
	}
	localetest.Assert(t, "task_asset_scope_bounds", boundsErr.Error())
	if !hasKana(boundsErr.Error()) {
		t.Errorf("上限エラーにかながありません: %q", boundsErr.Error())
	}

	invalidIPErr := fmt.Errorf(errTaskAssetInvalidIPFmt, ErrTaskAssetInvalid, "999.1.1.1")
	if !errors.Is(invalidIPErr, ErrTaskAssetInvalid) {
		t.Fatalf("invalidIPErr = %v, ErrTaskAssetInvalid を包んでいません", invalidIPErr)
	}
	localetest.Assert(t, "task_asset_invalid_ip", invalidIPErr.Error())
	if !hasKana(invalidIPErr.Error()) || !strings.Contains(invalidIPErr.Error(), "999.1.1.1") {
		t.Errorf("無効 IP エラーが日本語で分かりません: %q", invalidIPErr.Error())
	}
}

func dslErr(dsl string) error {
	return ValidateDSL(dsl)
}

func dslLeafErr(e Expr) error {
	_, _, err := buildDSLWhere(leafNode(e))
	return err
}

// 資産の DSL のエラーは、画面（GET /api/assets?dsl=）とエージェントの道具（query_assets）の
// 両方に返る。DB は使わない。字句解析が既知のフィールドと演算子しか通さないため、
// 未知のフィールドと数値のフィールドの演算子は、式を直接組み立てて確かめる。
func TestAssetDSLErrorsSplitAgentAndDisplayText(t *testing.T) {
	assertAgentTextSplit(t, []agentTextCase{
		{"missing_rparen", dslErr("(a"), "DSL 语法错误：缺少右括号 ')'"},
		{"incomplete", dslErr("a AND"), "DSL 语法错误：表达式不完整"},
		{"unexpected_token", dslErr(")"), "DSL 语法错误：意外的 token 'RPAREN'"},
		{"unexpected_content", dslErr("a )"), "DSL 语法错误：意外的内容 'RPAREN'"},
		{"task_id_int", dslErr("task_id=x"), "task_id 需要整数值: x"},
		{"company_id_int", dslErr("company_id=x"), "company_id 需要整数值: x"},
		{"numeric_int", dslErr("port=x"), "字段 port 需要整数值: x"},
		{"numeric_op", dslLeafErr(Expr{Field: "port", Op: "~", Value: "1"}), "字段 port 不支持运算符 ~"},
		{"array_op", dslErr("tech>1"), "数组字段 tech 不支持运算符 >"},
		{"string_op", dslErr("domain>1"), "字符串字段 domain 不支持运算符 >"},
		{"unknown_field", dslLeafErr(Expr{Field: "nope", Op: "=", Value: "1"}), "未知字段: nope"},
	})
}

// 探索の制約の kind の検証は、画面（制約の API）とエージェントの道具（add_constraint）の
// 両方に返る。DB に触れる前に返る。
func TestConstraintKindErrorSplitsAgentAndDisplayText(t *testing.T) {
	store := &ExplorationStore{}
	_, addErr := store.AddConstraint("bogus", "text", "human")
	updateErr := store.UpdateConstraint(1, "bogus", "text")
	assertAgentTextSplit(t, []agentTextCase{
		{"add_constraint_kind", addErr, "kind 必须是 allow 或 deny"},
		{"update_constraint_kind", updateErr, "kind 必须是 allow 或 deny"},
	})
}

// 証跡のスナップショットのハッシュの不一致は、証跡の保存（report_finding・bind_finding_traffic と
// その HTTP の応答）に返る。トランザクションに触れる前に返る。
func TestEvidenceSnapshotHashMismatchSplitsAgentAndDisplayText(t *testing.T) {
	assertAgentTextSplit(t, []agentTextCase{
		{"snapshot_hash_mismatch", InsertEvidenceSnapshotTx(nil, TrafficEvidenceSnapshot{ID: "x"}), "证据快照元数据哈希不匹配"},
	})
}
