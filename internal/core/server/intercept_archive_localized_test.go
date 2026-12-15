package server

import (
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"net/url"
	"testing"
)

// assertJapaneseError fails when msg is empty or is not Japanese by the shared
// localetest rule: Japanese script (kana or kanji) present, no Hangul, and no
// simplified-Chinese-only character. ASCII field names and enums are allowed.
// The other server tests share this helper.
func assertJapaneseError(t *testing.T, label, msg string) {
	t.Helper()
	if msg == "" {
		t.Fatalf("%s: 空のメッセージ", label)
	}
	localetest.Fatal(t, label, msg)
}

// TestInterceptArchiveErrorsLocalized guards the F3 first bundle: every
// user-facing error response produced by the pure validators in intercept.go and
// task_archives.go must be Japanese (Japanese script present, no Hangul, no
// simplified-Chinese-only character). If anyone reverts one of these literals to
// Chinese or Korean, this test fails.
func TestInterceptArchiveErrorsLocalized(t *testing.T) {
	// intercept.go: interceptFilterParams — query-string validation.
	if _, err := interceptFilterParams(url.Values{"status": {"bogus"}}); err == nil {
		t.Fatal("status の検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "filter.status", err.Error())
	}
	if _, err := interceptFilterParams(url.Values{"decision_source": {"bogus"}}); err == nil {
		t.Fatal("decision_source の検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "filter.decision_source", err.Error())
	}

	// intercept.go: validateInterceptRuleReq — each branch isolated by making the
	// earlier fields valid.
	ruleCases := []struct {
		label string
		req   interceptRuleReq
	}{
		{"rule.name", interceptRuleReq{Name: ""}},
		{"rule.match_target", interceptRuleReq{Name: "r", MatchTarget: "bad"}},
		{"rule.match_type", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "bad"}},
		{"rule.pattern_empty", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "string", Pattern: ""}},
		{"rule.action", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "string", Pattern: "p", Action: "bad"}},
		{"rule.regex", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "regex", Pattern: "(", Action: "allow"}},
	}
	for _, tc := range ruleCases {
		err := validateInterceptRuleReq(tc.req)
		if err == nil {
			t.Fatalf("%s: 検証が通ってはいけません", tc.label)
		}
		assertJapaneseError(t, tc.label, err.Error())
	}

	// task_archives.go: normalizeArchiveIDs — batch id validation.
	if _, err := normalizeArchiveIDs(nil); err == nil {
		t.Fatal("空の archive_ids の検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "archive_ids.empty", err.Error())
	}
	tooMany := make([]int64, 101)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	if _, err := normalizeArchiveIDs(tooMany); err == nil {
		t.Fatal("101 件の archive_ids の検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "archive_ids.too_many", err.Error())
	}
	if _, err := normalizeArchiveIDs([]int64{0}); err == nil {
		t.Fatal("0 の archive id の検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "archive_ids.nonpositive", err.Error())
	}

	// task_archives.go: validateArchivePath — package path validation.
	if err := validateArchivePath("/tmp/liminwall-data", ""); err == nil {
		t.Fatal("空の保管パスの検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "archive_path.empty", err.Error())
	}
	if err := validateArchivePath("/tmp/liminwall-data", "/etc/passwd"); err == nil {
		t.Fatal("管理ディレクトリ外のパスの検証が通ってはいけません")
	} else {
		assertJapaneseError(t, "archive_path.outside", err.Error())
	}
}
