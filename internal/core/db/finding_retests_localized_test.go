package db

import (
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"testing"
)

// assertRetestReasonJapanese は再検証理由の定数が日本語の文字を含み、ハングルと簡体字だけの字がないことを
// 断定する（F9）。FinishFindingRetest・RecoverFindingRetests の SQL リテラル位置に定数として
// 連結するので、定数をピン留めすればパネルに見えるユーザー文言も一緒に守られる。
func assertRetestReasonJapanese(t *testing.T, name, s string) {
	t.Helper()
	if s == "" {
		t.Fatalf("%s: 空文字列", name)
	}
	localetest.Fatal(t, name, s)
}

// TestFindingRetestReasonsLocalized は finding_retests.error 列に保存され、再検証パネル
// （finding-retest-panel）の item.error として見える終結理由の二つの定数が日本語であることを断定する。
// server/conversations.go の兄弟理由（convRetest*）と同じ列・パネルなので、どちらか片方だけが
// 日本語だと同じパネルで言語が混ざる。
func TestFindingRetestReasonsLocalized(t *testing.T) {
	assertRetestReasonJapanese(t, "retestNoConclusionReason", retestNoConclusionReason)
	assertRetestReasonJapanese(t, "retestServiceRestartReason", retestServiceRestartReason)
}
