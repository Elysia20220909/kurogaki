package evidence

import (
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// OpenBody の side の検証エラーは、HTTP の応答（evidenceError）とエージェントの道具の結果
// （get_finding_traffic）の両方に返る。Error() は原文のまま、画面の文言だけを日本語にする。
func TestOpenBodySideErrorSplitsAgentAndDisplayText(t *testing.T) {
	_, _, err := (&Store{}).OpenBody(db.TrafficEvidenceSnapshot{}, "bogus")
	if err == nil {
		t.Fatal("side=bogus でエラーになりません")
	}
	if got, want := err.Error(), "side 必须为 request 或 response"; got != want {
		t.Fatalf("Error() = %q, エージェント向けの原文 %q から変わっています", got, want)
	}
	shown := locale.Display(err)
	localetest.Assert(t, "open_body_side", shown)
	kana := false
	for _, r := range shown {
		kana = kana || unicode.In(r, unicode.Hiragana, unicode.Katakana)
	}
	if !kana {
		t.Fatalf("画面の文言にかながありません: %q", shown)
	}
}
