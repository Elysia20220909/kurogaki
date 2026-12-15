package intercept

import (
	"context"
	"encoding/json"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// reviewHasKana は、ひらがなかカタカナがあるかを返す。共通の判定（localetest）は、日本語と共通の
// 漢字だけで書かれた中国語（「目标不存在」など）を見分けられないので、かなも確かめる。
func reviewHasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

// 道具の引数が JSON として読めないとき、判定のモデルは呼ばれず、このエラーが承認の理由として
// 承認の画面に出る（Review が msgReviewContextIncomplete の後ろにつなぐ）。エージェントには、
// 承認の結果を伝える決まった文言だけが返るので、この文言は画面にだけ出る。
func TestBuildReviewInputInvalidArgumentsLocalized(t *testing.T) {
	_, err := BuildReviewInput(context.Background(), "bash", json.RawMessage(`{"command":`))
	if err == nil {
		t.Fatal("読めない引数はエラーになるはずです")
	}
	localetest.Assert(t, "BuildReviewInput", err.Error())
	if !reviewHasKana(err.Error()) {
		t.Errorf("かながありません: %q", err.Error())
	}
}
