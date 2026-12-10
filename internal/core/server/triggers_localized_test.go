package server

import "testing"

// triggers.go のトリガー設定検証エラー文言を日本語のまま維持する回帰防御テスト。
// 日本語判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestTriggerErrorConstantsLocalized は、エラー定数 3 種がすべて日本語であることを断言する。
func TestTriggerErrorConstantsLocalized(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{"no_condition", errTriggerNoCondition},
		{"tool_set_empty", errTriggerToolSetEmpty},
		{"custom_only", errTriggerCustomOnly},
	}
	for _, c := range cases {
		assertJapaneseError(t, c.name, c.msg)
	}
}

// TestValidateTriggerLocalized は validateTrigger 純関数を実際に呼び出し、条件の欠落・ツール
// 未選択の経路が日本語の定数を返し、有効な入力は空文字列を返すことを確認する。この戻り値は
// pgCreateTrigger・pgUpdateTrigger が writeErr(400, msg) でユーザーにそのまま出す。
func TestValidateTriggerLocalized(t *testing.T) {
	if msg := validateTrigger(&triggerReq{}); msg != errTriggerNoCondition {
		t.Fatalf("条件欠落の文言 = %q, 期待 = %q", msg, errTriggerNoCondition)
	}
	if msg := validateTrigger(&triggerReq{OnToolCall: true}); msg != errTriggerToolSetEmpty {
		t.Fatalf("ツール未選択の文言 = %q, 期待 = %q", msg, errTriggerToolSetEmpty)
	}
	if msg := validateTrigger(&triggerReq{OnFinding: true}); msg != "" {
		t.Fatalf("有効な入力の文言 = %q, 期待 = 空文字列", msg)
	}
	if msg := validateTrigger(&triggerReq{OnToolCall: true, ToolNames: []string{"nmap"}}); msg != "" {
		t.Fatalf("有効なツール呼び出しの文言 = %q, 期待 = 空文字列", msg)
	}
}
