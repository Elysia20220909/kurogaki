package server

import "testing"

// asset_intercept.go・task_intercept.go の横取りルール検証器が返す、利用者に見える
// エラー文言を日本語のまま保つ回帰防御テストである。二つの検証器
// （validateAssetInterceptRuleReq・validateTaskInterceptRuleReq）は DB を使わない純粋
// 関数なので、定数のピンに加えて実際のエラー経路を直接呼び、返る文言まで検証する。
// 日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。
// フィールド名と列挙値（pattern・exact_ip・cidr・kind・action・block・allow）はワイヤー識別子なので ASCII の
// まま残り、漢字判定には掛からない。誰かが周りの説明を中国語に戻すと失敗する。
func TestAssetInterceptErrorsLocalized(t *testing.T) {
	// 定数をピンする
	for _, c := range []struct{ label, msg string }{
		{"pattern_empty", errAssetInterceptPatternEmpty},
		{"bad_exact_ip", errAssetInterceptInvalidExactIPFmt},
		{"bad_cidr", errAssetInterceptInvalidCIDRFmt},
		{"bad_kind", errAssetInterceptInvalidKindFmt},
		{"bad_action", errTaskInterceptInvalidAction},
	} {
		assertJapaneseError(t, c.label, c.msg)
	}

	// 実際の経路: validateAssetInterceptRuleReq の四つの拒否分岐
	for _, c := range []struct {
		label string
		req   assetInterceptRuleReq
	}{
		{"empty_pattern", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "   "}},
		{"invalid_exact_ip", assetInterceptRuleReq{Kind: "exact_ip", Pattern: "not-an-ip"}},
		{"invalid_cidr", assetInterceptRuleReq{Kind: "cidr", Pattern: "nonsense"}},
		{"invalid_kind", assetInterceptRuleReq{Kind: "nope", Pattern: "example.com"}},
	} {
		req := c.req
		err := validateAssetInterceptRuleReq(&req)
		if err == nil {
			t.Fatalf("%s: エラーがありません(検証を通過しました)", c.label)
		}
		assertJapaneseError(t, c.label, err.Error())
	}

	// 有効な入力は拒否されない
	okReq := assetInterceptRuleReq{Kind: "cidr", Pattern: "192.168.0.0/16"}
	if err := validateAssetInterceptRuleReq(&okReq); err != nil {
		t.Fatalf("有効な CIDR が拒否されました: %v", err)
	}

	// 実際の経路: validateTaskInterceptRuleReq の action 拒否分岐
	badAction := taskInterceptRuleReq{Action: "nope", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&badAction); err == nil {
		t.Fatalf("bad_action_path: エラーがありません(検証を通過しました)")
	} else {
		assertJapaneseError(t, "bad_action_path", err.Error())
	}

	// action が空なら block を既定値として正規化され、通る
	defaultAction := taskInterceptRuleReq{Action: "", Kind: "exact_domain", Pattern: "example.com"}
	if err := validateTaskInterceptRuleReq(&defaultAction); err != nil {
		t.Fatalf("既定 action の正規化に失敗しました: %v", err)
	}
	if defaultAction.Action != "block" {
		t.Fatalf("既定 action が block に正規化されていません: %q", defaultAction.Action)
	}
}
