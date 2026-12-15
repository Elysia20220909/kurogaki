package notify

import (
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// このファイルは F4 ③（メール本文・HTML テンプレート）の日本語化を回帰から守る。
// html.go のラベルと email.go の検証エラーが中国語に戻れば捉える。
// ヘルパー hasHan・assertJapanese は notify_localized_test.go にある（同じパッケージ）。
//
// データ（件名・種類・資産・概要）はすべて ASCII にする。そうすれば「出力全体が漢字 0」
// という断定が、コンテンツではなく骨格ラベルの回帰だけを正確に捉えられる。深刻度・状態の
// ラベルは F4 ①ですでに日本語なので、簡体字だけの字を含まず、断定を通過する。

// TestHTMLItemLabelsLocalized は単件メール本文のすべてのラベル分岐をオンにしたあと、
// 骨格が日本語で中国語の漢字がないことを確認する。
func TestHTMLItemLabelsLocalized(t *testing.T) {
	m := Message{
		HomeURL: "https://example.com/panel",
		Items: []Item{{
			Name:       "sqli-login", // Title() = Name
			VulnClass:  "injection",  // Title() と異なるときだけ種類の行が描画される
			Severity:   "high",       // SeverityLabel の結果は日本語（簡体字だけの字はない）
			Summary:    "login form is injectable",
			Assets:     []string{"host-a.example.com"},
			DetailURL:  "https://example.com/f/1",
			FromStatus: "pending", // IsStatusChange()=true → 状態変更の行
			ToStatus:   "fixed",
		}},
	}
	out := htmlBody(m, 0)
	if hasHan(out) {
		t.Errorf("メール本文に簡体字が残っています:\n%s", out)
	}
	for _, want := range []string{
		locale.T("状態変更"), locale.T("種類"), locale.T("資産"), locale.T("概要"), locale.T("詳細を見る"), locale.T("プラットフォームで全体を見る"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("メール本文に %q ラベルがありません:\n%s", want, out)
		}
	}
}

// TestHTMLBatchIntroLocalized は複数件（digest）前文の二つの分岐（時間窓の有無）が
// 日本語で描画されることを確認する。
func TestHTMLBatchIntroLocalized(t *testing.T) {
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	withWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 30, Items: items})
	assertJapanese(t, "htmlBatchIntro(時間窓)", withWindow)
	for _, want := range []string{locale.T("直近30分間"), locale.T("新規脆弱性"), locale.T("2件")} {
		if !strings.Contains(withWindow, want) {
			t.Errorf("時間窓の前文に %q がありません: %q", want, withWindow)
		}
	}

	noWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 0, Items: items})
	assertJapanese(t, "htmlBatchIntro(時間窓なし)", noWindow)
	if !strings.Contains(noWindow, locale.T("新規脆弱性 2件")) {
		t.Errorf("時間窓のない前文は %q を含むべきです: %q", locale.T("新規脆弱性 2件"), noWindow)
	}
	if strings.Contains(noWindow, locale.T("分間")) {
		t.Errorf("時間窓がないのに『分間』が入っています: %q", noWindow)
	}
}

// TestEmailValidateLocalized は SMTP 設定の検証エラー四種が日本語で、
// 各エラーがどのフィールドの問題かを伝えることを確認する。このメッセージは通知チャネルを
// 設定するユーザーにそのまま表示される。
func TestEmailValidateLocalized(t *testing.T) {
	cases := []struct {
		name   string
		cfg    map[string]any
		substr string
	}{
		{"サーバーアドレス欠落", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}, "SMTP"},
		{"ポート範囲外", map[string]any{"host": "h"}, locale.T("ポート")},
		{"送信者欠落", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}, locale.T("差出人")},
		{"宛先欠落", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}, locale.T("宛先")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := (emailChannel{}).Validate(tc.cfg)
			if err == nil {
				t.Fatalf("検証は失敗すべきです: %v", tc.cfg)
			}
			assertJapanese(t, "Validate("+tc.name+")", err.Error())
			if !strings.Contains(err.Error(), tc.substr) {
				t.Errorf("エラーメッセージに %q があるべきです。受け取った値 %q", tc.substr, err.Error())
			}
		})
	}
}
