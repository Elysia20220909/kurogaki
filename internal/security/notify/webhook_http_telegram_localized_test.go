package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// このファイルは F4 ④⑤（telegram・webhook・共通 HTTP 転送層）の日本語化を回帰から
// 守る。telegram.go のメッセージラベル・バッチ件名、webhook.go の設定検証エラー、
// http.go の転送エラー、そして五チャネルが共有する validateHTTPURL が中国語に
// 戻れば捉える。ヘルパー hasHan・assertJapanese は
// notify_localized_test.go にある（同じパッケージ）。
//
// データ（件名・種類・資産・概要）はすべて ASCII にする。そうすれば「出力全体が漢字 0」
// という断定が、コンテンツではなく骨格ラベルの回帰だけを正確に捉えられる。深刻度・状態の
// ラベルは F4 ①ですでに日本語なので、簡体字だけの字を含まず、断定を通過する。

// TestTelegramItemLabelsLocalized は単件 Telegram メッセージのすべてのラベル分岐をオンにしたあと、
// 骨格が日本語で中国語の漢字がないことを確認する。
func TestTelegramItemLabelsLocalized(t *testing.T) {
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
	out, kept := telegramHTML(m)
	if kept != 1 {
		t.Fatalf("単件メッセージは 1 を報告すべきです。受け取った値 %d", kept)
	}
	if hasHan(out) {
		t.Errorf("Telegram 本文に簡体字が残っています:\n%s", out)
	}
	for _, want := range []string{locale.T("状態変更"), locale.T("種類"), locale.T("資産"), locale.T("概要"), locale.T("詳細を見る")} {
		if !strings.Contains(out, want) {
			t.Errorf("Telegram 本文に %q ラベルがありません:\n%s", want, out)
		}
	}
}

// TestTelegramBatchTitleLocalized はバッチ（digest）件名のあふれ・時間窓の分岐が
// 日本語で描画されることを確認する。markdownTitle と字面まで揃えなければチャネル間で混在が
// 生じる。
func TestTelegramBatchTitleLocalized(t *testing.T) {
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	// あふれあり + 時間窓: 要約・総件数・先頭 N 件・残り・次のメッセージ・直近 N 分間。
	over := telegramBatchTitle(Message{WindowMinutes: 30}, items, 5)
	assertJapanese(t, "telegramBatchTitle(超過)", over)
	for _, want := range []string{locale.T("脆弱性のまとめ · 全5件"), locale.T("先頭の2件のみ表示"), locale.T("残りの3件"), locale.T("次のメッセージ"), locale.T("直近30分間")} {
		if !strings.Contains(over, want) {
			t.Errorf("超過タイトルに %q がありません: %q", want, over)
		}
	}

	// あふれなし + 時間窓なし: 次のメッセージ案内があってはならない。
	full := telegramBatchTitle(Message{}, items, 2)
	assertJapanese(t, "telegramBatchTitle(全件)", full)
	if !strings.Contains(full, locale.T("脆弱性のまとめ · 全2件")) {
		t.Errorf("全件タイトルに『脆弱性のまとめ · 全2件』があるべきです: %q", full)
	}
	if strings.Contains(full, locale.T("次のメッセージ")) {
		t.Errorf("超過していないのに『次のメッセージ』の案内が入っています: %q", full)
	}
}

// TestTelegramValidateLocalized は必須フィールド欠落のエラーが日本語で、どのフィールドが
// 空かを伝えることを確認する。技術用語 Bot Token・Chat ID はそのまま保つ。
func TestTelegramValidateLocalized(t *testing.T) {
	if err := (telegramChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("bot_token の欠落は検証失敗であるべきです")
	} else {
		assertJapanese(t, "telegram Validate(bot_token)", err.Error())
		if !strings.Contains(err.Error(), "Bot Token") {
			t.Errorf("Bot Token の欠落を伝えるべきです: %q", err.Error())
		}
	}
	if err := (telegramChannel{}).Validate(map[string]any{"bot_token": "t"}); err == nil {
		t.Fatal("chat_id の欠落は検証失敗であるべきです")
	} else {
		assertJapanese(t, "telegram Validate(chat_id)", err.Error())
		if !strings.Contains(err.Error(), "Chat ID") {
			t.Errorf("Chat ID の欠落を伝えるべきです: %q", err.Error())
		}
	}
}

// TestWebhookValidateLocalized は汎用 Webhook 設定の検証エラー三種が日本語で、
// 各エラーが問題の原因を伝えることを確認する。
func TestWebhookValidateLocalized(t *testing.T) {
	if err := (webhookChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("url の欠落は検証失敗であるべきです")
	} else {
		assertJapanese(t, "webhook Validate(url)", err.Error())
		if !strings.Contains(err.Error(), locale.T("対象 URL")) {
			t.Errorf("対象 URL の欠落を伝えるべきです: %q", err.Error())
		}
	}
	// 非対応のメソッド: 日本語 + 許可リストの露出。
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "method": "DELETE"}); err == nil {
		t.Fatal("DELETE は検証失敗であるべきです")
	} else {
		assertJapanese(t, "webhook Validate(method)", err.Error())
		if !strings.Contains(err.Error(), "GET/POST/PUT/PATCH") {
			t.Errorf("許可メソッドの一覧を伝えるべきです: %q", err.Error())
		}
	}
	// テンプレート文法エラー: 日本語（包んだ原因は Go テンプレートエラーなので漢字がない）。
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "body_template": "{{"}); err == nil {
		t.Fatal("壊れたテンプレートは検証失敗であるべきです")
	} else {
		assertJapanese(t, "webhook Validate(template)", err.Error())
		if !strings.Contains(err.Error(), locale.T("テンプレート")) {
			t.Errorf("テンプレートエラーであることを伝えるべきです: %q", err.Error())
		}
	}
}

// TestValidateHTTPURLLocalized は五チャネル（telegram・webhook・dingtalk・feishu・wecom）が
// 共有する URL 検証ヘルパーのエラーが日本語かを確認する。このヘルパーが中国語のままだと
// 日本語の接頭辞（「API のアドレスが正しくありません: ...」）と混ざり、日本語と中国語が半々になる。
func TestValidateHTTPURLLocalized(t *testing.T) {
	// 非対応のスキーム。
	if err := validateHTTPURL("ftp://example.com/x"); err == nil {
		t.Fatal("ftp スキームは拒否されるべきです")
	} else {
		assertJapanese(t, "validateHTTPURL(scheme)", err.Error())
		if !strings.Contains(err.Error(), "http") {
			t.Errorf("対応スキーム(http/https)を伝えるべきです: %q", err.Error())
		}
	}
	// ホスト名がない。
	if err := validateHTTPURL("http://"); err == nil {
		t.Fatal("ホストのないアドレスは拒否されるべきです")
	} else {
		assertJapanese(t, "validateHTTPURL(host)", err.Error())
	}
}

// TestHTTPLocalTargetBlockedLocalized はローカル／リンクローカルアドレスの遮断エラーが日本語で、
// 回避方法（環境変数）を伝えることを確認する。
func TestHTTPLocalTargetBlockedLocalized(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "") // 明示的にオフにして遮断経路を通す
	err := blockInternalDial("tcp", "127.0.0.1:25", nil)
	if err == nil {
		t.Fatal("ローカルアドレスは既定で遮断されるべきです")
	}
	assertJapanese(t, "blockInternalDial", err.Error())
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("遮断エラーは回避方法(%s)を伝えるべきです: %q", AllowLocalTargetsEnv, err.Error())
	}
}

// TestHTTPRedactHelpersLocalized はアドレス伏字化（redact）のプレースホルダと転送エラーの
// 「不明なエラー」分岐が日本語かを確認する。
func TestHTTPRedactHelpersLocalized(t *testing.T) {
	if got := redactRequestTarget(""); !strings.Contains(got, locale.T("解釈できません")) {
		t.Errorf("解釈できないアドレスは日本語のプレースホルダであるべきです。受け取った値 %q", got)
	}
	// *url.Error の Err が nil の分岐。
	got := redactTransportError(&url.Error{Op: "Get", URL: "http://api.example", Err: nil})
	if hasHan(got) {
		t.Errorf("転送エラーの伏字結果に漢字が残っています: %q", got)
	}
	if !strings.Contains(got, locale.T("不明なエラー")) {
		t.Errorf("Err が nil なら『不明なエラー』であるべきです。受け取った値 %q", got)
	}
}

// TestHTTPStatusErrorsLocalized は実際の doJSON 往復で、ステータスコード分類（拒否／サーバー
// エラー／制限）のユーザー向けエラーが日本語かを確認する。127.0.0.1 の httptest への
// 転送は既定で遮断されるので、このテストだけ明示的に許可する。
func TestHTTPStatusErrorsLocalized(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	cases := []struct {
		code int
		want string
	}{
		{http.StatusForbidden, locale.T("リクエストを拒否しました")},
		{http.StatusInternalServerError, locale.T("エラーが発生しました")},
		{http.StatusTooManyRequests, locale.T("リクエストを制限したか")},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte("body"))
		}))
		_, err := doJSON(context.Background(), http.MethodPost, srv.URL, nil, map[string]any{"a": 1})
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d はエラーであるべきです", tc.code)
		}
		assertJapanese(t, "doJSON(HTTP status)", err.Error())
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("HTTP %d のエラーに %q があるべきです。受け取った値 %q", tc.code, tc.want, err.Error())
		}
	}
}
