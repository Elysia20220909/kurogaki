package server

import (
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// notify_api.go の通知設定 API の応答文言とテストメッセージを日本語のまま維持する回帰防御
// テストである。日本語判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestNotifyErrorConstantsLocalized は、応答定数 10 種とテストメッセージ定数 3 種がすべて
// 日本語であることを断言する。どれか 1 つでも中国語に戻すと、このテストは失敗する。
func TestNotifyErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"notifyErrBadJSON":         notifyErrBadJSON,
		"notifyErrKindInvalidFmt":  fmt.Sprintf(notifyErrKindInvalidFmt, "email / webhook"),
		"notifyErrNameMissing":     notifyErrNameMissing,
		"notifyErrNameEmpty":       notifyErrNameEmpty,
		"notifyErrModeInvalid":     notifyErrModeInvalid,
		"notifyErrRateNegative":    notifyErrRateNegative,
		"notifyErrChannelID":       notifyErrChannelID,
		"notifyErrKindUnregFmt":    fmt.Sprintf(notifyErrKindUnregFmt, "bogus"),
		"notifyErrDeliveryID":      notifyErrDeliveryID,
		"notifyErrChannelNotFound": notifyErrChannelNotFound,
		"notifyTestName":           notifyTestName,
		"notifyTestClass":          notifyTestClass,
		"notifyTestSummary":        notifyTestSummary,
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestNotifyChannelLookupErrLocalized は「チャンネルなし → 404」の経路を実際のコードで検査する。
// notifyChannelLookupErr は Server/DB なしで w と err だけで動くパッケージ関数なので、センチネル
// エラーをそのまま渡すと、404 応答本文に日本語の定数が載る接続まで DB なしで確認できる。
func TestNotifyChannelLookupErrLocalized(t *testing.T) {
	rec := httptest.NewRecorder()
	notifyChannelLookupErr(rec, db.ErrNotificationChannelNotFound)
	if rec.Code != 404 {
		t.Fatalf("ステータスコード = %d, 期待 = 404 (本文 %q)", rec.Code, rec.Body.String())
	}
	got := decodeErrorField(t, rec.Body.Bytes())
	if got != notifyErrChannelNotFound {
		t.Fatalf("応答文言 = %q, 期待 = %q", got, notifyErrChannelNotFound)
	}
	assertJapaneseError(t, "channel_not_found", got)
}

// TestNotifyTestMessageLocalized は、チャンネル接続点検用のテストメッセージを純関数で組み立て、
// ユーザーに送信される本文（タイトル・分類・要約）が日本語であることを検査する。DB・ネットワークは不要。
func TestNotifyTestMessageLocalized(t *testing.T) {
	const base = "https://liminwall.example.test"
	msg := notifyTestMessage(base)
	if len(msg.Items) != 1 {
		t.Fatalf("テストメッセージの項目数 = %d, 期待 = 1", len(msg.Items))
	}
	item := msg.Items[0]
	assertJapaneseError(t, "test.name", item.Name)
	assertJapaneseError(t, "test.class", item.VulnClass)
	assertJapaneseError(t, "test.summary", item.Summary)
	if msg.HomeURL != base || item.DetailURL != base {
		t.Fatalf("リンクの保持に失敗しました: HomeURL=%q DetailURL=%q (期待 %q)", msg.HomeURL, item.DetailURL, base)
	}
}
