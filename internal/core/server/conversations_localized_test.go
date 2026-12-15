package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// conversations.go の対話（チャット）API エラー応答を日本語のまま保つ回帰防御テストである。
// 日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestConversationErrorConstantsLocalized は、応答定数 12 種がすべて日本語であることを断言する。
// ハンドラーは s.pg(w)（DB）を先に通るので、DB のないこのホストでは最後まで進めず、定数そのものを
// 断言する（auth.go の先例）。%d を含む書式文字列は実際の引数で埋めて、最終文言を検査する。
func TestConversationErrorConstantsLocalized(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{"request_too_large", convErrRequestTooLarge},
		{"agent_key_empty", convErrAgentKeyEmpty},
		{"agent_key_too_long", fmt.Sprintf(convErrAgentKeyTooLong, maxConversationAgentKeyRunes)},
		{"agent_not_found", convErrAgentNotFound},
		{"llm_profile", convErrLLMProfile},
		{"title_too_long", fmt.Sprintf(convErrTitleTooLong, maxConversationTitleRunes)},
		{"title_or_pinned", convErrTitleOrPinned},
		{"title_empty", convErrTitleEmpty},
		{"bad_conv_id", convErrBadConvID},
		{"ids_count", fmt.Sprintf(convErrIDsCount, maxConversationDeleteBatch)},
		{"message_empty", convErrMessageEmpty},
		{"busy", convErrBusy},
	}
	for _, c := range cases {
		assertJapaneseError(t, c.name, c.msg)
	}
}

// TestDecodeConversationRequestTooLargeLocalized は、リクエスト本文の超過経路を実際の HTTP 応答
// 本文まで検査する。decodeConversationRequest は Server（DB）を通らないパッケージ関数なので
// DB なしで動け、定数が応答に実際に載るつながりまで確認する（リクエスト本文の超過 →
// 413 + 日本語の文言）。
func TestDecodeConversationRequestTooLargeLocalized(t *testing.T) {
	// 64KB の上限を超える有効な JSON 本文。MaxBytesReader が読み取りの途中で上限超過を返す。
	body := `{"title":"` + strings.Repeat("a", maxConversationRequestBytes+1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/conversations", strings.NewReader(body))
	rec := httptest.NewRecorder()
	var dst struct {
		Title string `json:"title"`
	}
	if decodeConversationRequest(rec, req, &dst) {
		t.Fatal("本文が上限を超えたのに decodeConversationRequest が true を返しました")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("ステータスコード = %d, 期待 = %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("応答 JSON の解析に失敗しました: %v (本文=%q)", err, rec.Body.String())
	}
	if resp.Error != convErrRequestTooLarge {
		t.Fatalf("応答 error = %q, 期待 = %q", resp.Error, convErrRequestTooLarge)
	}
	assertJapaneseError(t, "decode.too_large.response", resp.Error)
}

// TestConversationDefaultTitlesLocalized は、対話の既定タイトル二つの定数（F8）が日本語であり、互いに
// 区別されることを断言する。convDefaultTitle は生成時の既定値であり自動タイトル分岐のセンチネルなので、
// 中国語の「新对话」に戻ると、利用者が対話一覧と削除ダイアログで中国語を見ることになる。
func TestConversationDefaultTitlesLocalized(t *testing.T) {
	assertJapaneseError(t, "default_title", convDefaultTitle)
	assertJapaneseError(t, "attachment_title", convAttachmentTitle)
	if convDefaultTitle == convAttachmentTitle {
		t.Fatal("既定のタイトルと添付の既定タイトルが同じではいけません")
	}
}

// TestIsDefaultConversationTitle は、自動タイトル分岐の判定をピンする。生成時の既定値
// （convDefaultTitle）と空のタイトルは自動タイトルの対象で、利用者が付けたタイトルは対象ではない。生成時の
// 既定値とセンチネルが同じ定数なので、両者がずれて自動タイトルが付かない回帰を防ぐ。
func TestIsDefaultConversationTitle(t *testing.T) {
	if !isDefaultConversationTitle("") {
		t.Fatal("空のタイトルは自動タイトルの対象であるべきです")
	}
	if !isDefaultConversationTitle(convDefaultTitle) {
		t.Fatalf("作成時の既定値 %q は自動タイトルの対象であるべきです", convDefaultTitle)
	}
	if isDefaultConversationTitle("ユーザーが付けたタイトル") {
		t.Fatal("ユーザーが付けたタイトルは自動タイトルの対象ではないべきです")
	}
}

// TestConversationRetestReasonsLocalized は、再検証の終了理由三つ（F9）が日本語であることを
// 断言する。これらの値は finding_retests.error 列に保存され、再検証パネルの item.error として
// 出るので、中国語に戻ると利用者がパネルで中国語の理由を見ることになる。
func TestConversationRetestReasonsLocalized(t *testing.T) {
	assertJapaneseError(t, "retest_failed_to_start", convRetestFailedToStart)
	assertJapaneseError(t, "retest_status_read_failed", convRetestStatusReadFailed)
	assertJapaneseError(t, "retest_stopped_or_closed", convRetestStoppedOrClosed)
}

// TestTranscriptErrorSummaryLocalized は、活動トランスクリプトのエラーラッパー（F9）をピンする。チャットのターン
// （ラベルなし）とタスクのメインエージェント（「メインエージェント」）の二つの呼び出しが同じ「(…エラー: …)」の形で
// 出て、内側の err 原文はそのまま残り、ラッパーに中国語の漢字と全角記号があってはならない。
func TestTranscriptErrorSummaryLocalized(t *testing.T) {
	cases := []struct {
		name  string
		label string
		errm  string
		want  string
	}{
		{"chat_turn", "", "connection reset", locale.T("(エラー: connection reset)")},
		{"main_agent", locale.T("メインエージェント"), "connection reset", locale.T("(メインエージェント エラー: connection reset)")},
	}
	for _, c := range cases {
		got := transcriptErrorSummary(c.label, c.errm)
		if got != c.want {
			t.Fatalf("%s: transcriptErrorSummary = %q, 期待 = %q", c.name, got, c.want)
		}
		if !strings.Contains(got, c.errm) {
			t.Fatalf("%s: err の原文が残っていません: %q", c.name, got)
		}
		// 全角の括弧・コロンが ASCII に置き換わったかを確認する（F1・fluent-korean 方針）。
		if strings.ContainsAny(got, "（）：") {
			t.Fatalf("%s: 全角記号が残っています: %q", c.name, got)
		}
		// ラッパーのラベルは日本語であり、簡体字の漏れがあってはならない（err の原文は検査対象ではなく
		// ASCII に固定する）。ラベルのないチャットのターンも「エラー」を含む。
		wrapper := strings.ReplaceAll(got, c.errm, "")
		assertJapaneseError(t, c.name+".wrapper", wrapper)
	}
}
