package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// findings_groups.go の利用者に見える文言を日本語のまま保つ回帰防御テストである。
// 日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestDeepenFindingBodyTooLargeLocalized は、本文超過（413）の応答が日本語であることを実際の HTTP で
// 確認する。この経路は MaxBytesReader のデコード段階で返り、s.m.pg（DB）に届く前に終わるので
// 空の Server でも最後まで動く。
func TestDeepenFindingBodyTooLargeLocalized(t *testing.T) {
	s := &Server{}
	body := `{"description":"` + strings.Repeat("a", 33<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/deepen", strings.NewReader(body))
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("ステータスコード = %d, 期待 = %d (本文 %q)", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("応答 JSON の解析に失敗しました: %v (本文 %q)", err, rec.Body.String())
	}
	var want = locale.T("リクエスト本文が大きすぎます")
	if resp.Error != want {
		t.Fatalf("応答文言 = %q, 期待 = %q", resp.Error, want)
	}
	assertJapaneseError(t, "body_too_large", resp.Error)
}

// TestFindingFollowUpAuditSummaryLocalized は、後続意図の活動要約定数が日本語であることを断言する。
// この要約を保存する AddFindingFollowUpIntent は DB トランザクションが必要で、DB のないこのホストでは
// 最後まで進めないので定数そのものを断言する。この文言は、エージェントが読む意図 payload（利用者が
// 入力した description）とは分かれ、活動タイムラインの表示専用の要約である。
func TestFindingFollowUpAuditSummaryLocalized(t *testing.T) {
	assertJapaneseError(t, "follow_up_summary", auditFindingFollowUpSummary)
}
