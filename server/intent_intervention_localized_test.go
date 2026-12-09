package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// intent_intervention.go の Worker 介入 API エラー応答を日本語のまま保つ回帰防御
// テストである。日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestIntentInterventionErrorConstantsLocalized は、応答定数 11 種がすべて日本語であることを断言する。
// ライフサイクルと意図の状態の経路は s.engine・Store の設定が必要で、DB のないこのホストでは最後まで進め
// ないので、その文言は定数そのものを断言する（conversations.go の先例）。入力検証の経路 4 種は
// 下の HTTP テストが応答本文まで確認する。
func TestIntentInterventionErrorConstantsLocalized(t *testing.T) {
	cases := []struct {
		name string
		msg  string
	}{
		{"request_too_large", errIntentRequestTooLarge},
		{"message_empty", errIntentMessageEmpty},
		{"message_too_long", errIntentMessageTooLong},
		{"bad_request_id", errIntentBadRequestID},
		{"task_deleting", errIntentTaskDeleting},
		{"task_paused", errIntentTaskPaused},
		{"task_queued", errIntentTaskQueued},
		{"task_terminal", errIntentTaskTerminal},
		{"task_settling", errIntentTaskSettling},
		{"inherited_readonly", errIntentInheritedReadonly},
		{"not_paused", errIntentNotPaused},
	}
	for _, c := range cases {
		assertJapaneseError(t, c.name, c.msg)
	}
}

// TestSendWorkerMessageInputValidationLocalized は、入力検証の経路 4 種を実際の HTTP 応答
// 本文まで検査する。sendWorkerMessage のこの 4 経路は s.m.Task（マップ照会）とリクエスト本文だけを見て
// s.engine・Store・DB を通らないので、tasks マップにタスク一つを入れれば DB なしで最後まで動く。
// 定数が応答に実際に載るつながりまで確認する。
func TestSendWorkerMessageInputValidationLocalized(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}}

	call := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/t1/intents/1/message", strings.NewReader(body))
		req.SetPathValue("id", "t1")
		req.SetPathValue("iid", "1")
		rec := httptest.NewRecorder()
		s.sendWorkerMessage(rec, req)
		return rec
	}
	errBody := func(t *testing.T, rec *httptest.ResponseRecorder) string {
		t.Helper()
		var resp struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("応答 JSON の解析に失敗しました: %v (本文 %q)", err, rec.Body.String())
		}
		return resp.Error
	}

	cases := []struct {
		name string
		body string
		code int
		want string
	}{
		// 64KB の上限を超える有効な JSON 本文。MaxBytesReader が読み取りの途中で上限超過を返す。
		{"request_too_large", `{"message":"` + strings.Repeat("a", maxWorkerMessageBytes+1024) + `"}`, http.StatusRequestEntityTooLarge, errIntentRequestTooLarge},
		{"message_empty", `{"message":"  "}`, http.StatusBadRequest, errIntentMessageEmpty},
		{"message_too_long", `{"message":"` + strings.Repeat("あ", 4001) + `"}`, http.StatusBadRequest, errIntentMessageTooLong},
		{"bad_request_id", `{"message":"こんにちは","request_id":"空白を含む"}`, http.StatusBadRequest, errIntentBadRequestID},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := call(c.body)
			if rec.Code != c.code {
				t.Fatalf("ステータスコード = %d, 期待 = %d (本文 %q)", rec.Code, c.code, rec.Body.String())
			}
			if got := errBody(t, rec); got != c.want {
				t.Fatalf("応答文言 = %q, 期待 = %q", got, c.want)
			}
			assertJapaneseError(t, c.name, errBody(t, rec))
		})
	}
}
