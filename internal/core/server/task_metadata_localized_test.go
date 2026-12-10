package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// task_metadata.go のタスクメタデータ更新 API のエラー応答を日本語のまま維持する回帰防御
// テストである。日本語判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestTaskMetadataErrorConstantsLocalized は、応答定数 4 種がすべて日本語であることを断言する。
// どれか 1 つでも中国語に戻すと、このテストは失敗する。
func TestTaskMetadataErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"errTaskMetaRequestTooLarge": errTaskMetaRequestTooLarge,
		"errTaskMetaNoFields":        errTaskMetaNoFields,
		"errTaskMetaNameEmpty":       errTaskMetaNameEmpty,
		"errTaskMetaNameTooLongFmt":  fmt.Sprintf(errTaskMetaNameTooLongFmt, maxTaskNameRunes),
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestUpdateTaskMetadataResponsesLocalized は、入力検証の経路 4 種を実際の HTTP 応答本文まで
// 検査する。updateTaskMetadata のこの 4 経路（本文超過・フィールド欠落・名前の空白・名前の長さ超過）は
// s.m.Task（マップ参照）とリクエスト本文だけを見て s.m.UpdateTaskMetadata（DB）を通る前に返るので、
// tasks マップにタスクを 1 つだけ入れれば DB なしで最後まで動く。定数が応答に実際に載る接続まで確認する。
func TestUpdateTaskMetadataResponsesLocalized(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}}

	call := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/t1/metadata", strings.NewReader(body))
		req.SetPathValue("id", "t1")
		rec := httptest.NewRecorder()
		s.updateTaskMetadata(rec, req)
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
		// 16KB の上限を超える有効な JSON 本文。MaxBytesReader が読み取りの途中で上限超過を返す。
		{"request_too_large", `{"name":"` + strings.Repeat("a", maxTaskMetadataRequestSize+1024) + `"}`, http.StatusRequestEntityTooLarge, errTaskMetaRequestTooLarge},
		// name・pinned をどちらも外すと、更新するフィールドがない。
		{"no_fields", `{}`, http.StatusBadRequest, errTaskMetaNoFields},
		{"name_empty", `{"name":"  "}`, http.StatusBadRequest, errTaskMetaNameEmpty},
		{"name_too_long", `{"name":"` + strings.Repeat("あ", maxTaskNameRunes+1) + `"}`, http.StatusBadRequest, fmt.Sprintf(errTaskMetaNameTooLongFmt, maxTaskNameRunes)},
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
