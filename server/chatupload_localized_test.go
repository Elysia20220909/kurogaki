package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

// chatupload.go のチャット添付アップロード API エラー応答を日本語のまま保つ回帰防御テストである。
// 日本語の判定は F3a の assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）、応答本文の取り出しは
// task_categories テストの decodeErrorField を再利用する（同じ package server）。

// TestChatUploadErrorConstantsLocalized は、応答定数 7 種がすべて日本語であることを断言する。
// ...できませんでした: の三種類は後ろに err.Error() をつなぐ接頭定数なので末尾に ": " が付くが、
// 日本語の文字が入っていて、ハングルと簡体字だけの字がなければ判定を通る。
func TestChatUploadErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"scope_invalid": errChatUploadScopeInvalid,
		"bad_id":        errChatUploadBadID,
		"task_deleting": errChatUploadTaskDeleting,
		"mkdir":         errChatUploadMkdir,
		"parse":         errChatUploadParse,
		"no_file":       errChatUploadNoFile,
		"save_failed":   errChatUploadSaveFailed,
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestChatUploadHandlerResponsesLocalized は、DB に触れずに終わる chatUpload 経路を
// 実際の HTTP 応答本文まで検査する。scope/id の検証は Manager に触れる前に返り、
// no-file は scope=session（タスクではない）なのでエンジン・DB なしで一時ディレクトリだけで終わる。
// task-deleting は goals テストと同じ削除障壁（engine.deleting）で 409 を出す。
func TestChatUploadHandlerResponsesLocalized(t *testing.T) {
	// フィールドだけで "file" がない multipart 本文。ParseMultipartForm は通るがファイルは 0 件。
	noFileBody := func() (*bytes.Buffer, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("other", "x")
		_ = mw.Close()
		return &buf, mw.FormDataContentType()
	}

	t.Run("scope-invalid", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=bogus&id=x", nil)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ステータスコード = %d, 期待 = 400 (本文 %q)", rec.Code, rec.Body.String())
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errChatUploadScopeInvalid {
			t.Fatalf("応答文言 = %q, 期待 = %q", got, errChatUploadScopeInvalid)
		}
		assertJapaneseError(t, "scope-invalid", errChatUploadScopeInvalid)
	})

	t.Run("bad-id", func(t *testing.T) {
		s := &Server{}
		// scope=session（タスクではない）なので、Manager に触れる前に id 検証で返る。
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=../evil", nil)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ステータスコード = %d, 期待 = 400 (本文 %q)", rec.Code, rec.Body.String())
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errChatUploadBadID {
			t.Fatalf("応答文言 = %q, 期待 = %q", got, errChatUploadBadID)
		}
		assertJapaneseError(t, "bad-id", errChatUploadBadID)
	})

	t.Run("no-file", func(t *testing.T) {
		s := &Server{m: &Manager{dir: t.TempDir()}}
		body, ctype := noFileBody()
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=sess1", body)
		req.Header.Set("Content-Type", ctype)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ステータスコード = %d, 期待 = 400 (本文 %q)", rec.Code, rec.Body.String())
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errChatUploadNoFile {
			t.Fatalf("応答文言 = %q, 期待 = %q", got, errChatUploadNoFile)
		}
		assertJapaneseError(t, "no-file", errChatUploadNoFile)
	})

	t.Run("task-deleting", func(t *testing.T) {
		s := &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
		s.engine.deleting.Store("t1", true)
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=task&id=t1", nil)
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("ステータスコード = %d, 期待 = 409 (本文 %q)", rec.Code, rec.Body.String())
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errChatUploadTaskDeleting {
			t.Fatalf("応答文言 = %q, 期待 = %q", got, errChatUploadTaskDeleting)
		}
		assertJapaneseError(t, "task-deleting", errChatUploadTaskDeleting)
	})
}
