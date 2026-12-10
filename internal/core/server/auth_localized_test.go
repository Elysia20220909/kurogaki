package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 認証応答の文言を日本語にしたこと（バックログ F3b）を守る回帰防御テストである。DB がなくても
// 動く二つの経路で確認する。① requireAuth ミドルウェアは pg を通らないので実際の HTTP
// 応答本文まで検査し、② 残りのハンドラー文言は名前付き定数なので定数そのものを検査する。
// 日本語の判定は F3a が作った assertJapaneseError ヘルパー（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。

// TestRequireAuthMessagesLocalized は、トークンがないか誤っているとき requireAuth が返す
// 401 応答本文が日本語であり中国語の漢字がないことを、実際の HTTP ハンドラーで確認する。この
// ミドルウェアはデータベースを使わないので、DB のない環境でも最後まで実行される。
func TestRequireAuthMessagesLocalized(t *testing.T) {
	s := &Server{jwtKey: []byte(strings.Repeat("k", 32))}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := s.requireAuth(next)

	cases := []struct {
		name   string
		bearer string
		want   string
	}{
		{"トークンなし", "", authErrUnauthorized},
		{"トークン無効", "Bearer not-a-valid-token", authErrTokenInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
			if c.bearer != "" {
				r.Header.Set("Authorization", c.bearer)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("ステータスコード = %d, 期待 401", rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, c.want) {
				t.Errorf("応答本文に %q がありません: %s", c.want, body)
			}
			assertJapaneseError(t, c.name, body)
		})
	}
}

// TestAuthErrorConstantsLocalized は、認証ハンドラーが使う利用者向け文言の定数がすべて
// 日本語の文字を含み、ハングルと簡体字だけの字を含まないことを断言する。requireAuth で直接打てない
// （= pg を通る）ハンドラーの文言まで、DB なしで回帰を捕まえる。
func TestAuthErrorConstantsLocalized(t *testing.T) {
	consts := map[string]string{
		"authErrUnauthorized":         authErrUnauthorized,
		"authErrTokenInvalid":         authErrTokenInvalid,
		"authErrPasswordAlreadySet":   authErrPasswordAlreadySet,
		"authErrPasswordEmpty":        authErrPasswordEmpty,
		"authErrNewPasswordEmpty":     authErrNewPasswordEmpty,
		"authErrPasswordHash":         authErrPasswordHash,
		"authErrSaveFailedPrefix":     authErrSaveFailedPrefix,
		"authErrTokenGen":             authErrTokenGen,
		"authErrBadRequest":           authErrBadRequest,
		"authErrPasswordNotInit":      authErrPasswordNotInit,
		"authErrCurrentPasswordWrong": authErrCurrentPasswordWrong,
		"authErrBadCredential":        authErrBadCredential,
		"authErrPasswordTooShort":     authErrPasswordTooShort,
		"authErrPasswordTooLong":      authErrPasswordTooLong,
		"authErrTooManyAttempts":      authErrTooManyAttempts,
		"authErrPasswordBusy":         authErrPasswordBusy,
		"authErrSetupToken":           authErrSetupToken,
	}
	for name, msg := range consts {
		assertJapaneseError(t, name, msg)
	}
}
