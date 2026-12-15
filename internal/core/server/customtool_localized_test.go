package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// customtool.go のユーザー定義ツール CRUD・試験実行エンドポイントが writeErr で返す
// 検証エラー応答を日本語のまま保つ回帰防御テストである。日本語の判定は F3a の
// assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）、応答本文の取り出しは task_categories テストの
// decodeErrorField を再利用する（同じ package server）。エージェントが読む actool.Errorf のツール
// 結果とツールスキーマの description は頭脳境界なので翻訳対象ではなく、このテストも触らない。

// TestCustomToolErrorConstantsLocalized は、writeErr で出る定数 8 種がすべて日本語であることを
// 断言する。このうち二つ（errCustomToolKeyExists・errCustomToolEditCustomOnly）は、ハンドラーが先に
// pg.GetTool（DB）を通らないと届かないので、下の実際の HTTP テストでは届かない。定数の断言で
// ピンし、「どの分岐でこの定数が使われるか」はコード経路の追跡で確認した
// （goals_api・task_control の DB 経路の検証密度と同じ）。
func TestCustomToolErrorConstantsLocalized(t *testing.T) {
	for _, c := range []struct{ name, msg string }{
		{"keyFormat", errCustomToolKeyFormat},
		{"kindInvalid", errCustomToolKindInvalid},
		{"httpSchemaRequired", errCustomToolHTTPSchemaRequired},
		{"keyExists", errCustomToolKeyExists},
		{"editCustomOnly", errCustomToolEditCustomOnly},
		{"badBody", errCustomToolBadBody},
		{"shellNoExec", errCustomToolShellNoExec},
		{"unknownKindPrefix", errCustomToolUnknownKindPrefix},
	} {
		assertJapaneseError(t, "customtool."+c.name, c.msg)
	}
}

// newCustomToolServer は pg ゲート（s.pg）を通すが、実際の DB 接続はない Server を作る。
// &db.DB{} は埋め込まれた *sql.DB が nil だが、ポインタ自体は non-nil なので pg() は 503 を使わず
// そのまま返す。下の検証分岐はすべて pg.GetTool のような実際の DB 呼び出しの「前」に
// 返るので、nil DB を逆参照しない（コード経路で確認）。
func newCustomToolServer() *Server {
	return &Server{m: &Manager{pg: &db.DB{}}}
}

// TestCustomToolCreateValidationLocalized は pgCreateCustomTool の入力検証 3 経路を
// 実際の HTTP で動かし、応答本文が日本語であることを確認する。三つの経路はすべて pg.GetTool（68 行）の前に
// 返る。
func TestCustomToolCreateValidationLocalized(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"bad-key", `{"key":"BadKey","kind":"command"}`, errCustomToolKeyFormat},
		{"bad-kind", `{"key":"goodkey","kind":"bogus"}`, errCustomToolKindInvalid},
		{"http-no-schema", `{"key":"goodkey","kind":"http"}`, errCustomToolHTTPSchemaRequired},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newCustomToolServer()
			req := httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(c.body))
			rec := httptest.NewRecorder()
			s.pgCreateCustomTool(rec, req)
			if rec.Code != 400 && rec.Code != 409 {
				t.Fatalf("検証エラーのステータスコードを期待しましたが %d (本文 %q)", rec.Code, rec.Body.String())
			}
			got := decodeErrorField(t, rec.Body.Bytes())
			if got != c.want {
				t.Fatalf("応答本文が一致しません: got %q want %q", got, c.want)
			}
			assertJapaneseError(t, "customtool.create."+c.name, got)
		})
	}
}

// TestCustomToolTestRunValidationLocalized は pgTestCustomTool の入力検証 3 経路を
// 実際の HTTP で動かし、応答本文が日本語であることを確認する。三つとも DB 呼び出しがない。
func TestCustomToolTestRunValidationLocalized(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"bad-body", `not-json`, errCustomToolBadBody},
		{"shell", `{"kind":"shell"}`, errCustomToolShellNoExec},
		{"unknown-kind", `{"kind":"bogus"}`, errCustomToolUnknownKindPrefix + "bogus"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newCustomToolServer()
			req := httptest.NewRequest(http.MethodPost, "/api/tools/custom/test", strings.NewReader(c.body))
			rec := httptest.NewRecorder()
			s.pgTestCustomTool(rec, req)
			if rec.Code != 400 {
				t.Fatalf("ステータスコード 400 を期待しましたが %d (本文 %q)", rec.Code, rec.Body.String())
			}
			got := decodeErrorField(t, rec.Body.Bytes())
			if got != c.want {
				t.Fatalf("応答本文が一致しません: got %q want %q", got, c.want)
			}
			// unknown-kind は後ろに req.Kind（"bogus"）のラテン文字の尾が付くので、漢字 0 だけを確認する。
			assertJapaneseError(t, "customtool.test."+c.name, errCustomToolUnknownKindPrefix)
		})
	}
}
