package server

import (
	"context"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// mcpdiscover.go の connectMCP が返す転送設定の検証エラー文言を日本語のまま維持する
// 回帰防御テストである。4 つのエラー経路（stdio コマンド欠落・http URL 欠落・sse URL 欠落・不明な
// 転送方式）はすべて、実際にサーバーへ接続（dial）する前に返るので、DB・ネットワークなしで
// connectMCP を直接呼び出して戻り文言まで検証する。日本語判定は F3a が作った
// assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。転送方式の enum（stdio/http/sse）と
// URL はワイヤ識別子なので ASCII のまま残り、漢字判定には掛からない。誰かがこの文言を
// 中国語に戻すと、定数のピン留めと実際の経路が一緒に失敗する。
func TestConnectMCPErrorsLocalized(t *testing.T) {
	// 定数のピン留め
	for _, c := range []struct{ label, msg string }{
		{"stdio_no_command", errMCPStdioNoCommand},
		{"http_no_url", errMCPHTTPNoURL},
		{"sse_no_url", errMCPSSENoURL},
		{"unknown_transport", errMCPUnknownTransportFmt},
	} {
		assertJapaneseError(t, c.label, c.msg)
	}

	// 実際の経路: 4 つの拒否分岐はすべて dial の前に返る。
	for _, c := range []struct {
		label string
		srv   *db.MCPServer
	}{
		{"stdio_missing_command", &db.MCPServer{Transport: "stdio", Command: ""}},
		{"http_missing_url", &db.MCPServer{Transport: "http", URL: ""}},
		{"sse_missing_url", &db.MCPServer{Transport: "sse", URL: ""}},
		{"unknown_transport_path", &db.MCPServer{Transport: "websocket"}},
	} {
		_, err := connectMCP(context.Background(), c.srv)
		if err == nil {
			t.Fatalf("%s: エラーがありません(検証を通過しました)", c.label)
		}
		assertJapaneseError(t, c.label, err.Error())
	}
}
