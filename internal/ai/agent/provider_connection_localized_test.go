package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/norma/llm"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// 接続テスト（LLM の設定の画面の「接続テスト」）で、要求は通ったのにモデルが 1 文字も返さない
// ときのエラーが、日本語であることを守る。このエラーは、接続テストの応答にだけ出る。
func TestConnectionEmptyReplyErrorLocalized(t *testing.T) {
	// 文章のブロックがひとつもない、正常に終わる応答。
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":3,"output_tokens":1}}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	_, reply, err := TestConnection(context.Background(), Config{
		Format:  llm.FormatAnthropic,
		BaseURL: srv.URL,
		APIKey:  "test-key",
		Model:   "claude-test",
		Stream:  true,
	})
	if err == nil {
		t.Fatalf("空の返信はエラーになるはずです（reply=%q）", reply)
	}
	localetest.Assert(t, "TestConnection: 空の返信", err.Error())
	if !strings.ContainsFunc(err.Error(), func(r rune) bool { return unicode.In(r, unicode.Hiragana, unicode.Katakana) }) {
		t.Errorf("かながありません: %q", err.Error())
	}
}
