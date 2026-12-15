package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/norma/llm"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

func pbtp125AgentHasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

// #125: 接続テストで応答が通ったのに可視テキストが空（空白のみ・ブロックなし）のとき、
// プロバイダー形式・ストリーム有無・空白パターン・モデル名にかかわらず、エラーは日本語（かなあり・簡体字/ハングルなし）になる。
func TestPBTPMid125TestConnectionEmptyReplyErrorsAlwaysLocalized(t *testing.T) {
	rng := rand.New(rand.NewPCG(12507, 12508))
	wsPool := []string{"", " ", "\n", "\t  \n", "\r\n   \t"}

	for trial := range 12 {
		ws := wsPool[rng.IntN(len(wsPool))]
		model := fmt.Sprintf("model-%d-%d", trial, rng.IntN(999))
		mode := trial % 3

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			switch mode {
			case 0:
				// Anthropic streaming with whitespace-only or zero text blocks.
				w.Header().Set("content-type", "text/event-stream")
				lines := []string{
					`event: message_start`,
					`data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":2,"output_tokens":1}}}`,
					``,
				}
				if ws != "" {
					q, _ := json.Marshal(ws)
					lines = append(lines,
						`event: content_block_start`,
						`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
						``,
						`event: content_block_delta`,
						`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":`+string(q)+`}}`,
						``,
						`event: content_block_stop`,
						`data: {"type":"content_block_stop","index":0}`,
						``,
					)
				}
				lines = append(lines,
					`event: message_delta`,
					`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`,
					``,
					`event: message_stop`,
					`data: {"type":"message_stop"}`,
					``,
				)
				_, _ = io.WriteString(w, strings.Join(lines, "\n"))
			case 1:
				// Anthropic non-streaming with empty/whitespace content.
				w.Header().Set("content-type", "application/json")
				var content []map[string]string
				if ws != "" {
					content = []map[string]string{{"type": "text", "text": ws}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":          "msg_2",
					"type":        "message",
					"role":        "assistant",
					"model":       model,
					"content":     content,
					"stop_reason": "end_turn",
					"usage":       map[string]int{"input_tokens": 2, "output_tokens": 1},
				})
			case 2:
				// OpenAI Chat Completions non-streaming with empty/whitespace content.
				w.Header().Set("content-type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":     "chatcmpl_1",
					"object": "chat.completion",
					"model":  model,
					"choices": []map[string]any{
						{
							"index":         0,
							"message":       map[string]any{"role": "assistant", "content": ws},
							"finish_reason": "stop",
						},
					},
					"usage": map[string]int{"prompt_tokens": 2, "completion_tokens": 1},
				})
			}
		}))

		cfg := Config{
			BaseURL: srv.URL,
			APIKey:  "test-key",
			Model:   model,
		}
		switch mode {
		case 0:
			cfg.Format = llm.FormatAnthropic
			cfg.Stream = true
		case 1:
			cfg.Format = llm.FormatAnthropic
			cfg.Stream = false
		case 2:
			cfg.Format = llm.FormatOpenAI
			cfg.Stream = false
		}

		_, reply, err := TestConnection(context.Background(), cfg)
		srv.Close()
		if err == nil {
			t.Fatalf("trial %d (mode=%d ws=%q): expected error on empty reply, got reply=%q", trial, mode, ws, reply)
		}
		localetest.Assert(t, fmt.Sprintf("trial %d (mode=%d)", trial, mode), err.Error())
		if !pbtp125AgentHasKana(err.Error()) {
			t.Fatalf("trial %d (mode=%d): missing kana in %q", trial, mode, err.Error())
		}
	}
}
