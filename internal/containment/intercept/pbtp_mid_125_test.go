package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

func pbtp125ReviewHasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

// #125: BuildReviewInput に任意の不正 JSON 引数と任意のツール名を渡したときのエラーは、
// 常にかなを含み、ハングルや簡体字だけの字を含まない。
func TestPBTPMid125BuildReviewInputErrorsAlwaysLocalized(t *testing.T) {
	rng := rand.New(rand.NewPCG(12505, 12506))
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_"
	malformedTemplates := []func(string) []byte{
		func(s string) []byte { return []byte(`{"command":"` + s) },
		func(s string) []byte { return []byte(`{` + s + `: 1}`) },
		func(s string) []byte { return []byte(`[` + s + `,]`) },
		func(s string) []byte { return []byte(`{"k":"` + s + `"} trailing`) },
		func(string) []byte { return []byte(``) },
		func(s string) []byte { return []byte(`"` + s) },
		func(s string) []byte { return []byte(`undefined_` + s) },
	}

	for trial := range 60 {
		buf := make([]byte, 3+rng.IntN(10))
		for i := range buf {
			buf[i] = alpha[rng.IntN(len(alpha))]
		}
		tok := string(buf)
		raw := malformedTemplates[trial%len(malformedTemplates)](tok)
		if json.Valid(raw) {
			raw = append(raw, '{')
		}

		_, err := BuildReviewInput(context.Background(), "tool_"+tok, json.RawMessage(raw))
		if err == nil {
			t.Fatalf("trial %d: BuildReviewInput accepted malformed JSON %q", trial, raw)
		}
		localetest.Assert(t, fmt.Sprintf("trial %d", trial), err.Error())
		if !pbtp125ReviewHasKana(err.Error()) {
			t.Fatalf("trial %d: missing kana in %q", trial, err.Error())
		}
	}
}
