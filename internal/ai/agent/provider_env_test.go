package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestFromEnvProvider は、LIMINWALL_LLM_PROVIDER の書き方ひとつで、別のプロバイダーの
// キーが LIMINWALL_LLM_BASE_URL の宛先へ送られないことを確かめる。大文字や前後の空白は
// 同じ値として扱い、知らない値は Anthropic に倒さず、設定なしにする。
func TestFromEnvProvider(t *testing.T) {
	const anthKey, oaiKey = "anthropic-test-key", "openai-test-key"

	cases := []struct {
		name       string
		provider   string
		anth, oai  string
		wantOK     bool
		wantFormat llm.Format
		wantKey    string
	}{
		{"未設定なら Anthropic のキーから決める", "", anthKey, "", true, llm.FormatAnthropic, anthKey},
		{"未設定なら OpenAI のキーから決める", "", "", oaiKey, true, llm.FormatOpenAI, oaiKey},
		{"anthropic", "anthropic", anthKey, oaiKey, true, llm.FormatAnthropic, anthKey},
		{"openai", "openai", anthKey, oaiKey, true, llm.FormatOpenAI, oaiKey},
		{"openai-responses", "openai-responses", anthKey, oaiKey, true, llm.FormatOpenAIResponses, oaiKey},

		{"大文字が混ざる OpenAI", "OpenAI", anthKey, oaiKey, true, llm.FormatOpenAI, oaiKey},
		{"前後に空白がある openai", "  openai\t", anthKey, oaiKey, true, llm.FormatOpenAI, oaiKey},
		{"大文字の OPENAI-RESPONSES", "OPENAI-RESPONSES", anthKey, oaiKey, true, llm.FormatOpenAIResponses, oaiKey},
		{"大文字が混ざる Anthropic", " Anthropic ", anthKey, oaiKey, true, llm.FormatAnthropic, anthKey},

		{"知らない値 ollama は設定なし", "ollama", anthKey, oaiKey, false, "", ""},
		{"打ち間違いの opanai は設定なし", "opanai", anthKey, oaiKey, false, "", ""},
		{"空白だけの値は未設定と同じ", "   ", anthKey, "", true, llm.FormatAnthropic, anthKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LIMINWALL_LLM_PROVIDER", tc.provider)
			t.Setenv("ANTHROPIC_API_KEY", tc.anth)
			t.Setenv("OPENAI_API_KEY", tc.oai)
			t.Setenv("LIMINWALL_LLM_BASE_URL", "https://compat.example.test/v1")
			t.Setenv("LIMINWALL_LLM_MODEL", "")
			t.Setenv("LIMINWALL_LLM_PROXY", "")

			cfg, ok := FromEnv()
			if ok != tc.wantOK {
				t.Fatalf("ok = %v（期待 %v）、Format=%q", ok, tc.wantOK, cfg.Format)
			}
			if !tc.wantOK {
				if cfg.APIKey != "" {
					t.Fatalf("設定なしのときは、キーを持たせてはいけません: %q", cfg.APIKey)
				}
				return
			}
			if cfg.Format != tc.wantFormat {
				t.Errorf("Format = %q（期待 %q）", cfg.Format, tc.wantFormat)
			}
			if cfg.APIKey != tc.wantKey {
				t.Errorf("APIKey = %q（期待 %q）。別のプロバイダーのキーを使っています", cfg.APIKey, tc.wantKey)
			}
		})
	}
}
