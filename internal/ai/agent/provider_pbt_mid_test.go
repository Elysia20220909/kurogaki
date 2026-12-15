package agent

import (
	"io"
	"log"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/quick"

	"github.com/Autumn-27/norma/llm"
)

// PR #108: LIMINWALL_LLM_PROVIDER の正規化と未知プロバイダーの拒否。
// (1) 戻り値の APIKey は選ばれた Format のキーと一致する
// (2) trim + lower 後が {"", anthropic, openai, openai-responses} 以外なら ok=false
// (3) 大文字小文字と前後の空白だけの違いは同じ結果を返す

type pbtFromEnvInput struct {
	Provider string
	AnthKey  string
	OaiKey   string
	LeadWS   string
	TrailWS  string
	FlipMask uint32
}

func pbtRandomWS(r *rand.Rand) string {
	wsChars := []byte{' ', '\t', '\n', '\r'}
	n := r.Intn(4)
	b := make([]byte, n)
	for i := range b {
		b[i] = wsChars[r.Intn(len(wsChars))]
	}
	return string(b)
}

func pbtRandomCase(s string, mask uint32) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' && ((mask>>uint(i%32))&1) == 1 {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

func (pbtFromEnvInput) Generate(r *rand.Rand, _ int) reflect.Value {
	known := []string{"", "anthropic", "openai", "openai-responses"}
	unknownPool := []string{
		"ollama", "opanai", "anthropics", "openai_responses", "openai-response",
		"claude", "gpt", "azure", "gemini", "open ai", "openai/v1", "anthropic-beta",
		"bedrock", "vertex", "unknown", "-",
	}

	var base string
	switch r.Intn(10) {
	case 0, 1, 2, 3, 4:
		base = known[r.Intn(len(known))]
	case 5, 6, 7:
		base = unknownPool[r.Intn(len(unknownPool))]
	default:
		// Arbitrary ASCII identifier (no NUL so os.Setenv succeeds on all OSes).
		const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_/. "
		n := 1 + r.Intn(16)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[r.Intn(len(alphabet))]
		}
		base = string(buf)
	}

	var anthKey, oaiKey string
	switch r.Intn(4) {
	case 0:
		anthKey = "test-anth-key-" + string(rune('a'+r.Intn(26)))
		oaiKey = "test-oai-key-" + string(rune('a'+r.Intn(26)))
	case 1:
		anthKey = "test-anth-only-" + string(rune('a'+r.Intn(26)))
	case 2:
		oaiKey = "test-oai-only-" + string(rune('a'+r.Intn(26)))
	case 3:
		// Both empty
	}

	mask := r.Uint32()
	lead := pbtRandomWS(r)
	trail := pbtRandomWS(r)
	prov := lead + pbtRandomCase(base, mask) + trail

	return reflect.ValueOf(pbtFromEnvInput{
		Provider: prov,
		AnthKey:  anthKey,
		OaiKey:   oaiKey,
		LeadWS:   pbtRandomWS(r),
		TrailWS:  pbtRandomWS(r),
		FlipMask: r.Uint32(),
	})
}

func TestFromEnvProviderPropertiesPBT(t *testing.T) {
	// Register restore once via t.Setenv, then mutate with os.Setenv inside the loop.
	for _, k := range []string{
		"LIMINWALL_LLM_PROVIDER",
		"ANTHROPIC_API_KEY",
		"OPENAI_API_KEY",
		"LIMINWALL_LLM_BASE_URL",
		"LIMINWALL_LLM_MODEL",
		"LIMINWALL_LLM_PROXY",
		"LIMINWALL_LLM_STREAM",
	} {
		t.Setenv(k, "")
	}
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	runFromEnv := func(prov, anthKey, oaiKey string) (Config, bool) {
		_ = os.Setenv("LIMINWALL_LLM_PROVIDER", prov)
		_ = os.Setenv("ANTHROPIC_API_KEY", anthKey)
		_ = os.Setenv("OPENAI_API_KEY", oaiKey)
		_ = os.Setenv("LIMINWALL_LLM_BASE_URL", "https://compat.example.test/v1")
		_ = os.Setenv("LIMINWALL_LLM_MODEL", "")
		_ = os.Setenv("LIMINWALL_LLM_PROXY", "")
		_ = os.Setenv("LIMINWALL_LLM_STREAM", "")
		return FromEnv()
	}

	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(10801)),
	}
	prop := func(in pbtFromEnvInput) bool {
		norm := strings.ToLower(strings.TrimSpace(in.Provider))
		got, ok := runFromEnv(in.Provider, in.AnthKey, in.OaiKey)

		// Property (2): unknown providers always return ok=false and zero Config.
		switch norm {
		case "", "anthropic", "openai", "openai-responses":
		default:
			if ok || got.APIKey != "" || got.Format != "" {
				t.Errorf("unknown provider %q (norm=%q) returned ok=%v cfg=%+v; want ok=false and empty config",
					in.Provider, norm, ok, got)
				return false
			}
		}

		// Compute exact expected (format, key, ok).
		var wantOK bool
		var wantFmt llm.Format
		var wantKey string
		switch norm {
		case "":
			switch {
			case in.AnthKey != "":
				wantOK, wantFmt, wantKey = true, llm.FormatAnthropic, in.AnthKey
			case in.OaiKey != "":
				wantOK, wantFmt, wantKey = true, llm.FormatOpenAI, in.OaiKey
			}
		case "anthropic":
			if in.AnthKey != "" {
				wantOK, wantFmt, wantKey = true, llm.FormatAnthropic, in.AnthKey
			}
		case "openai":
			if in.OaiKey != "" {
				wantOK, wantFmt, wantKey = true, llm.FormatOpenAI, in.OaiKey
			}
		case "openai-responses":
			if in.OaiKey != "" {
				wantOK, wantFmt, wantKey = true, llm.FormatOpenAIResponses, in.OaiKey
			}
		}

		if ok != wantOK {
			t.Errorf("provider=%q anth=%v oai=%v: ok=%v, want %v (got=%+v)",
				in.Provider, in.AnthKey != "", in.OaiKey != "", ok, wantOK, got)
			return false
		}
		// Property (1): APIKey strictly matches the chosen Format.
		if ok {
			if got.Format != wantFmt {
				t.Errorf("provider=%q: Format=%q, want %q", in.Provider, got.Format, wantFmt)
				return false
			}
			if got.APIKey != wantKey {
				t.Errorf("provider=%q format=%q: APIKey=%q, want %q", in.Provider, got.Format, got.APIKey, wantKey)
				return false
			}
		} else if got.APIKey != "" {
			t.Errorf("provider=%q: ok=false must not carry APIKey %q", in.Provider, got.APIKey)
			return false
		}

		// Property (3): whitespace & case invariance.
		normCfg, normOK := runFromEnv(norm, in.AnthKey, in.OaiKey)
		if normOK != ok || normCfg != got {
			t.Errorf("whitespace/case broke invariance: raw(%q)=(%+v,%v) vs norm(%q)=(%+v,%v)",
				in.Provider, got, ok, norm, normCfg, normOK)
			return false
		}
		variant := in.LeadWS + pbtRandomCase(norm, in.FlipMask) + in.TrailWS
		varCfg, varOK := runFromEnv(variant, in.AnthKey, in.OaiKey)
		if varOK != ok || varCfg != got {
			t.Errorf("whitespace/case variant broke invariance: raw(%q)=(%+v,%v) vs variant(%q)=(%+v,%v)",
				in.Provider, got, ok, variant, varCfg, varOK)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
