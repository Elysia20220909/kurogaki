package server

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
)

// PR #109: sameLLMEndpoint と savedKeyFor の性質。
// - 反射性・対称性
// - 前後の空白、末尾の /、プロバイダーごとの接尾辞（/chat/completions・/responses・/v1/messages）に対する不変性
// - ホスト部の 1 文字変更で同一性が崩れること
// - savedKey が空なら常に ("", false)
// - savedKeyFor が非空キーを返すのは sameLLMEndpoint が真のときだけ

type pbtEndpointCase struct {
	Provider       string
	OtherProvider  string
	Scheme         string
	Host           string
	MutatedHost    string
	Port           string
	Path           string
	LeadWS         string
	TrailWS        string
	ExtraSlashes1  string
	ExtraSlashes2  string
	ProvLeadWS     string
	ProvTrailWS    string
	SavedKey       string
	ArbitraryProvA string
	ArbitraryURLA  string
	ArbitraryProvB string
	ArbitraryURLB  string
}

func pbtGenWS(r *rand.Rand) string {
	chars := []byte{' ', '\t', '\n', '\r'}
	n := r.Intn(4)
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}

func pbtGenSlashes(r *rand.Rand) string {
	return strings.Repeat("/", r.Intn(4))
}

func pbtGenHost(r *rand.Rand) (host, mutated string) {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	label := func(minLen, maxLen int) string {
		n := minLen + r.Intn(maxLen-minLen+1)
		b := make([]byte, n)
		for i := range b {
			b[i] = chars[r.Intn(len(chars))]
		}
		return string(b)
	}
	host = label(2, 8) + "." + label(2, 6) + ".test"
	// Pick a character index in host that is not '.' and mutate it to a strictly different char.
	var idxs []int
	for i := 0; i < len(host); i++ {
		if host[i] != '.' {
			idxs = append(idxs, i)
		}
	}
	pos := idxs[r.Intn(len(idxs))]
	orig := host[pos]
	var repl byte
	for {
		c := chars[r.Intn(len(chars))]
		if c != orig {
			repl = c
			break
		}
	}
	b := []byte(host)
	b[pos] = repl
	return host, string(b)
}

func pbtProviderSuffix(provider string) string {
	switch provider {
	case "openai":
		return "/chat/completions"
	case "openai-responses":
		return "/responses"
	default:
		return "/v1/messages"
	}
}

func (pbtEndpointCase) Generate(r *rand.Rand, _ int) reflect.Value {
	providers := []string{"anthropic", "openai", "openai-responses"}
	pIdx := r.Intn(len(providers))
	otherIdx := (pIdx + 1 + r.Intn(len(providers)-1)) % len(providers)
	schemes := []string{"https", "http"}
	ports := []string{"", ":8080", ":443", ":11434"}
	paths := []string{"", "/v1", "/api/v1", "/proxy/llm"}

	host, mutated := pbtGenHost(r)
	arbProvs := []string{"anthropic", "openai", "openai-responses", "", " other ", "  openai  "}
	arbURLs := []string{
		"", "https://a.example.test", "https://a.example.test/", " https://a.example.test/v1 ",
		"https://a.example.test/v1/chat/completions", "https://a.example.test/v1/responses",
		"https://a.example.test/v1/messages", "https://b.example.test/v1",
	}

	var savedKey string
	if r.Intn(4) != 0 {
		savedKey = fmt.Sprintf("saved-test-key-%d", r.Intn(10000))
	}

	return reflect.ValueOf(pbtEndpointCase{
		Provider:       providers[pIdx],
		OtherProvider:  providers[otherIdx],
		Scheme:         schemes[r.Intn(len(schemes))],
		Host:           host,
		MutatedHost:    mutated,
		Port:           ports[r.Intn(len(ports))],
		Path:           paths[r.Intn(len(paths))],
		LeadWS:         pbtGenWS(r),
		TrailWS:        pbtGenWS(r),
		ExtraSlashes1:  pbtGenSlashes(r),
		ExtraSlashes2:  pbtGenSlashes(r),
		ProvLeadWS:     pbtGenWS(r),
		ProvTrailWS:    pbtGenWS(r),
		SavedKey:       savedKey,
		ArbitraryProvA: arbProvs[r.Intn(len(arbProvs))],
		ArbitraryURLA:  arbURLs[r.Intn(len(arbURLs))],
		ArbitraryProvB: arbProvs[r.Intn(len(arbProvs))],
		ArbitraryURLB:  arbURLs[r.Intn(len(arbURLs))],
	})
}

func TestSameLLMEndpointPropertiesPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(10901)),
	}
	prop := func(tc pbtEndpointCase) bool {
		base := tc.Scheme + "://" + tc.Host + tc.Port + tc.Path
		mutated := tc.Scheme + "://" + tc.MutatedHost + tc.Port + tc.Path

		// 1) Reflexivity on both structured and arbitrary inputs.
		if !sameLLMEndpoint(tc.Provider, base, tc.Provider, base) {
			t.Errorf("reflexivity failed for (%q, %q)", tc.Provider, base)
			return false
		}
		if !sameLLMEndpoint(tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvA, tc.ArbitraryURLA) {
			t.Errorf("reflexivity failed for arbitrary (%q, %q)", tc.ArbitraryProvA, tc.ArbitraryURLA)
			return false
		}

		// 2) Symmetry on arbitrary pairs.
		ab := sameLLMEndpoint(tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvB, tc.ArbitraryURLB)
		ba := sameLLMEndpoint(tc.ArbitraryProvB, tc.ArbitraryURLB, tc.ArbitraryProvA, tc.ArbitraryURLA)
		if ab != ba {
			t.Errorf("symmetry failed for (%q,%q) vs (%q,%q): ab=%v ba=%v",
				tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvB, tc.ArbitraryURLB, ab, ba)
			return false
		}

		// 3) Formatting invariance: whitespace, trailing slashes, provider-specific endpoint suffix.
		suffix := pbtProviderSuffix(tc.Provider)
		formattedProv := tc.ProvLeadWS + tc.Provider + tc.ProvTrailWS
		formattedSlashes := tc.LeadWS + base + tc.ExtraSlashes1 + tc.TrailWS
		formattedSuffix := tc.LeadWS + base + suffix + tc.ExtraSlashes2 + tc.TrailWS
		if !sameLLMEndpoint(tc.Provider, base, formattedProv, formattedSlashes) {
			t.Errorf("whitespace/slash invariance failed: (%q,%q) vs (%q,%q)",
				tc.Provider, base, formattedProv, formattedSlashes)
			return false
		}
		if !sameLLMEndpoint(tc.Provider, base, formattedProv, formattedSuffix) {
			t.Errorf("endpoint suffix invariance failed: (%q,%q) vs (%q,%q)",
				tc.Provider, base, formattedProv, formattedSuffix)
			return false
		}

		// 4) 1-char host mutation breaks equality.
		if sameLLMEndpoint(tc.Provider, base, tc.Provider, mutated) {
			t.Errorf("1-char host mutation unexpectedly matched: %q vs %q", base, mutated)
			return false
		}

		// 5) Distinct canonical provider breaks equality.
		if sameLLMEndpoint(tc.Provider, base, tc.OtherProvider, base) {
			t.Errorf("distinct providers matched for same base %q: %q vs %q", base, tc.Provider, tc.OtherProvider)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestSavedKeyForPropertiesPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(10902)),
	}
	prop := func(tc pbtEndpointCase) bool {
		// 1) Empty savedKey always yields ("", false), regardless of endpoints.
		if k, blocked := savedKeyFor(tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvB, tc.ArbitraryURLB, ""); k != "" || blocked {
			t.Errorf("empty savedKey returned (%q, %v); want (\"\", false)", k, blocked)
			return false
		}

		base := tc.Scheme + "://" + tc.Host + tc.Port + tc.Path
		mutated := tc.Scheme + "://" + tc.MutatedHost + tc.Port + tc.Path

		// 2) Arbitrary pair contract: non-empty key returned iff sameLLMEndpoint is true and savedKey != "".
		same := sameLLMEndpoint(tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvB, tc.ArbitraryURLB)
		gotKey, gotBlocked := savedKeyFor(tc.ArbitraryProvA, tc.ArbitraryURLA, tc.ArbitraryProvB, tc.ArbitraryURLB, tc.SavedKey)
		if tc.SavedKey == "" {
			if gotKey != "" || gotBlocked {
				t.Errorf("empty savedKey returned (%q, %v)", gotKey, gotBlocked)
				return false
			}
		} else if same {
			if gotKey != tc.SavedKey || gotBlocked {
				t.Errorf("same endpoint returned (%q, %v); want (%q, false)", gotKey, gotBlocked, tc.SavedKey)
				return false
			}
		} else {
			if gotKey != "" || !gotBlocked {
				t.Errorf("different endpoint returned (%q, %v); want (\"\", true)", gotKey, gotBlocked)
				return false
			}
		}

		// 3) 1-char host mutation never leaks a non-empty savedKey.
		if tc.SavedKey != "" {
			if k, blocked := savedKeyFor(tc.Provider, mutated, tc.Provider, base, tc.SavedKey); k != "" || !blocked {
				t.Errorf("mutated host %q leaked savedKey for %q: (%q, %v)", mutated, base, k, blocked)
				return false
			}
			// Formatting variant still reuses savedKey.
			suffix := pbtProviderSuffix(tc.Provider)
			formatted := tc.LeadWS + base + suffix + tc.ExtraSlashes2 + tc.TrailWS
			if k, blocked := savedKeyFor(tc.Provider, formatted, tc.Provider, base, tc.SavedKey); k != tc.SavedKey || blocked {
				t.Errorf("formatted same endpoint %q rejected savedKey for %q: (%q, %v)", formatted, base, k, blocked)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
