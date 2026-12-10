package server

import (
	"math/rand/v2"
	"net/url"
	"testing"
)

// #103: interceptFilterParams は decision_source に "", "model", "rule", "policy", "unknown" だけを
// 受け入れ、それ以外の任意の文字列（大文字・空白付き・SQL 断片など）を拒否する。
func TestPBTPMid103InterceptFilterParamsAcceptsPolicyAndRejectsOthers(t *testing.T) {
	rng := rand.New(rand.NewPCG(10305, 10306))
	allowedSources := map[string]bool{
		"":        true,
		"model":   true,
		"rule":    true,
		"policy":  true,
		"unknown": true,
	}
	statuses := []string{"", "pending", "allowed", "denied", "timeout"}

	// All valid sources combined with every valid status.
	for src := range allowedSources {
		for _, st := range statuses {
			q := url.Values{}
			if src != "" {
				q.Set("decision_source", src)
			}
			if st != "" {
				q.Set("status", st)
			}
			got, err := interceptFilterParams(q)
			if err != nil {
				t.Fatalf("valid filter (status=%q, source=%q) rejected: %v", st, src, err)
			}
			if got.DecisionSource != src || got.Status != st {
				t.Fatalf("filter mismatch: got %+v, want status=%q source=%q", got, st, src)
			}
		}
	}

	// Random invalid decision_source strings must be rejected.
	edgeInvalid := []string{"POLICY", "Policy", " policy", "policy ", "policy' OR 1=1--", "always_ask", "guard"}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_- '"
	for i := range 80 {
		var cand string
		if i < len(edgeInvalid) {
			cand = edgeInvalid[i]
		} else {
			n := 1 + rng.IntN(16)
			b := make([]byte, n)
			for j := range b {
				b[j] = alphabet[rng.IntN(len(alphabet))]
			}
			cand = string(b)
			if allowedSources[cand] {
				cand += "_x"
			}
		}
		if _, err := interceptFilterParams(url.Values{"decision_source": {cand}}); err == nil {
			t.Fatalf("invalid decision_source %q was accepted", cand)
		}
	}
}
