package agent

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"testing/quick"

	"github.com/Elysia20220909/liminwall/internal/containment/runner"
)

// PR #69: secretEnvKey classification and WithoutSecrets order/scrubbing property.

func randomCase(rng *rand.Rand, s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if rng.Intn(2) == 0 {
			b.WriteString(strings.ToLower(string(r)))
		} else {
			b.WriteString(strings.ToUpper(string(r)))
		}
	}
	return b.String()
}

func TestShellEnvSecretClassificationAndWithoutSecretsProperty(t *testing.T) {
	fixedNames := []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "PGPASSWORD", "DATABASE_URL"}
	suffixes := []string{"_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD"}
	prefixes := []string{"FOO", "BAR", "MY_SVC", "SHODAN", "GITHUB", "DB", "APP_1"}

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6901)),
	}
	prop := func(seed int64) bool {
		rng := rand.New(rand.NewSource(seed))

		// Build a random keep list (may include LIMINWALL_* names to prove they stay secret).
		var keepEntries []string
		keepMap := map[string]bool{}
		keepCount := rng.Intn(4)
		for range keepCount {
			var name string
			switch rng.Intn(3) {
			case 0:
				name = fmt.Sprintf("LIMINWALL_CUSTOM_%d", rng.Intn(10))
			case 1:
				name = fixedNames[rng.Intn(len(fixedNames))]
			default:
				name = prefixes[rng.Intn(len(prefixes))] + suffixes[rng.Intn(len(suffixes))]
			}
			keepEntries = append(keepEntries, " "+randomCase(rng, name)+" ")
			keepMap[strings.ToUpper(name)] = true
		}
		t.Setenv(agentEnvKeepVar, strings.Join(keepEntries, ","))

		// Expected predicate matching the documented specification (including runner.AddrVar exemption).
		wantSecret := func(key string) bool {
			u := strings.ToUpper(key)
			if u == runner.AddrVar {
				return false
			}
			if strings.HasPrefix(u, "LIMINWALL_") {
				return true
			}
			if keepMap[u] {
				return false
			}
			if slices.Contains(fixedNames, u) {
				return true
			}
			for _, suf := range suffixes {
				if strings.HasSuffix(u, suf) {
					return true
				}
			}
			return false
		}

		// Construct a mixed environment slice of secret, kept, ordinary, LIMINWALL_*, runner.AddrVar, and malformed entries.
		n := 4 + rng.Intn(16)
		env := make([]string, 0, n)
		wantOut := make([]string, 0, n)

		for i := range n {
			var entry string
			var key string
			hasEq := true
			switch rng.Intn(7) {
			case 0: // LIMINWALL_* (must always be secret even if in keepMap)
				key = randomCase(rng, fmt.Sprintf("LIMINWALL_CUSTOM_%d", rng.Intn(10)))
				entry = key + "=val"
			case 1: // runner.AddrVar (explicitly non-secret for relay)
				key = randomCase(rng, runner.AddrVar)
				entry = key + "=runner:8790"
			case 2: // Fixed secret name
				key = randomCase(rng, fixedNames[rng.Intn(len(fixedNames))])
				entry = key + "=fixedval"
			case 3: // Secret suffix
				key = randomCase(rng, prefixes[rng.Intn(len(prefixes))]+suffixes[rng.Intn(len(suffixes))])
				entry = key + "=sufval"
			case 4: // Ordinary key
				key = fmt.Sprintf("ORDINARY_VAR_%d", i)
				entry = key + "=ok"
			case 5: // Ordinary key containing secret substring in the middle (not suffix)
				key = fmt.Sprintf("TOKEN_COUNT_%d", i)
				entry = key + "=42"
			default: // Malformed entry without '='
				hasEq = false
				entry = fmt.Sprintf("MALFORMED_ENTRY_%d", i)
			}

			if hasEq {
				got := secretEnvKey(key, keepMap)
				want := wantSecret(key)
				if got != want {
					t.Logf("secretEnvKey(%q, keep=%v) = %v, want %v", key, keepMap, got, want)
					return false
				}
				if !want {
					wantOut = append(wantOut, entry)
				}
			} else {
				wantOut = append(wantOut, entry)
			}
			env = append(env, entry)
		}

		gotOut := WithoutSecrets(env)
		if !slices.Equal(gotOut, wantOut) {
			t.Logf("WithoutSecrets mismatch:\n got=%v\nwant=%v\nkeep=%q", gotOut, wantOut, strings.Join(keepEntries, ","))
			return false
		}
		// Double-check no secret remains in output.
		for _, kv := range gotOut {
			if k, _, ok := strings.Cut(kv, "="); ok && wantSecret(k) {
				t.Logf("secret %q leaked through WithoutSecrets", kv)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
