package intercept

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf16"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// PR #67 (pre-fix compatible via Interceptor.Match with pre-populated cached rules):
// Any command string s and non-empty substring p matched by contains/regex(QuoteMeta(p))
// must match both plain JSON {"command": s} and JSON where characters are \uXXXX-escaped.
// Patterns matching raw JSON text must continue to match.

func encodeAllUnicodeEscapes(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r <= 0xFFFF {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func encodePartialUnicodeEscapes(s string, rng *rand.Rand) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r < 0x20 || r == '"' || r == '\\' || rng.Intn(2) == 0 {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			}
		} else {
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func TestInterceptSeesThroughJSONUnicodeEscapesProperty(t *testing.T) {
	alphabet := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_/.'\"\\$|;&\t日本語")
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6701)),
	}
	prop := func(seed int64, rawLen uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		n := 2 + int(rawLen%40)
		runes := make([]rune, n)
		for i := range runes {
			runes[i] = alphabet[rng.Intn(len(alphabet))]
		}
		cmd := string(runes)

		// Choose a non-empty substring p of cmd (by rune boundaries so UTF-8 stays valid).
		start := rng.Intn(n)
		end := start + 1 + rng.Intn(n-start)
		sub := string(runes[start:end])

		plainVal, err := json.Marshal(cmd)
		if err != nil {
			return false
		}
		plainJSON := []byte(`{"command":` + string(plainVal) + `}`)
		allEscJSON := []byte(`{"command":` + encodeAllUnicodeEscapes(cmd) + `}`)
		partEscJSON := []byte(`{"command":` + encodePartialUnicodeEscapes(cmd, rng) + `}`)
		nestedEscJSON := []byte(`{"steps":[{"run":` + encodeAllUnicodeEscapes(cmd) + `}]}`)

		// Sanity-check that our escaped JSON decodes back to the exact command string.
		var check struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(allEscJSON, &check); err != nil || check.Command != cmd {
			t.Logf("invalid escaped JSON fixture: err=%v got=%q want=%q", err, check.Command, cmd)
			return false
		}

		strRule := compiledRule{
			InterceptRule: db.InterceptRule{
				ID:          1,
				Name:        "pbt-string",
				MatchTarget: "tool_input",
				MatchType:   "string",
				Pattern:     sub,
				Action:      "deny",
				Enabled:     true,
			},
		}
		rePat := regexp.QuoteMeta(sub)
		reRule := compiledRule{
			InterceptRule: db.InterceptRule{
				ID:          2,
				Name:        "pbt-regex",
				MatchTarget: "tool_input",
				MatchType:   "regex",
				Pattern:     rePat,
				Action:      "deny",
				Enabled:     true,
			},
			re: regexp.MustCompile(rePat),
		}

		for _, rule := range []compiledRule{strRule, reRule} {
			ic := &Interceptor{cached: []compiledRule{rule}}
			for label, payload := range map[string][]byte{
				"plain":          plainJSON,
				"all-unicode":    allEscJSON,
				"partial-escape": partEscJSON,
				"nested-escape":  nestedEscJSON,
			} {
				dec, matched := ic.Match("Bash", payload)
				if !matched || dec.Action != "deny" {
					t.Logf("rule %s (%q) missed %s JSON for cmd=%q: payload=%s", rule.MatchType, sub, label, cmd, payload)
					return false
				}
			}
		}

		// Raw-JSON backward compatibility: pattern matching raw JSON structure must still hit.
		rawPat := `"command":`
		icRaw := &Interceptor{cached: []compiledRule{{
			InterceptRule: db.InterceptRule{
				ID: 3, Name: "pbt-raw", MatchTarget: "tool_input", MatchType: "string",
				Pattern: rawPat, Action: "deny", Enabled: true,
			},
		}}}
		if dec, matched := icRaw.Match("Bash", plainJSON); !matched || dec.Action != "deny" {
			t.Logf("raw JSON pattern %q stopped matching %s", rawPat, plainJSON)
			return false
		}

		// Unrelated pattern absent from both raw and decoded text must not match.
		sentinel := "__PBT_ABSENT_SENTINEL_9f8e7d__"
		icMiss := &Interceptor{cached: []compiledRule{{
			InterceptRule: db.InterceptRule{
				ID: 4, Name: "pbt-miss", MatchTarget: "tool_input", MatchType: "string",
				Pattern: sentinel, Action: "deny", Enabled: true,
			},
		}}}
		if _, matched := icMiss.Match("Bash", allEscJSON); matched {
			t.Logf("absent sentinel %q unexpectedly matched %s", sentinel, allEscJSON)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
