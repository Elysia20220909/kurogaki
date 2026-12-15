package intercept

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func inputRegexRule(pattern string) compiledRule {
	return compileForTest(db.InterceptRule{MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern})
}

// mayMatchText reports whether the prefilter lets r's regex run on the single text s.
func mayMatchText(r compiledRule, s string) bool { return r.mayMatch(newJudged([]string{s})) }

// manyWords returns an alternation of n words with no common prefix, which the parser would
// factor out.
func manyWords(n int) string {
	words := make([]string, n)
	for i := range words {
		words[i] = string(rune(0x4E00+i)) + "z"
	}
	return strings.Join(words, "|")
}

func TestRequiredLiterals(t *testing.T) {
	for _, c := range []struct {
		pattern string
		want    []string
	}{
		{`rm`, []string{"RM"}},
		{`(?i)rm`, []string{"RM"}},
		{`\brm\b`, []string{"RM"}},
		{`(?i)straße`, []string{"STRAßE"}},
		{`(?i)\x{212A}ill`, []string{"KILL"}},
		{`ſ`, []string{"S"}},
		{`foo|bar`, []string{"FOO", "BAR"}},
		{`(?:foo|bar)baz`, []string{"BAZ"}},
		{`(?:ab){2}`, []string{"AB"}},
		{`(ab)+`, []string{"AB"}},
		{`x\.ya?`, []string{"X.Y"}},
		{`\Qa.b\E`, []string{"A.B"}},
		{`a(?i)bc`, []string{"BC"}},
		// Nothing is required: the regex always runs.
		{`a*`, nil},
		{`x?`, nil},
		{`(?:ab){0,3}`, nil},
		{`(?:)`, nil},
		{`foo|`, nil},
		{`foo|[a-z]+`, nil},
		{`[a-z]+`, nil},
		{`.`, nil},
		{`^$`, nil},
		{`\x{FFFD}`, nil},
		{`(`, nil},
		{manyWords(maxRequiredLiterals + 1), nil},
	} {
		if got := requiredLiterals(c.pattern); !reflect.DeepEqual(got, c.want) {
			t.Errorf("requiredLiterals(%q) = %q, want %q", c.pattern, got, c.want)
		}
	}
}

// Every built-in rule gets literals; a rule without them would run over every input again.
func TestSeededRulesHaveRequiredLiterals(t *testing.T) {
	for _, p := range seededPatterns(t) {
		if requiredLiterals(p) == nil {
			t.Errorf("no required literals for seeded pattern %q", p)
		}
	}
}

// The benchmark inputs run only the regexes whose literals they contain: none for the 64 KB file
// that mentions no rule word, a few for the others. This counts regex runs, not time, so it is
// stable on any machine.
func TestPrefilterSkipsRulesOnBenchInputs(t *testing.T) {
	rules := seededOnly(t)
	for _, c := range []struct {
		name string
		v    map[string]any
		max  int
	}{
		{"small Bash", benchSmallBash, 2},
		{"64 KB Write", benchWrite64K, 0},
		{"64 KB Write with rule words", benchWrite64KWords, 6},
	} {
		raw, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		in := newJudged(inputForms(raw))
		var ran []string
		for _, r := range rules {
			if r.mayMatch(in) {
				ran = append(ran, r.Pattern)
			}
		}
		if len(ran) > c.max {
			t.Errorf("%s: %d of %d regexes run, want at most %d:\n%s", c.name, len(ran), len(rules), c.max, strings.Join(ran, "\n"))
		}
	}
}

// Case folding beyond ASCII: (?i) treats k, K and the Kelvin sign as one letter, and s, S and ſ.
// The prefilter must not skip a rule on such a spelling.
func TestPrefilterFoldsLikeTheRegexp(t *testing.T) {
	for _, c := range []struct{ pattern, subject string }{
		{`(?i)kill`, "\u212aill"},
		{`(?i)\x{212A}ILL`, "kill"},
		{`(?i)rm -rf`, "rm -r\u017f"[:0] + "RM -RF"},
		{`(?i)drop\s+table`, "dRoP TABLE"},
		{`(?i)ssh`, "\u017f\u017fh"},
		{`(?i)straße`, "STRAẞE"},
		{`(?i)μ`, "µ"},
		{`(?i)σ`, "ς"},
		{`rm`, "\xffrm\xfe"},
		{`(?i)a(?-i)B`, "AB"},
	} {
		re := regexp.MustCompile(c.pattern)
		if !re.MatchString(c.subject) {
			t.Fatalf("fixture: %q does not match %q", c.pattern, c.subject)
		}
		if !mayMatchText(inputRegexRule(c.pattern), c.subject) {
			t.Errorf("prefilter skipped %q on %q, which it matches", c.pattern, c.subject)
		}
	}
}

// Rules other than tool_input regexes are never skipped.
func TestPrefilterLeavesOtherRulesAlone(t *testing.T) {
	name := compileForTest(db.InterceptRule{MatchTarget: "tool_name", MatchType: "regex", Pattern: `^Bash$`})
	str := compileForTest(db.InterceptRule{MatchTarget: "tool_input", MatchType: "string", Pattern: "rm"})
	for _, r := range []compiledRule{name, str} {
		if !mayMatchText(r, "nothing here") {
			t.Errorf("%s/%s rule was skipped", r.MatchTarget, r.MatchType)
		}
	}
}

// Random regexes over letters with tricky case folding, against random texts: whenever the regex
// matches a text, the prefilter lets it run. The seed is fixed, so a failure reproduces.
func TestPrefilterNeverSkipsAMatchRandom(t *testing.T) {
	alphabet := []string{"a", "b", "k", "K", "\u212a", "s", "S", "\u017f", "ß", "ẞ", "-", " ", "\xff"}
	rng := rand.New(rand.NewPCG(1, 2))
	var gen func(depth int) string
	gen = func(depth int) string {
		if depth == 0 {
			return regexp.QuoteMeta(alphabet[rng.IntN(len(alphabet)-1)])
		}
		switch rng.IntN(12) {
		case 0, 1:
			return gen(depth-1) + gen(depth-1)
		case 2:
			return gen(depth-1) + "|" + gen(depth-1)
		case 3:
			return "(?:" + gen(depth-1) + ")*"
		case 4:
			return "(" + gen(depth-1) + ")+"
		case 5:
			return "(?:" + gen(depth-1) + ")?"
		case 6:
			return "(?:" + gen(depth-1) + "){" + []string{"0,2", "1,2", "2"}[rng.IntN(3)] + "}"
		case 7:
			return "(?i:" + gen(depth-1) + ")"
		case 8:
			return "[ab" + alphabet[rng.IntN(len(alphabet)-1)] + "]"
		case 9:
			return "." + gen(depth-1)
		case 10:
			return `\b` + gen(depth-1)
		default:
			return gen(depth - 1)
		}
	}
	matched, skipped := 0, 0
	for range 4000 {
		pattern := gen(1 + rng.IntN(4))
		if rng.IntN(2) == 0 {
			pattern = "(?i)" + pattern
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			t.Fatalf("generated %q: %v", pattern, err)
		}
		r := inputRegexRule(pattern)
		for range 40 {
			var b strings.Builder
			for range rng.IntN(10) {
				b.WriteString(alphabet[rng.IntN(len(alphabet))])
			}
			s := b.String()
			may := mayMatchText(r, s)
			if re.MatchString(s) {
				matched++
				if !may {
					t.Fatalf("prefilter skipped %q on %q, which it matches (literals %q)", pattern, s, r.need)
				}
			} else if !may {
				skipped++
			}
		}
	}
	// Not vacuous: the regexes both matched and were skipped many times.
	if matched < 10000 || skipped < 10000 {
		t.Fatalf("matched %d, skipped %d: the generator no longer exercises both sides", matched, skipped)
	}
}

// FuzzPrefilterNeverSkipsAMatch checks the same on arbitrary patterns and texts.
func FuzzPrefilterNeverSkipsAMatch(f *testing.F) {
	for _, c := range [][2]string{
		{`(?i)kill`, "\u212aill"},
		{`(?i)ssh`, "\u017f\u017fh"},
		{`(?i)straße`, "STRAẞE"},
		{`rm`, "\xffrm\xfe"},
		{`\x{FFFD}`, "\xff"},
		{`(?i)a(?-i)B`, "AB"},
		{`(?:ab){0,3}c|d+`, "ddd"},
		{`foo|`, ""},
		{seededRmRf, "RM -RF /"},
	} {
		f.Add(c[0], c[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return
		}
		if re.MatchString(s) && !mayMatchText(inputRegexRule(pattern), s) {
			t.Fatalf("prefilter skipped %q on %q, which it matches (literals %q)", pattern, s, requiredLiterals(pattern))
		}
	})
}
