package intercept

import (
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Before running a tool_input regex rule over a large input, Match checks whether the input
// contains any of the literals every match of that regex must contain. Most calls contain none of
// them for most rules, and a substring search is far cheaper than a regex scan of the same text.
//
// The check may only ever answer "cannot match" when the regex really cannot match: a wrong
// answer would let a call past a deny rule. So the literals are compared after case folding both
// sides with the same per-rune mapping, and any construct the derivation does not understand
// gives no literals, which means "always run the regex".

// maxRequiredLiterals bounds the literals kept for one rule; a rule with more alternatives than
// this is not worth checking one by one, and runs its regex as before.
const maxRequiredLiterals = 32

// requiredLiterals returns case-folded strings such that, whenever the regex pattern matches a
// text s, foldText(s) contains at least one of them. It returns nil when it finds no such set, and
// the rule is then always run.
func requiredLiterals(pattern string) []string {
	// The same flags regexp.Compile uses, so the tree is the one the compiled regex runs.
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	lits := literalsOf(re)
	if len(lits) == 0 || len(lits) > maxRequiredLiterals {
		return nil
	}
	return lits
}

// literalsOf returns folded strings one of which every match of re contains, or nil.
func literalsOf(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		// With or without (?i): a case-sensitive match is also equal after folding.
		for _, r := range re.Rune {
			// The regexp reads invalid UTF-8 as U+FFFD; leave such literals out instead of
			// relying on the two readings agreeing.
			if r == utf8.RuneError || !utf8.ValidRune(r) {
				return nil
			}
		}
		return []string{foldText(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return literalsOf(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalsOf(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		// Every part is in every match, so any one part's literals will do; keep the most selective.
		var best []string
		for _, sub := range re.Sub {
			if l := literalsOf(sub); l != nil && moreSelective(l, best) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		// A match takes one branch, so it needs one literal from each branch's set; a branch
		// without literals means there is no set.
		var all []string
		for _, sub := range re.Sub {
			l := literalsOf(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		return all
	default:
		// Star, quest, classes, any-char, anchors, empty match: nothing is required.
		return nil
	}
}

// moreSelective reports whether literal set a filters better than b: a longer shortest literal,
// then fewer literals. A nil b loses to any set.
func moreSelective(a, b []string) bool {
	if b == nil {
		return true
	}
	if la, lb := shortest(a), shortest(b); la != lb {
		return la > lb
	}
	return len(a) < len(b)
}

func shortest(lits []string) int {
	n := -1
	for _, l := range lits {
		if n < 0 || len(l) < n {
			n = len(l)
		}
	}
	return n
}

// foldText maps every rune of s to the smallest rune in its simple case-folding orbit, which is
// the set of runes a (?i) regexp treats as equal (k, K and the Kelvin sign; s, S and ſ). It reads
// s the way the regexp does, so invalid bytes become U+FFFD.
func foldText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			// For ASCII letters the smallest rune of the orbit is the upper case letter.
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			b.WriteByte(c)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(foldRune(r))
		i += n
	}
	return b.String()
}

func foldRune(r rune) rune {
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return least
}

// judged is the input of one tool call as tool_input rules see it: its forms, and their folded
// copies, made on first use and shared by every rule.
type judged struct {
	forms  []string
	folded []string
	made   []bool
}

func newJudged(forms []string) *judged {
	return &judged{forms: forms, folded: make([]string, len(forms)), made: make([]bool, len(forms))}
}

func (j *judged) fold(i int) string {
	if !j.made[i] {
		j.folded[i] = foldText(j.forms[i])
		j.made[i] = true
	}
	return j.folded[i]
}

// mayMatch is false only when r cannot match the call: r is a tool_input regex rule and no form of
// the input contains any of its required literals. Otherwise ruleMatches decides.
func (r compiledRule) mayMatch(in *judged) bool {
	if r.need == nil || r.MatchTarget != "tool_input" {
		return true
	}
	for i := range in.forms {
		f := in.fold(i)
		for _, lit := range r.need {
			if strings.Contains(f, lit) {
				return true
			}
		}
	}
	return false
}
