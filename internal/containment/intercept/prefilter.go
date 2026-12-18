package intercept

import (
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// Before running a tool_input regex rule over a large input, Match checks whether the input
// contains all required literal groups that every match of that regex must contain. Most calls
// miss at least one required group for most rules, and a byte/SIMD substring check is orders of
// magnitude cheaper than running Go's RE2 engine across 64 KB of text.
//
// Soundness invariant: mayMatchForm may only answer false when the regex truly cannot match that
// form. Every literal is compared after identical simple case folding on both sides, and any
// construct whose required literals cannot be proven yields nil (meaning "always run the regex").

// maxRequiredLiterals bounds the literals kept for one alternative group; a group with more
// alternatives than this is not worth checking one by one, and falls back to running the regex.
const maxRequiredLiterals = 32

// requiredLiterals returns the single most selective case-folded literal set such that, whenever
// pattern matches s, foldText(s) contains at least one of them. Kept as the primary API for unit
// tests and callers inspecting the strongest group.
func requiredLiterals(pattern string) []string {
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

// requiredLiteralGroups returns a conjunction of folded literal groups: whenever pattern matches
// a text s, for EVERY group g in the returned slice, foldText(s) contains at least one literal
// from g. Groups are deduplicated and sorted by selectivity (longest shortest-literal first, then
// fewest alternatives) so the fastest rejector runs first.
func requiredLiteralGroups(pattern string) [][]string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	groups := literalGroupsOf(re)
	if len(groups) == 0 {
		return nil
	}
	// Filter oversized groups, deduplicate identical groups, and order most selective first.
	valid := make([][]string, 0, len(groups))
	seen := make(map[string]bool, len(groups))
	for _, g := range groups {
		if len(g) == 0 || len(g) > maxRequiredLiterals {
			continue
		}
		g = dedupLiterals(g)
		key := strings.Join(g, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		valid = append(valid, g)
	}
	if len(valid) == 0 {
		return nil
	}
	sort.SliceStable(valid, func(i, j int) bool {
		return moreSelective(valid[i], valid[j])
	})
	return valid
}

func dedupLiterals(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// literalGroupsOf returns sound conjunction groups required by every match of re.
func literalGroupsOf(re *syntax.Regexp) [][]string {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r == utf8.RuneError || !utf8.ValidRune(r) {
				return nil
			}
		}
		return [][]string{{foldText(string(re.Rune))}}
	case syntax.OpCapture, syntax.OpPlus:
		return literalGroupsOf(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalGroupsOf(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		var out [][]string
		for k := 0; k < len(re.Sub); k++ {
			sub := re.Sub[k]
			if k+1 < len(re.Sub) {
				if merged := mergeLiteralWithNextPrefix(sub, re.Sub[k+1]); merged != nil {
					out = append(out, merged)
				}
			}
			if gs := literalGroupsOf(sub); len(gs) > 0 {
				out = append(out, gs...)
			}
		}
		return out
	case syntax.OpAlternate:
		// A match takes one branch: pick the single most selective group from each branch and
		// union them into one alternative group. If any branch has no required literal, nil.
		var union []string
		for _, sub := range re.Sub {
			l := literalsOf(sub)
			if l == nil {
				return nil
			}
			union = append(union, l...)
			if len(union) > maxRequiredLiterals {
				return nil
			}
		}
		if len(union) == 0 {
			return nil
		}
		return [][]string{union}
	default:
		return nil
	}
}

// literalsOf returns folded strings one of which every match of re contains, or nil.
func literalsOf(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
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
		var best []string
		for k := 0; k < len(re.Sub); k++ {
			sub := re.Sub[k]
			if k+1 < len(re.Sub) {
				if merged := mergeLiteralWithNextPrefix(sub, re.Sub[k+1]); merged != nil {
					if moreSelective(merged, best) {
						best = merged
					}
				}
			}
			if l := literalsOf(sub); l != nil && moreSelective(l, best) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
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
		return nil
	}
}

func mergeLiteralWithNextPrefix(sub, next *syntax.Regexp) []string {
	if sub.Op != syntax.OpLiteral || (next.Op == syntax.OpLiteral && hasCaseLetter(sub.Rune)) || !validConstrainedLiteralRunes(sub.Rune) {
		return nil
	}
	alts := prefixLiteralsOf(next)
	if len(alts) == 0 || len(alts) > maxRequiredLiterals {
		return nil
	}
	p := foldText(string(sub.Rune))
	merged := make([]string, len(alts))
	for i, a := range alts {
		merged[i] = p + a
	}
	return merged
}

// prefixLiteralsOf returns folded prefixes one of which every match of re starts with, or nil.
func prefixLiteralsOf(re *syntax.Regexp) []string {
	cs := prefixConstrainedOf(re)
	if len(cs) == 0 {
		return nil
	}
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.lit
	}
	return out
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
	// Fast check: if pure ASCII with no lowercase letters, return s without allocating.
	hasLower := false
	pureASCII := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			pureASCII = false
			break
		}
		if 'a' <= c && c <= 'z' {
			hasLower = true
		}
	}
	if pureASCII {
		if !hasLower {
			return s
		}
		buf := make([]byte, len(s))
		if foldASCIIUpperDispatch(s, buf) {
			return unsafe.String(unsafe.SliceData(buf), len(buf))
		}
	}
	return foldTextUnicode(s)
}

func foldTextUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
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

var foldBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

// judged is the input of one tool call as tool_input rules see it: its forms, and their folded
// copies, made on first use and shared by every rule. Pooled ASCII scratch buffers are released
// when Match finishes via release().
type judged struct {
	forms      []string
	folded     []string
	ascii      []bool
	made       []bool
	pooled     []*[]byte
	formPooled []*[]byte
}

func newJudged(forms []string) *judged {
	return &judged{
		forms:  forms,
		folded: make([]string, len(forms)),
		ascii:  make([]bool, len(forms)),
		made:   make([]bool, len(forms)),
	}
}

func (j *judged) release() {
	for _, bp := range j.pooled {
		if cap(*bp) <= 256*1024 {
			*bp = (*bp)[:0]
			foldBufPool.Put(bp)
		}
	}
	j.pooled = nil
	for _, bp := range j.formPooled {
		putPooledBuf(bp)
	}
	j.formPooled = nil
}

func (j *judged) fold(i int) string {
	if !j.made[i] {
		s := j.forms[i]
		if len(s) == 0 {
			j.folded[i] = ""
			j.ascii[i] = true
			j.made[i] = true
			return ""
		}
		bp := foldBufPool.Get().(*[]byte)
		if cap(*bp) < len(s) {
			*bp = make([]byte, len(s))
		} else {
			*bp = (*bp)[:len(s)]
		}
		if foldASCIIUpperDispatch(s, *bp) {
			j.pooled = append(j.pooled, bp)
			j.folded[i] = unsafe.String(unsafe.SliceData(*bp), len(s))
			j.ascii[i] = true
		} else {
			// Non-ASCII input: return pooled buffer immediately and do full Unicode simple folding.
			*bp = (*bp)[:0]
			foldBufPool.Put(bp)
			j.folded[i] = foldTextUnicode(s)
			j.ascii[i] = false
		}
		j.made[i] = true
	}
	return j.folded[i]
}

func (j *judged) isASCII(i int) bool {
	if !j.made[i] {
		j.fold(i)
	}
	return j.ascii[i]
}

type packedLiteralGroup struct {
	lits     []string
	buf      []byte
	offs     []uint32
	lens     []uint32
	hasEmpty bool
}

func packLiteralGroups(groups [][]string) []packedLiteralGroup {
	if len(groups) == 0 {
		return nil
	}
	out := make([]packedLiteralGroup, len(groups))
	for gi, grp := range groups {
		total := 0
		hasEmpty := false
		for _, lit := range grp {
			if len(lit) == 0 {
				hasEmpty = true
			}
			total += len(lit)
		}
		buf := make([]byte, 0, total)
		offs := make([]uint32, len(grp))
		lens := make([]uint32, len(grp))
		for i, lit := range grp {
			offs[i] = uint32(len(buf))
			lens[i] = uint32(len(lit))
			buf = append(buf, lit...)
		}
		out[gi] = packedLiteralGroup{
			lits:     grp,
			buf:      buf,
			offs:     offs,
			lens:     lens,
			hasEmpty: hasEmpty,
		}
	}
	return out
}

// mayMatchForm is false only when r cannot match in.forms[formIdx]: every required literal group
// must have at least one literal present in the folded form.
func (r compiledRule) mayMatchForm(in *judged, formIdx int) bool {
	return r.mayMatchGroupsFrom(in, formIdx, 0)
}

func (r compiledRule) mayMatchExtraGroups(in *judged, formIdx int) bool {
	return r.mayMatchGroupsFrom(in, formIdx, 1)
}

func (r compiledRule) mayMatchGroupsFrom(in *judged, formIdx, start int) bool {
	if len(r.packedGroups) == 0 || r.MatchTarget != "tool_input" {
		return true
	}
	f := in.fold(formIdx)
	if len(r.constrainedGroups) > 0 {
		isASCII := in.isASCII(formIdx)
		for gi := start; gi < len(r.constrainedGroups); gi++ {
			grp := r.constrainedGroups[gi]
			hasConstraint := false
			if isASCII {
				for li := range grp {
					if grp[li].wordLeft || grp[li].wordRight || grp[li].hasFollow {
						hasConstraint = true
						break
					}
				}
			}
			if hasConstraint {
				if !evalConstrainedGroup(f, true, grp) {
					return false
				}
			} else if gi < len(r.packedGroups) {
				if !containsAnyLiteralDispatch(f, &r.packedGroups[gi]) {
					return false
				}
			} else if !evalConstrainedGroup(f, false, grp) {
				return false
			}
		}
		return true
	}
	for i := start; i < len(r.packedGroups); i++ {
		if !containsAnyLiteralDispatch(f, &r.packedGroups[i]) {
			return false
		}
	}
	return true
}

// mayMatch is false only when r cannot match any form of the call.
func (r compiledRule) mayMatch(in *judged) bool {
	if len(r.packedGroups) == 0 || r.MatchTarget != "tool_input" {
		return true
	}
	for i := range in.forms {
		if r.mayMatchForm(in, i) {
			return true
		}
	}
	return false
}
