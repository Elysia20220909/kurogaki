package intercept

import (
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

type asciiFollow struct {
	mask [2]uint64
	eof  bool
}

func (f *asciiFollow) addByte(b byte) {
	if b >= utf8.RuneSelf {
		return
	}
	if 'a' <= b && b <= 'z' {
		b -= 'a' - 'A'
	}
	f.mask[b>>6] |= 1 << (b & 63)
}

func (f *asciiFollow) allows(b byte) bool {
	if b >= utf8.RuneSelf {
		return false
	}
	return (f.mask[b>>6]>>(b&63))&1 != 0
}

type constrainedLit struct {
	lit       string
	wordLeft  bool
	wordRight bool
	hasFollow bool
	followEOF bool
	followLo  uint64
	followHi  uint64
	atEnd     bool
}

func isASCIIWordByte(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '_'
}

func validConstrainedLiteralRunes(runes []rune) bool {
	for _, r := range runes {
		if r == utf8.RuneError || !utf8.ValidRune(r) {
			return false
		}
	}
	return len(runes) > 0
}

func prefixConstrainedOf(re *syntax.Regexp) []constrainedLit {
	switch re.Op {
	case syntax.OpLiteral:
		if !validConstrainedLiteralRunes(re.Rune) {
			return nil
		}
		return []constrainedLit{{lit: foldText(string(re.Rune)), atEnd: true}}
	case syntax.OpCapture:
		return prefixConstrainedOf(re.Sub[0])
	case syntax.OpPlus:
		items := prefixConstrainedOf(re.Sub[0])
		if len(items) == 0 {
			return nil
		}
		out := make([]constrainedLit, len(items))
		copy(out, items)
		for i := range out {
			out[i].atEnd = false
		}
		return out
	case syntax.OpRepeat:
		if re.Min < 1 {
			return nil
		}
		items := prefixConstrainedOf(re.Sub[0])
		if len(items) == 0 {
			return nil
		}
		out := make([]constrainedLit, len(items))
		copy(out, items)
		if re.Min != 1 || re.Max != 1 {
			for i := range out {
				out[i].atEnd = false
			}
		}
		return out
	case syntax.OpConcat:
		subs := re.Sub
		for len(subs) > 0 && subs[0].Op == syntax.OpEmptyMatch {
			subs = subs[1:]
		}
		if len(subs) == 0 {
			return nil
		}
		first := prefixConstrainedOf(subs[0])
		if len(first) == 0 {
			return nil
		}
		if len(subs) == 1 {
			return first
		}
		if subs[0].Op == syntax.OpLiteral && first[0].atEnd && (subs[1].Op != syntax.OpLiteral || !hasCaseLetter(subs[0].Rune)) {
			if sec := prefixConstrainedOf(subs[1]); len(sec) > 0 && len(sec) <= maxRequiredLiterals {
				out := make([]constrainedLit, len(sec))
				for i, s := range sec {
					out[i] = constrainedLit{
						lit:   first[0].lit + s.lit,
						atEnd: s.atEnd && len(subs) == 2,
					}
				}
				return out
			}
		}
		out := make([]constrainedLit, len(first))
		copy(out, first)
		for i := range out {
			out[i].atEnd = false
		}
		return out
	case syntax.OpAlternate:
		var all []constrainedLit
		for _, sub := range re.Sub {
			p := prefixConstrainedOf(sub)
			if len(p) == 0 || len(all)+len(p) > maxRequiredLiterals {
				return nil
			}
			all = append(all, p...)
		}
		return all
	default:
		return nil
	}
}

func collectSingleASCIIChars(re *syntax.Regexp, dst *asciiFollow) bool {
	switch re.Op {
	case syntax.OpCapture:
		return collectSingleASCIIChars(re.Sub[0], dst)
	case syntax.OpLiteral:
		if len(re.Rune) == 0 || re.Rune[0] < 0 || re.Rune[0] >= utf8.RuneSelf {
			return false
		}
		dst.addByte(byte(re.Rune[0]))
		return true
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if lo < 0 || hi >= utf8.RuneSelf || hi-lo > 64 {
				return false
			}
			for r := lo; r <= hi; r++ {
				dst.addByte(byte(r))
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if !collectSingleASCIIChars(sub, dst) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func hasCaseLetter(runes []rune) bool {
	for _, r := range runes {
		if unicode.SimpleFold(r) != r {
			return true
		}
	}
	return false
}

func extractASCIIFollow(rem []*syntax.Regexp, outerFlw *asciiFollow) *asciiFollow {
	var out asciiFollow
	mergeOuter := func() *asciiFollow {
		if outerFlw == nil {
			return nil
		}
		out.mask[0] |= outerFlw.mask[0]
		out.mask[1] |= outerFlw.mask[1]
		out.eof = out.eof || outerFlw.eof
		return &out
	}
	for k, sub := range rem {
		for sub.Op == syntax.OpCapture {
			sub = sub.Sub[0]
		}
		switch sub.Op {
		case syntax.OpEmptyMatch:
			continue
		case syntax.OpEndLine, syntax.OpEndText:
			out.eof = true
			out.addByte('\n')
			return &out
		case syntax.OpLiteral:
			if len(sub.Rune) == 0 || sub.Rune[0] < 0 || sub.Rune[0] >= utf8.RuneSelf {
				return nil
			}
			out.addByte(byte(sub.Rune[0]))
			return &out
		case syntax.OpCharClass:
			if !collectSingleASCIIChars(sub, &out) {
				return nil
			}
			return &out
		case syntax.OpPlus:
			if !collectSingleASCIIChars(sub.Sub[0], &out) {
				return nil
			}
			return &out
		case syntax.OpStar, syntax.OpQuest:
			if !collectSingleASCIIChars(sub.Sub[0], &out) {
				return nil
			}
		case syntax.OpRepeat:
			if !collectSingleASCIIChars(sub.Sub[0], &out) {
				return nil
			}
			if sub.Min >= 1 {
				return &out
			}
		case syntax.OpConcat:
			rest := rem[k+1:]
			tail := outerFlw
			if len(rest) > 0 {
				tail = extractASCIIFollow(rest, outerFlw)
			}
			inner := extractASCIIFollow(sub.Sub, tail)
			if inner == nil {
				return nil
			}
			out.mask[0] |= inner.mask[0]
			out.mask[1] |= inner.mask[1]
			out.eof = out.eof || inner.eof
			return &out
		case syntax.OpAlternate:
			if len(sub.Sub) == 0 {
				return nil
			}
			rest := rem[k+1:]
			tail := outerFlw
			if len(rest) > 0 {
				tail = extractASCIIFollow(rest, outerFlw)
			}
			for _, br := range sub.Sub {
				var single [1]*syntax.Regexp
				single[0] = br
				inner := extractASCIIFollow(single[:], tail)
				if inner == nil {
					return nil
				}
				out.mask[0] |= inner.mask[0]
				out.mask[1] |= inner.mask[1]
				out.eof = out.eof || inner.eof
			}
			return &out
		default:
			return nil
		}
	}
	return mergeOuter()
}

func makeConstrainedLit(lit string, lw, rw bool, flw *asciiFollow, atEnd bool) constrainedLit {
	c := constrainedLit{lit: lit, atEnd: atEnd}
	if len(lit) == 0 {
		return c
	}
	if lw && isASCIIWordByte(lit[0]) {
		c.wordLeft = true
	}
	if atEnd {
		if rw && isASCIIWordByte(lit[len(lit)-1]) {
			c.wordRight = true
		}
		if flw != nil {
			c.hasFollow = true
			c.followEOF = flw.eof
			c.followLo = flw.mask[0]
			c.followHi = flw.mask[1]
		}
	}
	return c
}

func extractConstrainedGroups(pattern string) [][]constrainedLit {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	groups := constrainedGroupsOf(re, false, false, nil)
	if len(groups) == 0 {
		return nil
	}
	valid := make([][]constrainedLit, 0, len(groups))
	seen := make(map[string]bool, len(groups))
	for _, g := range groups {
		if len(g) == 0 || len(g) > maxRequiredLiterals {
			continue
		}
		g = dedupConstrained(g)
		var kb strings.Builder
		for i, c := range g {
			if i > 0 {
				kb.WriteByte(0)
			}
			kb.WriteString(c.lit)
			if c.wordLeft {
				kb.WriteByte(1)
			}
			if c.wordRight {
				kb.WriteByte(2)
			}
			if c.hasFollow {
				kb.WriteByte(3)
			}
		}
		key := kb.String()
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
		return moreSelectiveConstrained(valid[i], valid[j])
	})
	return valid
}

func dedupConstrained(in []constrainedLit) []constrainedLit {
	if len(in) <= 1 {
		return in
	}
	out := make([]constrainedLit, 0, len(in))
	for _, cand := range in {
		dup := false
		for _, prev := range out {
			if prev.lit == cand.lit && prev.wordLeft == cand.wordLeft && prev.wordRight == cand.wordRight &&
				prev.hasFollow == cand.hasFollow && prev.followEOF == cand.followEOF &&
				prev.followLo == cand.followLo && prev.followHi == cand.followHi {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, cand)
		}
	}
	return out
}

func moreSelectiveConstrained(a, b []constrainedLit) bool {
	if len(b) == 0 {
		return true
	}
	la, lb := shortestConstrained(a), shortestConstrained(b)
	if la != lb {
		return la > lb
	}
	return len(a) < len(b)
}

func shortestConstrained(g []constrainedLit) int {
	n := -1
	for _, c := range g {
		if n < 0 || len(c.lit) < n {
			n = len(c.lit)
		}
	}
	return n
}

func isWordBoundaryNode(re *syntax.Regexp) bool {
	return re.Op == syntax.OpWordBoundary
}

func constrainedGroupsOf(re *syntax.Regexp, lw, rw bool, flw *asciiFollow) [][]constrainedLit {
	switch re.Op {
	case syntax.OpLiteral:
		if !validConstrainedLiteralRunes(re.Rune) {
			return nil
		}
		c := makeConstrainedLit(foldText(string(re.Rune)), lw, rw, flw, true)
		return [][]constrainedLit{{c}}
	case syntax.OpCapture:
		return constrainedGroupsOf(re.Sub[0], lw, rw, flw)
	case syntax.OpPlus:
		return constrainedGroupsOf(re.Sub[0], false, false, nil)
	case syntax.OpRepeat:
		if re.Min < 1 {
			return nil
		}
		if re.Min == 1 && re.Max == 1 {
			return constrainedGroupsOf(re.Sub[0], lw, rw, flw)
		}
		return constrainedGroupsOf(re.Sub[0], false, false, nil)
	case syntax.OpConcat:
		var out [][]constrainedLit
		subs := re.Sub
		for k := 0; k < len(subs); k++ {
			sub := subs[k]
			curLW := (k == 0 && lw) || (k > 0 && isWordBoundaryNode(subs[k-1]))
			if sub.Op == syntax.OpLiteral && validConstrainedLiteralRunes(sub.Rune) && k+1 < len(subs) && (subs[k+1].Op != syntax.OpLiteral || !hasCaseLetter(sub.Rune)) {
				if alts := prefixConstrainedOf(subs[k+1]); len(alts) > 0 && len(alts) <= maxRequiredLiterals {
					rem := subs[k+2:]
					curRW := (len(rem) == 0 && rw) || (len(rem) > 0 && isWordBoundaryNode(rem[0]))
					curFlw := extractASCIIFollow(rem, flw)
					prefix := foldText(string(sub.Rune))
					grp := make([]constrainedLit, 0, len(alts))
					for _, a := range alts {
						grp = append(grp, makeConstrainedLit(prefix+a.lit, curLW, curRW, curFlw, a.atEnd))
					}
					out = append(out, grp)
				}
			}
			rem := subs[k+1:]
			curRW := (len(rem) == 0 && rw) || (len(rem) > 0 && isWordBoundaryNode(rem[0]))
			curFlw := extractASCIIFollow(rem, flw)
			if gs := constrainedGroupsOf(sub, curLW, curRW, curFlw); len(gs) > 0 {
				out = append(out, gs...)
			}
		}
		return out
	case syntax.OpAlternate:
		var union []constrainedLit
		for _, sub := range re.Sub {
			gs := constrainedGroupsOf(sub, lw, rw, flw)
			if len(gs) == 0 {
				return nil
			}
			best := gs[0]
			for _, cand := range gs[1:] {
				if moreSelectiveConstrained(cand, best) {
					best = cand
				}
			}
			if len(union)+len(best) > maxRequiredLiterals {
				return nil
			}
			union = append(union, best...)
		}
		if len(union) == 0 {
			return nil
		}
		return [][]constrainedLit{union}
	default:
		return nil
	}
}

func evalConstrainedGroup(hay string, isASCII bool, grp []constrainedLit) bool {
	for i := range grp {
		if evalConstrainedLit(hay, isASCII, &grp[i]) {
			return true
		}
	}
	return false
}

func evalConstrainedLit(hay string, isASCII bool, c *constrainedLit) bool {
	if c.lit == "" {
		return true
	}
	if !isASCII || (!c.wordLeft && !c.wordRight && !c.hasFollow) {
		return strings.Contains(hay, c.lit)
	}
	n := len(c.lit)
	pos := 0
	for {
		idx := strings.Index(hay[pos:], c.lit)
		if idx < 0 {
			return false
		}
		abs := pos + idx
		if c.wordLeft && abs > 0 && isASCIIWordByte(hay[abs-1]) {
			pos = abs + 1
			continue
		}
		end := abs + n
		if c.wordRight && end < len(hay) && isASCIIWordByte(hay[end]) {
			pos = abs + 1
			continue
		}
		if c.hasFollow {
			if end == len(hay) {
				if !c.followEOF {
					pos = abs + 1
					continue
				}
			} else {
				nxt := hay[end]
				if nxt >= utf8.RuneSelf {
					pos = abs + 1
					continue
				}
				var mask uint64
				if nxt < 64 {
					mask = c.followLo
				} else {
					mask = c.followHi
					nxt -= 64
				}
				if (mask>>nxt)&1 == 0 {
					pos = abs + 1
					continue
				}
			}
		}
		return true
	}
}

// acPatternDesc matches the exact C/Rust #[repr(C)] ABI layout (40 bytes).
type acPatternDesc struct {
	ruleBit  uint64
	followLo uint64
	followHi uint64
	ruleWord uint32
	litLen   uint32
	flags    uint32
	reserved uint32
}

const (
	acFlagWordLeft  uint32 = 1 << 0
	acFlagWordRight uint32 = 1 << 1
	acFlagHasFollow uint32 = 1 << 2
	acFlagFollowEOF uint32 = 1 << 3
)

type rulesetPrefilter struct {
	rulesSliceData *compiledRule
	numRules       int
	words          int
	uncondWords    []uint64
	validAC        bool
	charClass      [256]uint8
	stride         uint32
	trans          []uint16
	acceptHead     []int32
	acceptNext     []int32
	acceptPat      []int32
	patterns       []acPatternDesc
}

func (pf *rulesetPrefilter) matchesSlice(rules []compiledRule) bool {
	if pf == nil || pf.numRules != len(rules) {
		return false
	}
	if len(rules) == 0 {
		return true
	}
	return pf.rulesSliceData == unsafe.SliceData(rules)
}

func compileRulesetPrefilter(rules []compiledRule) *rulesetPrefilter {
	pf := &rulesetPrefilter{
		numRules: len(rules),
		words:    max(1, (len(rules)+63)/64),
	}
	if len(rules) > 0 {
		pf.rulesSliceData = unsafe.SliceData(rules)
	}
	pf.uncondWords = make([]uint64, pf.words)

	type rawPat struct {
		lit  string
		desc acPatternDesc
	}
	var pats []rawPat
	var usedBytes [256]bool

	for ri, r := range rules {
		if r.MatchTarget != "tool_input" || r.MatchType != "regex" {
			continue
		}
		word := uint32(ri >> 6)
		bit := uint64(1) << uint(ri&63)
		if len(r.constrainedGroups) == 0 {
			pf.uncondWords[word] |= bit
			continue
		}
		grp := r.constrainedGroups[0]
		hasEmpty := false
		for _, c := range grp {
			if c.lit == "" {
				hasEmpty = true
				break
			}
		}
		if hasEmpty {
			pf.uncondWords[word] |= bit
			continue
		}
		for _, c := range grp {
			var fl uint32
			if c.wordLeft {
				fl |= acFlagWordLeft
			}
			if c.wordRight {
				fl |= acFlagWordRight
			}
			if c.hasFollow {
				fl |= acFlagHasFollow
			}
			if c.followEOF {
				fl |= acFlagFollowEOF
			}
			pats = append(pats, rawPat{
				lit: c.lit,
				desc: acPatternDesc{
					ruleBit:  bit,
					followLo: c.followLo,
					followHi: c.followHi,
					ruleWord: word,
					litLen:   uint32(len(c.lit)),
					flags:    fl,
				},
			})
			for i := 0; i < len(c.lit); i++ {
				usedBytes[c.lit[i]] = true
			}
		}
	}

	if len(pats) == 0 {
		pf.validAC = true
		pf.stride = 1
		pf.trans = []uint16{0}
		pf.acceptHead = []int32{-1}
		return pf
	}

	numClasses := 1 // 0 = bytes never in any literal
	for b := 0; b < 256; b++ {
		if usedBytes[b] {
			if numClasses >= 255 {
				return pf // validAC stays false; fallback to per-rule scan
			}
			pf.charClass[b] = uint8(numClasses)
			numClasses++
		}
	}
	stride := numClasses
	pf.stride = uint32(stride)

	type buildNode struct {
		next    []uint16
		fail    uint16
		accepts []int32
	}
	nodes := []buildNode{{next: make([]uint16, stride)}}
	pf.patterns = make([]acPatternDesc, len(pats))
	for pi, rp := range pats {
		pf.patterns[pi] = rp.desc
		cur := 0
		for i := 0; i < len(rp.lit); i++ {
			cls := pf.charClass[rp.lit[i]]
			nxt := int(nodes[cur].next[cls])
			if nxt == 0 {
				nxt = len(nodes)
				if nxt >= 65000 {
					return pf
				}
				nodes = append(nodes, buildNode{next: make([]uint16, stride)})
				nodes[cur].next[cls] = uint16(nxt)
			}
			cur = nxt
		}
		nodes[cur].accepts = append(nodes[cur].accepts, int32(pi))
	}

	q := make([]uint16, 0, len(nodes))
	for cls := 1; cls < stride; cls++ {
		if nxt := nodes[0].next[cls]; nxt != 0 {
			nodes[nxt].fail = 0
			q = append(q, nxt)
		}
	}
	for head := 0; head < len(q); head++ {
		u := int(q[head])
		f := int(nodes[u].fail)
		for cls := 0; cls < stride; cls++ {
			if v := int(nodes[u].next[cls]); v != 0 {
				fNext := int(nodes[f].next[cls])
				nodes[v].fail = uint16(fNext)
				if len(nodes[fNext].accepts) > 0 {
					nodes[v].accepts = append(nodes[v].accepts, nodes[fNext].accepts...)
				}
				q = append(q, uint16(v))
			} else {
				nodes[u].next[cls] = nodes[f].next[cls]
			}
		}
	}

	pf.trans = make([]uint16, len(nodes)*stride)
	pf.acceptHead = make([]int32, len(nodes))
	for s, nd := range nodes {
		copy(pf.trans[s*stride:(s+1)*stride], nd.next)
		pf.acceptHead[s] = -1
		for _, patIdx := range nd.accepts {
			idx := int32(len(pf.acceptPat))
			pf.acceptPat = append(pf.acceptPat, patIdx)
			pf.acceptNext = append(pf.acceptNext, pf.acceptHead[s])
			pf.acceptHead[s] = idx
		}
	}
	pf.validAC = true
	return pf
}

func evalACPureGo(hay string, isASCII bool, pf *rulesetPrefilter, outWords []uint64) {
	copy(outWords, pf.uncondWords)
	n := len(hay)
	if n == 0 || len(pf.patterns) == 0 {
		return
	}
	stride := uint32(pf.stride)
	trans := pf.trans
	cc := &pf.charClass
	acceptHead := pf.acceptHead
	acceptNext := pf.acceptNext
	acceptPat := pf.acceptPat
	patterns := pf.patterns

	var st uint32
	for i := 0; i < n; i++ {
		st = uint32(trans[st*stride+uint32(cc[hay[i]])])
		ah := acceptHead[st]
		if ah < 0 {
			continue
		}
		for ah >= 0 {
			p := &patterns[acceptPat[ah]]
			ah = acceptNext[ah]
			if (outWords[p.ruleWord] & p.ruleBit) != 0 {
				continue
			}
			if !isASCII || p.flags == 0 {
				outWords[p.ruleWord] |= p.ruleBit
				continue
			}
			abs := i + 1 - int(p.litLen)
			if abs < 0 {
				continue
			}
			if (p.flags&acFlagWordLeft) != 0 && abs > 0 && isASCIIWordByte(hay[abs-1]) {
				continue
			}
			end := i + 1
			if (p.flags&acFlagWordRight) != 0 && end < n && isASCIIWordByte(hay[end]) {
				continue
			}
			if (p.flags & acFlagHasFollow) != 0 {
				if end == n {
					if (p.flags & acFlagFollowEOF) == 0 {
						continue
					}
				} else {
					nxt := hay[end]
					if nxt >= utf8.RuneSelf {
						continue
					}
					var mask uint64
					if nxt < 64 {
						mask = p.followLo
					} else {
						mask = p.followHi
						nxt -= 64
					}
					if (mask>>nxt)&1 == 0 {
						continue
					}
				}
			}
			outWords[p.ruleWord] |= p.ruleBit
		}
	}
}
