package guard

import "unicode/utf8"

// isBlockedGo は reBlocked（`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`）と
// 数学的に完全同値な単一パス 3 バイト Wu-Manber 走査である。
// 一致候補の位置で即座に ASCII 単語境界（\b）と残余文字（rate.?limit の UTF-8 1 ルーン '.' を含む）を
// 直接検証するため、末尾ヒット時でも reBlocked.Match への 10.8ms フォールバックを一切起こさない。
var blockedShift = func() [256]uint8 {
	var t [256]uint8
	for i := range t {
		t[i] = 3
	}
	set := func(c byte, shift uint8) {
		if shift < t[c] {
			t[c] = shift
		}
		if 'a' <= c && c <= 'z' {
			u := c - ('a' - 'A')
			if shift < t[u] {
				t[u] = shift
			}
		}
	}
	for _, pat := range []string{"403", "429", "waf", "for", "blo", "rat", "cap", "den"} {
		set(pat[0], 2)
		set(pat[1], 1)
		set(pat[2], 0)
	}
	return t
}()

var asciiWordTable = func() [256]bool {
	var t [256]bool
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	t['_'] = true
	return t
}()

func eqLowerASCII(b []byte, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if b[i]|0x20 != lower[i] {
			return false
		}
	}
	return true
}

func verifyBlockedAtEnd(b []byte, end int) bool {
	start := end - 2
	if start > 0 && asciiWordTable[b[start-1]] {
		return false
	}
	c0, c1, c2 := b[start], b[start+1], b[end]
	var matchEnd int
	switch c2 | 0x20 {
	case 'f':
		if c0|0x20 != 'w' || c1|0x20 != 'a' {
			return false
		}
		matchEnd = start + 3
	case 'r':
		if c0|0x20 != 'f' || c1|0x20 != 'o' || start+9 > len(b) || !eqLowerASCII(b[start+3:start+9], "bidden") {
			return false
		}
		matchEnd = start + 9
	case 'o':
		// "blocked" (including Unicode SimpleFold 'k' <-> U+212A Kelvin sign K = E2 84 AA)
		if c0|0x20 != 'b' || c1|0x20 != 'l' || start+7 > len(b) || b[start+3]|0x20 != 'c' {
			return false
		}
		if b[start+4]|0x20 == 'k' && b[start+5]|0x20 == 'e' && b[start+6]|0x20 == 'd' {
			matchEnd = start + 7
		} else if start+9 <= len(b) && b[start+4] == 0xe2 && b[start+5] == 0x84 && b[start+6] == 0xaa && b[start+7]|0x20 == 'e' && b[start+8]|0x20 == 'd' {
			matchEnd = start + 9
		} else {
			return false
		}
	case 'p':
		if c0|0x20 != 'c' || c1|0x20 != 'a' || start+7 > len(b) || !eqLowerASCII(b[start+3:start+7], "tcha") {
			return false
		}
		matchEnd = start + 7
	case 'n':
		if c0|0x20 != 'd' || c1|0x20 != 'e' || start+6 > len(b) || !eqLowerASCII(b[start+3:start+6], "ied") {
			return false
		}
		matchEnd = start + 6
	case 't':
		// rate.?limit: '.' in Go RE2 matches any single UTF-8 rune except '\n' (invalid bytes count as 1-byte U+FFFD).
		if c0|0x20 != 'r' || c1|0x20 != 'a' || start+9 > len(b) || b[start+3]|0x20 != 'e' {
			return false
		}
		if eqLowerASCII(b[start+4:start+9], "limit") && (start+9 == len(b) || !asciiWordTable[b[start+9]]) {
			return true
		}
		sepPos := start + 4
		if sepPos < len(b) && b[sepPos] != '\n' {
			_, rlen := utf8.DecodeRune(b[sepPos:])
			limPos := sepPos + rlen
			if limPos+5 <= len(b) && eqLowerASCII(b[limPos:limPos+5], "limit") && (limPos+5 == len(b) || !asciiWordTable[b[limPos+5]]) {
				return true
			}
		}
		return false
	default:
		if c0 == '4' && ((c1 == '0' && c2 == '3') || (c1 == '2' && c2 == '9')) {
			matchEnd = start + 3
		} else {
			return false
		}
	}
	return matchEnd == len(b) || !asciiWordTable[b[matchEnd]]
}

func isBlockedGo(b []byte) bool {
	for end := 2; end < len(b); {
		if s := int(blockedShift[b[end]]); s > 0 {
			end += s
			continue
		}
		if verifyBlockedAtEnd(b, end) {
			return true
		}
		end++
	}
	return false
}

func mayMatchBlocked(b []byte) bool {
	return isBlockedDispatch(b)
}

func isBlockedResult(b []byte) bool {
	return isBlockedDispatch(b)
}
