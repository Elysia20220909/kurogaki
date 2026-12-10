package guard

// mayMatchBlocked は reBlocked が一致するための必要条件をバイト走査で確かめる。
// reBlocked の 8 つの枝（403 / 429 / waf / forbidden / blocked / rate.?limit /
// captcha / denied）がいずれか 1 つでも一致するなら、対応する 3 バイト接頭辞
// （403 / 429 / waf / for / blo / rat / cap / den、英字は ASCII 大文字小文字非依存）が
// 必ず入力に含まれる。これらの英字はいずれも (?i) で ASCII 以外へ畳み込まれない
// （TestBlockedPrefilterLettersFoldOnlyToASCII が確認する）。
//
// 走査は 3 バイト窓の複数パターン Horspool（Wu-Manber）シフト表を使い、
// 該当し得ない 64KB のコマンド出力を割り当て 0 で飛ばす。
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

func mayMatchBlocked(b []byte) bool {
	for end := 2; end < len(b); {
		if s := int(blockedShift[b[end]]); s > 0 {
			end += s
			continue
		}
		c0, c1, c2 := b[end-2], b[end-1], b[end]
		switch c2 | 0x20 {
		case 'f':
			if c0|0x20 == 'w' && c1|0x20 == 'a' {
				return true
			}
		case 'r':
			if c0|0x20 == 'f' && c1|0x20 == 'o' {
				return true
			}
		case 'o':
			if c0|0x20 == 'b' && c1|0x20 == 'l' {
				return true
			}
		case 't':
			if c0|0x20 == 'r' && c1|0x20 == 'a' {
				return true
			}
		case 'p':
			if c0|0x20 == 'c' && c1|0x20 == 'a' {
				return true
			}
		case 'n':
			if c0|0x20 == 'd' && c1|0x20 == 'e' {
				return true
			}
		default:
			if c0 == '4' && ((c1 == '0' && c2 == '3') || (c1 == '2' && c2 == '9')) {
				return true
			}
		}
		end++
	}
	return false
}

func isBlockedResult(b []byte) bool {
	return mayMatchBlocked(b) && reBlocked.Match(b)
}
