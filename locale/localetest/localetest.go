// Package localetest holds shared assertions for tests that verify user-facing
// text is Japanese. The Japanese edition has a single user-facing language, so
// the rule is: no Hangul, Japanese script present (kana or kanji), and no
// simplified-Chinese-only character.
//
// The Hangul check stays on purpose. It is the regression gate that catches
// leftover Korean after the edition moved from ko to ja.
package localetest

import (
	"testing"
	"unicode"
)

// simplifiedOnly lists simplified characters that are not used in Japanese text
// (their Japanese forms differ), so one of them means Chinese leaked through.
// Characters shared by both scripts (数, 当, 参, 将 ...) are deliberately absent.
const simplifiedOnly = "个这为见无务请选开关应该错误资户组档项联发过页现时让还话说书买实对经变从结论样头问题总车导计认记证评议转软运达进远邮钱长门间闻阅难领风飞饭马验态压视频单删编输释储终线络级钥签获启载显设备"

// ChineseLeak reports whether s carries a simplified-Chinese-only character.
// Kanji shared with Japanese are legitimate.
func ChineseLeak(s string) bool {
	_, ok := FirstLeak(s)
	return ok
}

// FirstLeak is ChineseLeak that also returns the offending rune.
func FirstLeak(s string) (rune, bool) {
	for _, r := range s {
		if !unicode.Is(unicode.Han, r) {
			continue
		}
		for _, c := range simplifiedOnly {
			if r == c {
				return r, true
			}
		}
	}
	return 0, false
}

// Leak reports why s is not properly Japanese, or "" if it is.
// Hangul (syllables and compatibility jamo) is always a failure: this edition
// must not surface Korean.
func Leak(s string) string {
	var hangul, han, kana, simp bool
	for _, r := range s {
		switch {
		case r >= 0xAC00 && r <= 0xD7A3, r >= 0x3130 && r <= 0x318F, r >= 0x1100 && r <= 0x11FF:
			hangul = true
		case unicode.Is(unicode.Han, r):
			han = true
			for _, c := range simplifiedOnly {
				if r == c {
					simp = true
				}
			}
		case unicode.Is(unicode.Hiragana, r), unicode.Is(unicode.Katakana, r):
			kana = true
		}
	}
	switch {
	case hangul:
		return "ハングルが残っています"
	case simp:
		return "簡体字(中国語)が残っています"
	case !kana && !han:
		return "日本語の文字がありません"
	}
	return ""
}

// Assert fails the test if s is not Japanese.
func Assert(t testing.TB, label, s string) {
	t.Helper()
	if why := Leak(s); why != "" {
		t.Errorf("%s: %s: %q", label, why, s)
	}
}

// Fatal is Assert that stops the test.
func Fatal(t testing.TB, label, s string) {
	t.Helper()
	if why := Leak(s); why != "" {
		t.Fatalf("%s: %s: %q", label, why, s)
	}
}
