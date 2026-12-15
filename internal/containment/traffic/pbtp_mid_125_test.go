package traffic

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

func pbtp125ProxyHasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

func pbtp125ProxyRandAlpha(rng *rand.Rand, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[rng.IntN(len(alpha))]
	}
	return string(b)
}

// #125: ValidateProxyURL がエラーを返すどの入力分岐（解析不能・スキーム欠如・未対応スキーム・ホスト欠如）でも、
// エラー文言はかなを含み、ハングルや簡体字だけの字を含まない。
func TestPBTPMid125ValidateProxyURLErrorsAlwaysLocalized(t *testing.T) {
	rng := rand.New(rand.NewPCG(12503, 12504))
	validSchemes := []string{"http", "https", "socks5"}

	for trial := range 100 {
		var raw string
		var branch string
		switch trial % 4 {
		case 0:
			// Parse error.
			branch = "parse"
			switch rng.IntN(3) {
			case 0:
				raw = fmt.Sprintf("http://[::%d", rng.IntN(999))
			case 1:
				raw = fmt.Sprintf("http://%s.test:bad%d", pbtp125ProxyRandAlpha(rng, 5), rng.IntN(99))
			default:
				raw = "http://a\x7fb.test/" + pbtp125ProxyRandAlpha(rng, 4)
			}
		case 1:
			// Missing scheme.
			branch = "no-scheme"
			switch rng.IntN(3) {
			case 0:
				raw = pbtp125ProxyRandAlpha(rng, 6) + ".example.test"
			case 1:
				raw = "/" + pbtp125ProxyRandAlpha(rng, 5)
			default:
				raw = strings.Repeat(" ", rng.IntN(4))
			}
		case 2:
			// Unsupported scheme.
			branch = "unsupported-scheme"
			scheme := pbtp125ProxyRandAlpha(rng, 2+rng.IntN(7))
			if scheme == "http" || scheme == "https" || scheme == "socks5" {
				scheme = "ftp"
			}
			raw = fmt.Sprintf("%s://%s.test:%d", scheme, pbtp125ProxyRandAlpha(rng, 5), 1000+rng.IntN(8000))
		case 3:
			// Missing host.
			branch = "no-host"
			scheme := validSchemes[rng.IntN(len(validSchemes))]
			suffixes := []string{"", "/", "/" + pbtp125ProxyRandAlpha(rng, 4), "?x=1"}
			raw = scheme + "://" + suffixes[rng.IntN(len(suffixes))]
		}

		_, err := ValidateProxyURL(raw)
		if err == nil {
			t.Fatalf("trial %d (%s): ValidateProxyURL(%q) unexpectedly succeeded", trial, branch, raw)
		}
		localetest.Assert(t, fmt.Sprintf("trial %d (%s)", trial, branch), err.Error())
		if !pbtp125ProxyHasKana(err.Error()) {
			t.Fatalf("trial %d (%s): missing kana in %q", trial, branch, err.Error())
		}
	}
}
