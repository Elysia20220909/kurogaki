package guard

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// #171 (1): ReasonForDisplay is the identity on every string except the stored Tor reason, and
// applying it twice changes nothing (idempotent). Near-misses of the Tor reason (cut, padded,
// changed by one rune) are other strings and pass through unchanged.
func TestPBTP171ReasonForDisplayIdentityAndIdempotence(t *testing.T) {
	rng := rand.New(rand.NewPCG(171, 1))
	torRunes := []rune(torBlockReason)
	pieces := []string{"rm -rf /", "不允许", "Tor", ".onion", "データの外部漏えいの疑い", " ", "\n", "拒否された操作が繰り返されました", "", "ルール: deny curl"}
	for iter := range 3000 {
		var in string
		switch rng.IntN(5) {
		case 0: // cut
			in = string(torRunes[:rng.IntN(len(torRunes))])
		case 1: // padded
			in = []string{" ", "\n", "\t", "。"}[rng.IntN(4)] + torBlockReason
			if rng.IntN(2) == 0 {
				in = torBlockReason + " "
			}
		case 2: // one rune changed
			r := append([]rune(nil), torRunes...)
			r[rng.IntN(len(r))] = 'x'
			in = string(r)
		default:
			var b strings.Builder
			for range rng.IntN(6) {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			}
			in = b.String()
		}
		if in == torBlockReason {
			continue
		}
		if got := ReasonForDisplay(in); got != in {
			t.Fatalf("iter %d: ReasonForDisplay(%q) = %q, want the input unchanged", iter, in, got)
		}
		if twice := ReasonForDisplay(ReasonForDisplay(in)); twice != ReasonForDisplay(in) {
			t.Fatalf("iter %d: not idempotent on %q", iter, in)
		}
	}
	shown := ReasonForDisplay(torBlockReason)
	if shown == torBlockReason || ReasonForDisplay(shown) != shown {
		t.Fatalf("the Tor reason is shown as %q, and again as %q", shown, ReasonForDisplay(shown))
	}
}
