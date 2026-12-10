package server

import (
	"math/rand/v2"
	"path"
	"strings"
	"testing"
)

// Property-based tests for the late fixes (#170, #187, #188, #206, #209). Every generator is
// seeded, so a failure reproduces exactly. No network, no database.

// #170 (1): skillRelPath. Accepted output never contains `\`, is unchanged by path.Clean, and
// feeding it back returns the same value (idempotent). Rejected input returns "".
func TestPBT170SkillRelPathProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(170, 1))
	pieces := []string{
		"a", "b", "scripts", "README.md", "参考", "日本語.txt", "x y", ".hidden", "v1.2",
		"/", "/", "/", ".", "..", "\\", "%2e", "#", "?", ":", "*", "\x00", "\t", "\u00a0", "\u202e", "//", "./",
	}
	accepted := 0
	for iter := range 3000 {
		var b strings.Builder
		for range 1 + rng.IntN(6) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		in := b.String()
		out, msg := skillRelPath(in)
		if msg != "" {
			if out != "" {
				t.Fatalf("iter %d: rejected %q (%s) but returned %q", iter, in, msg, out)
			}
			continue
		}
		accepted++
		if strings.Contains(out, `\`) {
			t.Fatalf("iter %d: skillRelPath(%q) = %q contains a backslash", iter, in, out)
		}
		if path.Clean(out) != out {
			t.Fatalf("iter %d: skillRelPath(%q) = %q is changed by path.Clean (%q)", iter, in, out, path.Clean(out))
		}
		again, msg2 := skillRelPath(out)
		if msg2 != "" || again != out {
			t.Fatalf("iter %d: skillRelPath(%q) = %q, but feeding it back gives (%q, %q)", iter, in, out, again, msg2)
		}
	}
	if accepted < 100 {
		t.Fatalf("generator accepted only %d inputs; the property was barely exercised", accepted)
	}
}
