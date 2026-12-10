//go:build windows

package guard

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// #170 property (2): stripWinFinalPrefix strips `\\?\X:`+r -> `X:`+r and `\\?\UNC\`+s -> `\\`+s,
// and rejects every other string.
func TestPBT170StripWinFinalPrefixProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(170, 2))
	drives := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	randRest := func() string {
		n := rng.IntN(4)
		parts := make([]string, n)
		for i := range n {
			parts[i] = fmt.Sprintf("seg_%d", rng.IntN(1000))
		}
		if n == 0 {
			return `\`
		}
		return `\` + strings.Join(parts, `\`)
	}

	for iter := range 200 {
		d := drives[rng.IntN(len(drives))]
		r := randRest()
		in := `\\?\` + string(d) + ":" + r
		want := string(d) + ":" + r
		got, err := stripWinFinalPrefix("orig", in)
		if err != nil || got != want {
			t.Fatalf("iter %d drive: stripWinFinalPrefix(%q) = (%q, %v), want (%q, nil)", iter, in, got, err, want)
		}

		s := fmt.Sprintf("srv%d\\share%d%s", rng.IntN(100), rng.IntN(100), randRest())
		uncIn := `\\?\UNC\` + s
		uncWant := `\\` + s
		gotUNC, err := stripWinFinalPrefix("orig", uncIn)
		if err != nil || gotUNC != uncWant {
			t.Fatalf("iter %d UNC: stripWinFinalPrefix(%q) = (%q, %v), want (%q, nil)", iter, uncIn, gotUNC, err, uncWant)
		}
	}

	invalidPrefixes := []string{
		"",
		`\\?\`,
		`\\?\C`,
		`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\foo`,
		`\\?\unc\srv\share`,
		`\\.\C:\foo`,
		`C:\foo\bar`,
		`\\server\share\file`,
		`/unix/path`,
		`relative\path`,
	}
	for _, bad := range invalidPrefixes {
		if got, err := stripWinFinalPrefix("orig", bad); err == nil {
			t.Fatalf("stripWinFinalPrefix(%q) = %q, want error", bad, got)
		}
	}
	for iter := range 100 {
		// Random strings not starting with `\\?\` must always fail.
		s := fmt.Sprintf("rand_%d\\%d", rng.IntN(1000), iter)
		if got, err := stripWinFinalPrefix("orig", s); err == nil {
			t.Fatalf("stripWinFinalPrefix(%q) = %q, want error", s, got)
		}
	}
}

// #170 property (3): Windows evalSymlinks resolves directories and files at arbitrary depth
// beneath a traverse-only (RD-denied) ancestor and returns a path with os.SameFile == true.
func TestPBT170EvalSymlinksUnderTraverseOnlyAncestor(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	sid := "*" + u.User.Sid.String()

	parent := filepath.Join(t.TempDir(), "unlistable-pbt")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewPCG(170, 3))
	var targets []string
	for iter := range 15 {
		depth := 1 + rng.IntN(5)
		cur := parent
		for d := range depth {
			cur = filepath.Join(cur, fmt.Sprintf("d%d_%d", iter, d))
		}
		if err := os.MkdirAll(cur, 0o755); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, cur)
		f := filepath.Join(cur, fmt.Sprintf("f%d.txt", iter))
		if err := os.WriteFile(f, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, f)
	}

	if out, err := exec.Command("icacls", parent, "/deny", sid+":(RD)").CombinedOutput(); err != nil {
		t.Fatalf("icacls /deny: %v (%s)", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("icacls", parent, "/remove:d", sid).CombinedOutput(); err != nil {
			t.Errorf("restore ACL: %v (%s)", err, out)
		}
	})

	if _, err := os.ReadDir(parent); !os.IsPermission(err) {
		t.Fatalf("expected parent listing denied, got %v", err)
	}

	for _, target := range targets {
		got, err := evalSymlinks(target)
		if err != nil {
			t.Fatalf("evalSymlinks(%q): %v", target, err)
		}
		fiOrig, err := os.Stat(target)
		if err != nil {
			t.Fatalf("stat orig %q: %v", target, err)
		}
		fiGot, err := os.Stat(got)
		if err != nil {
			t.Fatalf("stat got %q: %v", got, err)
		}
		if !os.SameFile(fiOrig, fiGot) {
			t.Fatalf("evalSymlinks(%q) = %q: os.SameFile is false", target, got)
		}
	}
}
