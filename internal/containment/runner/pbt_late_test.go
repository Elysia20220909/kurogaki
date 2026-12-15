package runner

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// #182 property (1): commandEnv isolates HOME/TMPDIR and drops all homeRedirects when home != "",
// preserving all other variables in order; when home == "", returns base++forwarded unchanged.
func TestPBT182CommandEnvProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(182, 1))
	redirects := make([]string, 0, len(homeRedirects))
	for k := range homeRedirects {
		redirects = append(redirects, k)
	}
	slices.Sort(redirects)
	otherKeys := []string{"PATH", "LANG", "PLAYWRIGHT_BROWSERS_PATH", "CUSTOM_A", "CUSTOM_B", "TOOL_TARGET", "TZ"}

	randEnv := func(n int) []string {
		out := make([]string, 0, n)
		for i := range n {
			switch rng.IntN(4) {
			case 0:
				out = append(out, fmt.Sprintf("HOME=/old/home/%d", i))
			case 1:
				out = append(out, fmt.Sprintf("TMPDIR=/old/tmp/%d", i))
			case 2:
				k := redirects[rng.IntN(len(redirects))]
				out = append(out, fmt.Sprintf("%s=/shared/%d", k, i))
			default:
				k := otherKeys[rng.IntN(len(otherKeys))]
				out = append(out, fmt.Sprintf("%s=val-%d", k, rng.IntN(1000)))
			}
		}
		return out
	}

	for iter := range 200 {
		base := randEnv(rng.IntN(16))
		forwarded := randEnv(rng.IntN(10))

		// Empty home: exact concatenation base ++ forwarded.
		gotEmpty := commandEnv(base, forwarded, "")
		wantEmpty := append(slices.Clone(base), forwarded...)
		if !slices.Equal(gotEmpty, wantEmpty) {
			t.Fatalf("iter %d empty home: got %v, want %v", iter, gotEmpty, wantEmpty)
		}

		// Non-empty home: exactly one HOME, one TMPDIR, zero homeRedirects, all other items in order.
		home := filepath.Join("data", "tasks", fmt.Sprintf("%d", iter+1), HomeDirName)
		got := commandEnv(base, forwarded, home)

		var wantOthers []string
		for _, kv := range slices.Concat(base, forwarded) {
			k, _, _ := strings.Cut(kv, "=")
			if k == "HOME" || k == "TMPDIR" || homeRedirects[k] {
				continue
			}
			wantOthers = append(wantOthers, kv)
		}

		homeCount, tmpCount := 0, 0
		var gotOthers []string
		for _, kv := range got {
			k, v, _ := strings.Cut(kv, "=")
			if homeRedirects[k] {
				t.Fatalf("iter %d: redirect var %s leaked into env", iter, kv)
			}
			switch k {
			case "HOME":
				homeCount++
				if v != home {
					t.Fatalf("iter %d: HOME=%q, want %q", iter, v, home)
				}
			case "TMPDIR":
				tmpCount++
				wantTmp := filepath.Join(home, "tmp")
				if v != wantTmp {
					t.Fatalf("iter %d: TMPDIR=%q, want %q", iter, v, wantTmp)
				}
			default:
				gotOthers = append(gotOthers, kv)
			}
		}
		if homeCount != 1 || tmpCount != 1 {
			t.Fatalf("iter %d: HOME count=%d TMPDIR count=%d, want 1 and 1", iter, homeCount, tmpCount)
		}
		if !slices.Equal(gotOthers, wantOthers) {
			t.Fatalf("iter %d: other env vars mismatch\ngot:  %v\nwant: %v", iter, gotOthers, wantOthers)
		}
	}
}

// #182 properties (2) & (3): runHome returns dataDir/<folder>/<x>/.liminwall-home iff dir is under
// tasks/<x> or sessions/<x>, returns "" outside, refuses missing run folders without creating them,
// refuses links or files at run/HOME/tmp without touching link targets, and separates distinct runs.
func TestPBT182RunHomeProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(182, 2))
	dataDir := t.TempDir()
	for _, folder := range runFolders {
		if err := os.MkdirAll(filepath.Join(dataDir, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// (a) Valid run folders & subdirectories + distinctness across distinct runs.
	seenHomes := map[string]string{}
	for iter := range 40 {
		folder := runFolders[rng.IntN(len(runFolders))]
		runID := fmt.Sprintf("run-%d", iter)
		runDir := filepath.Join(dataDir, folder, runID)
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		work := runDir
		depth := rng.IntN(3)
		for d := range depth {
			work = filepath.Join(work, fmt.Sprintf("sub%d", d))
		}
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}

		home, err := runHome(dataDir, work)
		want := filepath.Join(dataDir, folder, runID, HomeDirName)
		if err != nil || home != want {
			t.Fatalf("iter %d work=%s: runHome=(%q, %v), want (%q, nil)", iter, work, home, err, want)
		}
		key := folder + "/" + runID
		if prev, dup := seenHomes[home]; dup && prev != key {
			t.Fatalf("distinct runs %s and %s shared HOME %q", prev, key, home)
		}
		seenHomes[home] = key
	}

	// (b) Paths outside tasks/<x> and sessions/<x> always return "", nil.
	outsideRel := [][]string{
		{},
		{"tasks"},
		{"sessions"},
		{"cmd-output", "1"},
		{".tools", "bin"},
		{"traffic", "123"},
		{"tasks", "..", "other"},
		{"sessions", "..", "..", "escape"},
	}
	for _, parts := range outsideRel {
		dir := filepath.Join(append([]string{dataDir}, parts...)...)
		if home, err := runHome(dataDir, dir); home != "" || err != nil {
			t.Fatalf("outside dir %s: runHome=(%q, %v), want (\"\", nil)", dir, home, err)
		}
	}
	if home, err := runHome("", filepath.Join(dataDir, "tasks", "run-0")); home != "" || err != nil {
		t.Fatalf("empty dataDir: runHome=(%q, %v), want (\"\", nil)", home, err)
	}

	// (c) Missing run folder -> error and never created.
	for iter := range 15 {
		folder := runFolders[iter%len(runFolders)]
		missing := filepath.Join(dataDir, folder, fmt.Sprintf("missing-%d", iter))
		target := filepath.Join(missing, "sub")
		if home, err := runHome(dataDir, target); err == nil || home != "" {
			t.Fatalf("missing %s: runHome=(%q, %v), want error", target, home, err)
		}
		if _, err := os.Lstat(missing); err == nil {
			t.Fatalf("missing run folder %s was created", missing)
		}
	}

	// (d) Regular file or link at run folder, HOME, or tmp -> error, and link target stays empty.
	for iter := range 12 {
		folder := runFolders[iter%len(runFolders)]
		place := iter % 3 // 0: run folder, 1: HOME, 2: HOME/tmp
		isLink := (iter/3)%2 == 0

		dd := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dd, folder), 0o755); err != nil {
			t.Fatal(err)
		}
		runDir := filepath.Join(dd, folder, fmt.Sprintf("adv-%d", iter))
		homePath := filepath.Join(runDir, HomeDirName)
		tmpPath := filepath.Join(homePath, "tmp")

		var trapPath string
		switch place {
		case 0:
			trapPath = runDir
		case 1:
			if err := os.MkdirAll(runDir, 0o755); err != nil {
				t.Fatal(err)
			}
			trapPath = homePath
		case 2:
			if err := os.MkdirAll(homePath, 0o755); err != nil {
				t.Fatal(err)
			}
			trapPath = tmpPath
		}

		var linkTarget string
		if isLink {
			linkTarget = t.TempDir()
			plantLink(t, linkTarget, trapPath)
		} else {
			if err := os.WriteFile(trapPath, []byte("not-a-dir"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		if home, err := runHome(dd, runDir); err == nil || home != "" {
			t.Fatalf("iter %d place=%d isLink=%v: runHome=(%q, %v), want error", iter, place, isLink, home, err)
		}
		if linkTarget != "" {
			assertEmpty(t, linkTarget)
		}
	}
}
