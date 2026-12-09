package server

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
	"time"
)

// PR #89 (HEAD unit property for uniqueUploadPath with os.Root):
// 1. For any in-root directory with arbitrary pre-existing colliding files,
//    uniqueUploadPath terminates promptly and returns a path where root.Lstat fails (free).
// 2. When uploads is replaced by an escaping directory link/junction, uniqueUploadPath
//    still terminates immediately (never spins forever).

func TestUniqueUploadPathProperty(t *testing.T) {
	exts := []string{".txt", ".log", ".bin", ""}
	cfg := &quick.Config{
		MaxCount: 30,
		Rand:     rand.New(rand.NewSource(8903)),
	}
	prop := func(seed int64, escaping bool) bool {
		rng := rand.New(rand.NewSource(seed))
		base := t.TempDir()
		outside := t.TempDir()

		sess := fmt.Sprintf("s%d", rng.Intn(100))
		dirRel := filepath.Join(sess, "uploads")
		ext := exts[rng.Intn(len(exts))]
		stem := fmt.Sprintf("f%d", rng.Intn(20))
		name := stem + ext

		if escaping {
			pbt89MakeDirLink(t, outside, filepath.Join(base, dirRel))
		} else {
			uploadsAbs := filepath.Join(base, dirRel)
			if err := os.MkdirAll(uploadsAbs, 0o755); err != nil {
				t.Fatal(err)
			}
			// Populate a random subset of collisions: base name and -1..-k.
			k := rng.Intn(8)
			if k > 0 {
				if err := os.WriteFile(filepath.Join(uploadsAbs, name), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				for i := 1; i < k; i++ {
					if rng.Intn(3) == 0 {
						continue // leave gaps to verify first-free selection
					}
					cand := fmt.Sprintf("%s-%d%s", stem, i, ext)
					if err := os.WriteFile(filepath.Join(uploadsAbs, cand), []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
		}

		root, err := os.OpenRoot(base)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		done := make(chan string, 1)
		go func() {
			done <- uniqueUploadPath(root, dirRel, name)
		}()

		var got string
		select {
		case got = <-done:
		case <-time.After(3 * time.Second):
			t.Logf("uniqueUploadPath hung (escaping=%v dir=%q name=%q)", escaping, dirRel, name)
			return false
		}

		if escaping {
			want := filepath.Join(dirRel, name)
			if got != want {
				t.Logf("escaping uniqueUploadPath = %q, want %q", got, want)
				return false
			}
			return true
		}

		// In-root directory: returned path must not exist by root.Lstat and must stay in dirRel.
		if !strings.HasPrefix(got, dirRel+string(filepath.Separator)) {
			t.Logf("returned path %q escaped %q", got, dirRel)
			return false
		}
		if _, err := root.Lstat(got); err == nil {
			t.Logf("uniqueUploadPath returned an already-existing path %q", got)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
