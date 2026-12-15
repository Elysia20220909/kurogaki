//go:build unix

package server

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
	"time"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/klauspost/compress/zstd"
)

// PR #90 (Unix-only property test for openArchiveEntry + packArchiveDir):
// On Unix, arbitrary trees mixing regular files, directories, outward symlinks,
// inward symlinks, dangling symlinks, directory symlinks, and named pipes (FIFO)
// never block, never follow any link, pack only regular files and directories,
// and restore cleanly.

func TestOpenArchiveEntryAndWalkUnixProperty(t *testing.T) {
	const secretBody = "PBT90_UNIX_OUTSIDE_JWT_KEY"
	cfg := &quick.Config{
		MaxCount: 30,
		Rand:     rand.New(rand.NewSource(9003)),
	}
	prop := func(seed int64, nEntries uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		work := t.TempDir()
		outside := t.TempDir()
		secretFile := filepath.Join(outside, "jwt.key")
		if err := os.WriteFile(secretFile, []byte(secretBody), 0o600); err != nil {
			t.Fatal(err)
		}

		payload := filepath.Join(work, "payload")
		if err := os.MkdirAll(payload, 0o700); err != nil {
			t.Fatal(err)
		}
		inwardTarget := filepath.Join(payload, "inward.txt")
		if err := os.WriteFile(inwardTarget, []byte("inward-data"), 0o600); err != nil {
			t.Fatal(err)
		}

		count := 3 + int(nEntries%8)
		expectedRegular := map[string]string{"inward.txt": "inward-data"}
		var nonRegularNames []string

		for i := range count {
			name := fmt.Sprintf("e%d", i)
			full := filepath.Join(payload, name)
			switch rng.Intn(6) {
			case 0: // regular file
				body := fmt.Sprintf("reg-%d-%d", seed, i)
				if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				expectedRegular[name] = body
			case 1: // regular dir with child file
				if err := os.MkdirAll(full, 0o700); err != nil {
					t.Fatal(err)
				}
				body := fmt.Sprintf("nested-%d-%d", seed, i)
				if err := os.WriteFile(filepath.Join(full, "child.txt"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				expectedRegular[filepath.Join(name, "child.txt")] = body
			case 2: // outward file symlink
				if err := os.Symlink(secretFile, full); err != nil {
					t.Fatal(err)
				}
				nonRegularNames = append(nonRegularNames, name)
			case 3: // outward dir symlink
				if err := os.Symlink(outside, full); err != nil {
					t.Fatal(err)
				}
				nonRegularNames = append(nonRegularNames, name)
			case 4: // inward or dangling symlink
				target := "inward.txt"
				if rng.Intn(2) == 1 {
					target = filepath.Join(outside, "does-not-exist")
				}
				if err := os.Symlink(target, full); err != nil {
					t.Fatal(err)
				}
				nonRegularNames = append(nonRegularNames, name)
			default: // named pipe (FIFO)
				if err := mkfifo(full); err != nil {
					t.Skipf("mkfifo unsupported: %v", err)
				}
				nonRegularNames = append(nonRegularNames, name)
			}
		}

		// Verify openArchiveEntry returns nil file (skip) without blocking for every link and FIFO.
		dirFD, err := os.Open(payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range nonRegularNames {
			done := make(chan bool, 1)
			go func(n string) {
				f, _, oerr := openArchiveEntry(dirFD, n)
				if f != nil {
					f.Close()
					done <- false
					return
				}
				done <- (oerr == nil)
			}(name)
			select {
			case ok := <-done:
				if !ok {
					dirFD.Close()
					t.Logf("openArchiveEntry opened or errored on non-regular %q", name)
					return false
				}
			case <-time.After(5 * time.Second):
				dirFD.Close()
				t.Logf("openArchiveEntry blocked on %q", name)
				return false
			}
		}
		dirFD.Close()

		// Full pack + extract round-trip must finish promptly and exclude all non-regular entries.
		archivePath := filepath.Join(work, "task.tar.zst")
		snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 90}
		type res struct {
			sum string
			err error
		}
		done := make(chan res, 1)
		go func() {
			_, _, sum, perr := writeTaskArchivePackage(archivePath, payload, snap)
			done <- res{sum, perr}
		}()
		var got res
		select {
		case got = <-done:
		case <-time.After(10 * time.Second):
			t.Log("writeTaskArchivePackage stalled on Unix tree")
			return false
		}
		if got.err != nil {
			t.Logf("writeTaskArchivePackage error: %v", got.err)
			return false
		}

		af, err := os.Open(archivePath)
		if err != nil {
			return false
		}
		dec, err := zstd.NewReader(af)
		if err != nil {
			af.Close()
			return false
		}
		tr := tar.NewReader(dec)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				dec.Close()
				af.Close()
				return false
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA && hdr.Typeflag != tar.TypeDir {
				dec.Close()
				af.Close()
				t.Logf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
				return false
			}
			if strings.Contains(hdr.Name, "jwt.key") {
				dec.Close()
				af.Close()
				t.Logf("outside jwt.key leaked as %q", hdr.Name)
				return false
			}
			if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
				body, _ := io.ReadAll(tr)
				if bytes.Contains(body, []byte(secretBody)) {
					dec.Close()
					af.Close()
					t.Logf("secret body leaked inside %q", hdr.Name)
					return false
				}
			}
		}
		dec.Close()
		af.Close()

		restored := filepath.Join(work, "restored")
		if err := extractTaskArchivePackage(archivePath, got.sum, restored); err != nil {
			t.Logf("extractTaskArchivePackage failed: %v", err)
			return false
		}
		for rel, want := range expectedRegular {
			b, err := os.ReadFile(filepath.Join(restored, rel))
			if err != nil || string(b) != want {
				t.Logf("restored %q mismatch: err=%v got=%q want=%q", rel, err, string(b), want)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
