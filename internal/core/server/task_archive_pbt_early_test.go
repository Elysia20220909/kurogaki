package server

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
	"time"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/klauspost/compress/zstd"
)

// PR #90 (5b6eaad, pre-fix compatible via writeTaskArchivePackage / extractTaskArchivePackage):
// For any random workspace tree containing regular files, nested dirs, and escaping
// directory links/junctions (plus file symlinks where supported) pointing outside to
// a secret file, packing finishes within a tight bound, places ONLY regular files and
// directories into the tar archive, NEVER includes the outside secret, and round-trips
// every regular file cleanly through extractTaskArchivePackage.

func pbt90MakeDirLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /j %s -> %s: %v: %s", link, target, err, out)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func TestTaskArchivePackAndExtractLinksProperty(t *testing.T) {
	const outsideSecretName = "jwt.key"
	const outsideSecretBody = "PBT90_SUPER_SECRET_JWT_KEY_DO_NOT_PACK"

	cfg := &quick.Config{
		MaxCount: 15,
		Rand:     rand.New(rand.NewSource(9001)),
	}
	prop := func(seed int64, fileCount uint8, depth uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		work := t.TempDir()
		outside := t.TempDir()
		secretPath := filepath.Join(outside, outsideSecretName)
		if err := os.WriteFile(secretPath, []byte(outsideSecretBody), 0o600); err != nil {
			t.Fatal(err)
		}

		payload := filepath.Join(work, "payload")
		if err := os.MkdirAll(payload, 0o700); err != nil {
			t.Fatal(err)
		}

		// Populate random regular files and nested directories inside payload.
		expectedFiles := map[string]string{}
		nFiles := 1 + int(fileCount%6)
		for i := range nFiles {
			d := rng.Intn(int(depth%3) + 1)
			segs := make([]string, 0, d+1)
			for j := range d {
				segs = append(segs, fmt.Sprintf("dir%d_%d", j, rng.Intn(4)))
			}
			segs = append(segs, fmt.Sprintf("f%d.txt", i))
			rel := filepath.Join(segs...)
			full := filepath.Join(payload, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
				t.Fatal(err)
			}
			content := fmt.Sprintf("regular-content-%d-%d", seed, i)
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			expectedFiles[rel] = content
		}

		// Plant an escaping directory link/junction pointing to outside (holding jwt.key).
		linkDirRel := filepath.Join(fmt.Sprintf("sub%d", rng.Intn(3)), "escape_dir")
		pbt90MakeDirLink(t, outside, filepath.Join(payload, linkDirRel))

		// Also plant file symlinks (outward & inward) when platform supports symlinks.
		_ = os.Symlink(secretPath, filepath.Join(payload, "escape_file.txt"))
		_ = os.Symlink("f0.txt", filepath.Join(payload, "inward_link.txt"))

		archivePath := filepath.Join(work, "task.tar.zst")
		snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 90}

		type packRes struct {
			checksum string
			err      error
		}
		done := make(chan packRes, 1)
		go func() {
			_, _, sum, err := writeTaskArchivePackage(archivePath, payload, snap)
			done <- packRes{sum, err}
		}()

		var res packRes
		select {
		case res = <-done:
		case <-time.After(10 * time.Second):
			t.Log("writeTaskArchivePackage timed out")
			return false
		}
		if res.err != nil {
			t.Logf("writeTaskArchivePackage failed: %v", res.err)
			return false
		}

		// Inspect tar stream directly: ONLY regular files and directories allowed, and NO outside secret.
		f, err := os.Open(archivePath)
		if err != nil {
			t.Logf("open archive: %v", err)
			return false
		}
		dec, err := zstd.NewReader(f)
		if err != nil {
			f.Close()
			t.Logf("zstd reader: %v", err)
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
				f.Close()
				t.Logf("tar read error: %v", err)
				return false
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA && hdr.Typeflag != tar.TypeDir {
				dec.Close()
				f.Close()
				t.Logf("non-regular/non-dir entry %q (type=%d) entered archive", hdr.Name, hdr.Typeflag)
				return false
			}
			if strings.Contains(hdr.Name, outsideSecretName) {
				dec.Close()
				f.Close()
				t.Logf("outside file %q leaked into archive", hdr.Name)
				return false
			}
			if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
				body, _ := io.ReadAll(tr)
				if bytes.Contains(body, []byte(outsideSecretBody)) {
					dec.Close()
					f.Close()
					t.Logf("outside secret body leaked inside entry %q", hdr.Name)
					return false
				}
			}
		}
		dec.Close()
		f.Close()

		// Extract and verify every packed package restores cleanly with all regular files intact.
		restored := filepath.Join(work, "restored")
		if err := extractTaskArchivePackage(archivePath, res.checksum, restored); err != nil {
			t.Logf("extractTaskArchivePackage failed: %v", err)
			return false
		}
		for rel, want := range expectedFiles {
			got, err := os.ReadFile(filepath.Join(restored, rel))
			if err != nil || string(got) != want {
				t.Logf("restored file %q mismatch: err=%v got=%q want=%q", rel, err, string(got), want)
				return false
			}
		}
		if _, err := os.Lstat(filepath.Join(restored, linkDirRel, outsideSecretName)); !os.IsNotExist(err) {
			t.Logf("outside secret %s appeared in restored tree", outsideSecretName)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
