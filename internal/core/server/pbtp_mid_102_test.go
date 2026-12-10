package server

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func pbtp102WriteFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pbtp102RandToken(rng *rand.Rand, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[rng.IntN(len(alpha))]
	}
	return string(b)
}

func pbtp102FindDisplaced(t *testing.T, dataDir, taskID string) string {
	t.Helper()
	displacedRoot := filepath.Join(dataDir, "archives", "tasks", ".displaced")
	entries, err := os.ReadDir(displacedRoot)
	if err != nil {
		t.Fatalf("read displaced root %s: %v", displacedRoot, err)
	}
	if len(entries) != 1 {
		t.Fatalf("displaced root entries = %d, want 1", len(entries))
	}
	target := filepath.Join(displacedRoot, entries[0].Name(), "tasks", taskID)
	rel, err := filepath.Rel(displacedRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		t.Fatalf("displaced target %q escaped %q (rel=%q err=%v)", target, displacedRoot, rel, err)
	}
	if _, err := os.Lstat(target); err != nil {
		t.Fatalf("displaced target %q missing: %v", target, err)
	}
	return target
}

// #102: tasks/<id> に任意の中身（空のフォルダー、単一ファイル、入れ子、外を指すリンク）が
// 置かれていても復元は成功し、元の内容はそのまま .displaced/ の下へ移り、リンクの先は変わらない。
func TestPBTPMid102RestoreMovesAsideArbitraryOccupiedWorkspace(t *testing.T) {
	rng := rand.New(rand.NewPCG(10201, 10202))

	// Check once whether symlinks can be created on this platform/privilege level.
	probeDir := t.TempDir()
	symlinkOK := os.Symlink(probeDir, filepath.Join(probeDir, "probe-link")) == nil

	for trial := range 24 {
		dataDir := t.TempDir()
		taskID := strconv.Itoa(1 + rng.IntN(9000))
		archiveID := int64(1 + rng.IntN(9000))
		extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", fmt.Sprintf("%d-%d", archiveID, trial))

		// Build randomized packed workspace payload.
		packedFiles := map[string]string{}
		nPacked := 1 + rng.IntN(4)
		for i := range nPacked {
			var rel string
			if rng.IntN(2) == 0 {
				rel = filepath.Join("sub-"+pbtp102RandToken(rng, 4), fmt.Sprintf("f%d.txt", i))
			} else {
				rel = fmt.Sprintf("root-%d-%s.txt", i, pbtp102RandToken(rng, 4))
			}
			body := "packed-" + pbtp102RandToken(rng, 16)
			packedFiles[rel] = body
			pbtp102WriteFile(t, filepath.Join(extracted, "files", "tasks", taskID, rel), body)
		}

		// Optionally include a transcript in the archive.
		transcriptRel := ""
		transcriptBody := ""
		if rng.IntN(2) == 0 {
			transcriptRel = fmt.Sprintf("exp%d-worker-%d.jsonl", 1+rng.IntN(500), trial)
			transcriptBody = `{"msg":"` + pbtp102RandToken(rng, 12) + `"}`
			pbtp102WriteFile(t, filepath.Join(extracted, "files", "transcripts", transcriptRel), transcriptBody)
		}

		workspace := filepath.Join(dataDir, "tasks", taskID)
		kind := trial % 5
		if (kind == 3 || kind == 4) && !symlinkOK {
			kind = trial % 3
		}

		var (
			plantedFiles    = map[string]string{}
			plantedFileRaw  string
			outsideDir      string
			outsideSentinel string
			outsideContent  string
			innerLinkRel    string
		)

		switch kind {
		case 0:
			// Empty directory at tasks/<id>.
			if err := os.MkdirAll(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
		case 1:
			// Plain file directly at tasks/<id>.
			if err := os.MkdirAll(filepath.Dir(workspace), 0o700); err != nil {
				t.Fatal(err)
			}
			plantedFileRaw = "bare-file-" + pbtp102RandToken(rng, 16)
			if err := os.WriteFile(workspace, []byte(plantedFileRaw), 0o600); err != nil {
				t.Fatal(err)
			}
		case 2:
			// Nested directory tree with random depth (1..3) and files.
			nPlanted := 1 + rng.IntN(5)
			for i := range nPlanted {
				depth := 1 + rng.IntN(3)
				parts := make([]string, depth)
				for d := 0; d < depth-1; d++ {
					parts[d] = "d" + strconv.Itoa(d) + "-" + pbtp102RandToken(rng, 3)
				}
				parts[depth-1] = fmt.Sprintf("planted-%d.dat", i)
				rel := filepath.Join(parts...)
				body := "planted-" + pbtp102RandToken(rng, 20)
				plantedFiles[rel] = body
				pbtp102WriteFile(t, filepath.Join(workspace, rel), body)
			}
		case 3:
			// Symlink at tasks/<id> pointing to an outside directory.
			outsideDir = filepath.Join(t.TempDir(), "outside-"+pbtp102RandToken(rng, 4))
			outsideSentinel = filepath.Join(outsideDir, "sentinel.txt")
			outsideContent = "outside-" + pbtp102RandToken(rng, 16)
			pbtp102WriteFile(t, outsideSentinel, outsideContent)
			if err := os.MkdirAll(filepath.Dir(workspace), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideDir, workspace); err != nil {
				t.Fatalf("trial %d symlink workspace: %v", trial, err)
			}
		case 4:
			// Directory containing both a normal file and a nested symlink to an outside file.
			outsideDir = filepath.Join(t.TempDir(), "outside-file-"+pbtp102RandToken(rng, 4))
			outsideSentinel = filepath.Join(outsideDir, "secret.txt")
			outsideContent = "secret-" + pbtp102RandToken(rng, 16)
			pbtp102WriteFile(t, outsideSentinel, outsideContent)
			body := "sibling-" + pbtp102RandToken(rng, 10)
			plantedFiles["sibling.txt"] = body
			pbtp102WriteFile(t, filepath.Join(workspace, "sibling.txt"), body)
			innerLinkRel = filepath.Join("nested", "escape.lnk")
			if err := os.MkdirAll(filepath.Dir(filepath.Join(workspace, innerLinkRel)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideSentinel, filepath.Join(workspace, innerLinkRel)); err != nil {
				t.Fatalf("trial %d inner symlink: %v", trial, err)
			}
		}

		installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, archiveID)
		if err != nil {
			t.Fatalf("trial %d (kind=%d): installTaskArchiveFiles failed: %v", trial, kind, err)
		}

		// Restored workspace must be a plain directory containing all packed files.
		info, err := os.Lstat(workspace)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("trial %d: restored workspace not a plain dir: info=%v err=%v", trial, info, err)
		}
		for rel, want := range packedFiles {
			got, err := os.ReadFile(filepath.Join(workspace, rel))
			if err != nil || string(got) != want {
				t.Fatalf("trial %d: restored %s = %q (%v), want %q", trial, rel, got, err, want)
			}
		}
		if transcriptRel != "" {
			got, err := os.ReadFile(filepath.Join(dataDir, "transcripts", transcriptRel))
			if err != nil || string(got) != transcriptBody {
				t.Fatalf("trial %d: restored transcript = %q (%v), want %q", trial, got, err, transcriptBody)
			}
		}

		// Planted contents must sit intact under .displaced/ and not in the restored workspace.
		displaced := pbtp102FindDisplaced(t, dataDir, taskID)
		switch kind {
		case 0:
			dinfo, err := os.Lstat(displaced)
			if err != nil || !dinfo.IsDir() {
				t.Fatalf("trial %d: displaced empty dir invalid: %v %v", trial, dinfo, err)
			}
		case 1:
			got, err := os.ReadFile(displaced)
			if err != nil || string(got) != plantedFileRaw {
				t.Fatalf("trial %d: displaced bare file = %q (%v), want %q", trial, got, err, plantedFileRaw)
			}
		case 2:
			for rel, want := range plantedFiles {
				if _, err := os.Lstat(filepath.Join(workspace, rel)); !os.IsNotExist(err) {
					t.Fatalf("trial %d: planted %s stayed in workspace: %v", trial, rel, err)
				}
				got, err := os.ReadFile(filepath.Join(displaced, rel))
				if err != nil || string(got) != want {
					t.Fatalf("trial %d: displaced %s = %q (%v), want %q", trial, rel, got, err, want)
				}
			}
		case 3:
			target, err := os.Readlink(displaced)
			if err != nil || target != outsideDir {
				t.Fatalf("trial %d: displaced symlink target = %q (%v), want %q", trial, target, err, outsideDir)
			}
			got, err := os.ReadFile(outsideSentinel)
			if err != nil || string(got) != outsideContent {
				t.Fatalf("trial %d: outside sentinel changed: %q (%v)", trial, got, err)
			}
		case 4:
			got, err := os.ReadFile(filepath.Join(displaced, "sibling.txt"))
			if err != nil || string(got) != plantedFiles["sibling.txt"] {
				t.Fatalf("trial %d: displaced sibling = %q (%v)", trial, got, err)
			}
			target, err := os.Readlink(filepath.Join(displaced, innerLinkRel))
			if err != nil || target != outsideSentinel {
				t.Fatalf("trial %d: displaced inner link = %q (%v), want %q", trial, target, err, outsideSentinel)
			}
			gotOutside, err := os.ReadFile(outsideSentinel)
			if err != nil || string(gotOutside) != outsideContent {
				t.Fatalf("trial %d: outside file changed: %q (%v)", trial, gotOutside, err)
			}
		}

		// Rollback puts packed files back and leaves displaced contents alone.
		if err := installed.rollback(); err != nil {
			t.Fatalf("trial %d: rollback failed: %v", trial, err)
		}
		if _, err := os.Lstat(workspace); !os.IsNotExist(err) {
			t.Fatalf("trial %d: workspace still exists after rollback: %v", trial, err)
		}
		if _, err := os.Lstat(displaced); err != nil {
			t.Fatalf("trial %d: displaced disappeared after rollback: %v", trial, err)
		}
	}
}

// #102: 会話の記録や道具の出力の移す先が既にあるときは復元を断り、
// tasks/<id> に置かれていたものを脇（.displaced/）へ移さない。
func TestPBTPMid102RestoreRefusesExistingNonWorkspaceDestinationWithoutDisplacing(t *testing.T) {
	rng := rand.New(rand.NewPCG(10203, 10204))

	for trial := range 20 {
		dataDir := t.TempDir()
		taskID := strconv.Itoa(1 + rng.IntN(9000))
		archiveID := int64(1 + rng.IntN(9000))
		extracted := filepath.Join(dataDir, "archives", "tasks", ".restore", fmt.Sprintf("%d-%d", archiveID, trial))

		packedWork := filepath.Join(extracted, "files", "tasks", taskID, "evidence.txt")
		pbtp102WriteFile(t, packedWork, "packed-"+pbtp102RandToken(rng, 10))

		// Occupy tasks/<id> with random content.
		plantedPath := filepath.Join(dataDir, "tasks", taskID, "nested", "planted-"+pbtp102RandToken(rng, 4)+".txt")
		plantedBody := "keep-me-" + pbtp102RandToken(rng, 12)
		pbtp102WriteFile(t, plantedPath, plantedBody)

		// Create collision on either transcript or cmd-output.
		var hotPath, hotBody string
		if trial%2 == 0 {
			name := fmt.Sprintf("exp%d-worker-%s.jsonl", 1+rng.IntN(999), pbtp102RandToken(rng, 4))
			pbtp102WriteFile(t, filepath.Join(extracted, "files", "transcripts", name), "packed-transcript")
			hotPath = filepath.Join(dataDir, "transcripts", name)
			hotBody = "hot-transcript-" + pbtp102RandToken(rng, 10)
		} else {
			sub := filepath.Join("i"+strconv.Itoa(1+rng.IntN(9)), "out.txt")
			pbtp102WriteFile(t, filepath.Join(extracted, "files", "cmd-output", "tasks", taskID, sub), "packed-spill")
			hotPath = filepath.Join(dataDir, "cmd-output", "tasks", taskID, sub)
			hotBody = "hot-spill-" + pbtp102RandToken(rng, 10)
		}
		pbtp102WriteFile(t, hotPath, hotBody)

		_, err := installTaskArchiveFiles(dataDir, extracted, taskID, archiveID)
		if err == nil {
			t.Fatalf("trial %d: expected refusal when %s already exists", trial, hotPath)
		}

		// Workspace must NOT have been displaced.
		gotPlanted, err := os.ReadFile(plantedPath)
		if err != nil || string(gotPlanted) != plantedBody {
			t.Fatalf("trial %d: planted workspace file disturbed: %q (%v)", trial, gotPlanted, err)
		}
		displacedRoot := filepath.Join(dataDir, "archives", "tasks", ".displaced")
		if _, err := os.Lstat(displacedRoot); !os.IsNotExist(err) {
			t.Fatalf("trial %d: .displaced created despite refusal: %v", trial, err)
		}
		// Existing colliding destination must remain untouched.
		gotHot, err := os.ReadFile(hotPath)
		if err != nil || string(gotHot) != hotBody {
			t.Fatalf("trial %d: colliding file overwritten: %q (%v)", trial, gotHot, err)
		}
		// Packed source must remain in place.
		if _, err := os.Stat(packedWork); err != nil {
			t.Fatalf("trial %d: packed file moved despite refusal: %v", trial, err)
		}
	}
}
