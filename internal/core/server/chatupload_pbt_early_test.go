package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
	"time"
)

// PR #89 (b14b0f5, pre-fix compatible via Server.chatUpload):
// Regardless of links/junctions planted at uploads/ or session dir (pointing outside)
// or existing files / file symlinks inside uploads/, chatUpload never writes or alters
// anything outside the root, never overwrites existing files, and always finishes promptly.

func pbt89MakeDirLink(t *testing.T, target, link string) {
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

func pbt89Upload(t *testing.T, s *Server, sessID, filename, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+sessID, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.chatUpload(rec, req)
	}()
	select {
	case <-done:
		return rec
	case <-time.After(5 * time.Second):
		t.Fatalf("chatUpload hung for session=%q file=%q", sessID, filename)
		return nil
	}
}

func TestChatUploadPlantedLinksAndNoOverwriteProperty(t *testing.T) {
	const sentinelName = "outside.txt"
	const sentinelData = "PBT89_OUTSIDE_UNTOUCHED"
	exts := []string{".txt", ".json", ".tar.gz", ""}

	cfg := &quick.Config{
		MaxCount: 24,
		Rand:     rand.New(rand.NewSource(8902)),
	}
	prop := func(seed int64, mode uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		data := t.TempDir()
		outside := t.TempDir()
		sentinel := filepath.Join(outside, sentinelName)
		if err := os.WriteFile(sentinel, []byte(sentinelData), 0o600); err != nil {
			t.Fatal(err)
		}

		sessID := fmt.Sprintf("sess_%d", rng.Intn(10000))
		fname := fmt.Sprintf("doc%d%s", rng.Intn(50), exts[rng.Intn(len(exts))])
		payload := fmt.Sprintf("UPLOAD_BODY_%d", rng.Intn(100000))
		s := &Server{m: &Manager{dir: data}}

		switch mode % 3 {
		case 0: // Planted directory link at sessions/<id>/uploads -> outside
			pbt89MakeDirLink(t, outside, filepath.Join(data, "sessions", sessID, "uploads"))
			rec := pbt89Upload(t, s, sessID, fname, payload)
			if rec.Code == http.StatusOK {
				t.Logf("chatUpload succeeded through planted uploads link (code=%d body=%s)", rec.Code, rec.Body.String())
				return false
			}

		case 1: // Planted directory link at sessions/<id> -> outside
			pbt89MakeDirLink(t, outside, filepath.Join(data, "sessions", sessID))
			rec := pbt89Upload(t, s, sessID, fname, payload)
			if rec.Code == http.StatusOK {
				t.Logf("chatUpload succeeded through planted session dir link (code=%d body=%s)", rec.Code, rec.Body.String())
				return false
			}

		default: // Real uploads dir with colliding existing files (and optional file symlink if platform supports it)
			uploadsDir := filepath.Join(data, "sessions", sessID, "uploads")
			if err := os.MkdirAll(uploadsDir, 0o755); err != nil {
				t.Fatal(err)
			}
			// Plant an existing file (or dangling file symlink if supported on platform) at fname.
			origPath := filepath.Join(uploadsDir, fname)
			plantedSymlink := false
			if rng.Intn(2) == 0 {
				if err := os.Symlink(filepath.Join(outside, "dangling-target"), origPath); err == nil {
					plantedSymlink = true
				}
			}
			origContent := fmt.Sprintf("EXISTING_%d", rng.Intn(10000))
			if !plantedSymlink {
				if err := os.WriteFile(origPath, []byte(origContent), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			rec := pbt89Upload(t, s, sessID, fname, payload)
			if rec.Code != http.StatusOK {
				t.Logf("valid upload alongside collision failed: status=%d body=%s", rec.Code, rec.Body.String())
				return false
			}
			var resp struct {
				Attachments []chatAttachment `json:"attachments"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Attachments) != 1 {
				t.Logf("unexpected upload JSON: err=%v body=%s", err, rec.Body.String())
				return false
			}
			savedName := resp.Attachments[0].Name
			if savedName == fname {
				t.Logf("upload clobbered colliding entry %q", fname)
				return false
			}
			savedPath := filepath.Join(uploadsDir, savedName)
			gotNew, err := os.ReadFile(savedPath)
			if err != nil || string(gotNew) != payload {
				t.Logf("saved upload mismatch at %s: err=%v got=%q", savedPath, err, string(gotNew))
				return false
			}
			if !plantedSymlink {
				gotOrig, err := os.ReadFile(origPath)
				if err != nil || string(gotOrig) != origContent {
					t.Logf("existing file %s was overwritten: err=%v got=%q", origPath, err, string(gotOrig))
					return false
				}
			}
		}

		// Outside dir must ALWAYS stay completely untouched.
		gotSentinel, err := os.ReadFile(sentinel)
		if err != nil || string(gotSentinel) != sentinelData {
			t.Logf("outside sentinel changed: err=%v got=%q", err, string(gotSentinel))
			return false
		}
		entries, err := os.ReadDir(outside)
		if err != nil || len(entries) != 1 || entries[0].Name() != sentinelName {
			names := make([]string, len(entries))
			for i, e := range entries {
				names[i] = e.Name()
			}
			t.Logf("outside dir polluted with %s", strings.Join(names, ", "))
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
