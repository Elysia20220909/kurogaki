package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// RFC 0004：ランナーを使う構成では、ランナーが data/tasks と data/sessions に書き込める。
// 添付を保存するとき、ランナーの置いたリンクをたどって、その外へ書いてはならない。

func uploadOne(t *testing.T, s *Server, name, body string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(body))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=sess1", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	return rec
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}
}

// uploads そのものを、外のフォルダーへのリンクに差し替えられた場合。
func TestChatUploadDoesNotFollowPlantedUploadsDir(t *testing.T) {
	data, outside := t.TempDir(), t.TempDir()
	symlinkOrSkip(t, outside, filepath.Join(data, "sessions", "sess1", "uploads"))

	rec := uploadOne(t, &Server{m: &Manager{dir: data}}, "a.txt", "attached")
	if _, err := os.Lstat(filepath.Join(outside, "a.txt")); err == nil {
		t.Fatalf("the upload was written through the planted link (status %d)", rec.Code)
	}
	if rec.Code == http.StatusOK {
		t.Errorf("status = 200 (%s), want an error", rec.Body.String())
	}
}

// 名前を選ぶあいだに uploads を外へのリンクに差し替えられても、探索は止まり、
// 作成のほうが失敗する（回り続けると、その要求が終わらない）。
func TestUniqueUploadPathStopsOnEscapingFolder(t *testing.T) {
	data, outside := t.TempDir(), t.TempDir()
	symlinkOrSkip(t, outside, filepath.Join(data, "sess1", "uploads"))
	root, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	done := make(chan string, 1)
	go func() { done <- uniqueUploadPath(root, filepath.Join("sess1", "uploads"), "a.txt") }()
	select {
	case got := <-done:
		if want := filepath.Join("sess1", "uploads", "a.txt"); got != want {
			t.Errorf("uniqueUploadPath = %s, want %s", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("uniqueUploadPath kept searching through a folder that escapes the root")
	}
}

// 添付の名前で、先のないリンクを置かれた場合。たどると、リンクの先にファイルができる。
func TestChatUploadDoesNotFollowPlantedFileLink(t *testing.T) {
	data, outside := t.TempDir(), t.TempDir()
	victim := filepath.Join(outside, "created-by-server")
	symlinkOrSkip(t, victim, filepath.Join(data, "sessions", "sess1", "uploads", "a.txt"))

	rec := uploadOne(t, &Server{m: &Manager{dir: data}}, "a.txt", "attached")
	if _, err := os.Lstat(victim); err == nil {
		t.Fatalf("the upload was written through the planted link (status %d)", rec.Code)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (%s), want 200 under another name", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(data, "sessions", "sess1", "uploads", "a-1.txt"))
	if err != nil || string(got) != "attached" {
		t.Errorf("a-1.txt = %q, %v; want the upload beside the link", got, err)
	}
}
