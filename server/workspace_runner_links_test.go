package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 0004：ランナーを使う構成では、ランナーが data/tasks・data/sessions・data/.tools に
// リンクや名前付きパイプを置ける。ワークスペースの画面は data の全体を扱うので、そこへの
// 操作が、ランナーの置いたリンクをたどって、記録した通信や CA の秘密鍵など、ほかのデータに
// 届いてはならない。名前付きパイプで、要求が終わらなくなってもならない。

func workspaceUploadNamed(t *testing.T, dir, name, body string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	f, err := w.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(f, body)
	_ = w.Close()
	r := workspaceTestRequest("POST", "upload", dir, &buf)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}

func workspaceSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		if windowsSymlinkUnavailable(err) {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

// ランナーのフォルダーの中のリンクは、そのフォルダーの外（data のほかの場所）へはたどらない。
func TestWorkspaceRunnerFolderLinksStayInside(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "traffic", "secret.txt")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceSymlink(t, "../../traffic", filepath.Join(root, "tasks", "5", "l"))
	workspaceSymlink(t, "../../traffic/secret.txt", filepath.Join(root, "tasks", "5", "notes.txt"))
	workspaceSymlink(t, "../../traffic", filepath.Join(root, "sessions", "c-1", "l"))
	s := &Server{m: &Manager{dir: root}}

	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		// 読む操作を先に置く。書く・消す操作が先だと、読む操作の確認が空振りする。
		{s.wsRead, workspaceTestRequest("GET", "read", "tasks/5/notes.txt", nil)},
		{s.wsDownload, workspaceTestRequest("GET", "download", "tasks/5/l/secret.txt", nil)},
		{s.wsList, workspaceTestRequest("GET", "list", "tasks/5/l", nil)},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"tasks/5/notes.txt","content":"overwrite"}`))},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"tasks/5/l/secret.txt","content":"overwrite"}`))},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"sessions/c-1/l/secret.txt","content":"overwrite"}`))},
		{s.wsUpload, workspaceUploadNamed(t, "tasks/5/l", "secret.txt", "overwrite")},
		{s.wsMkdir, workspaceTestRequest("POST", "mkdir", "", strings.NewReader(`{"path":"tasks/5/l/created"}`))},
		{s.wsDelete, workspaceTestRequest("DELETE", "delete", "tasks/5/l/secret.txt", nil)},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code < 400 || strings.Contains(w.Body.String(), "original") || strings.Contains(w.Body.String(), "secret.txt\"") {
			t.Errorf("%s %s reached outside the runner folder: status %d, body %s", tc.request.Method, tc.request.URL, w.Code, w.Body)
		}
	}
	if data, err := os.ReadFile(secret); err != nil || string(data) != "original" {
		t.Fatalf("data outside the runner folder changed: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(root, "traffic", "created")); !os.IsNotExist(err) {
		t.Fatalf("a folder was created outside the runner folder: %v", err)
	}
}

// ランナーのフォルダーを、別の名前（大文字小文字の違い、8.3 形式の短い名前、データのフォルダーに
// 管理者が置いた別名のリンク）で指しても、そのフォルダーの中でだけ解決する。
func TestWorkspaceRunnerFolderByAnotherName(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "traffic", "secret.txt")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceSymlink(t, "../../traffic", filepath.Join(root, "tasks", "5", "l"))
	workspaceSymlink(t, "tasks", filepath.Join(root, "alias"))
	s := &Server{m: &Manager{dir: root}}
	w := httptest.NewRecorder()
	s.wsWrite(w, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"alias/5/l/secret.txt","content":"overwrite"}`)))
	if data, _ := os.ReadFile(secret); string(data) != "original" {
		t.Fatalf("a write through another name of tasks reached outside it: status %d", w.Code)
	}
}

// 大文字小文字を区別しないファイルシステム（macOS や Windows のドライブ）では、`Tasks` と
// 書いても `tasks` と同じフォルダーを指す。綴りを変えても、ランナーのフォルダーの外へは
// たどらない。区別するファイルシステムでは `Tasks` は別の名前なので、この確認は飛ばす。
func TestWorkspaceRunnerFolderByDifferentCase(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "traffic", "secret.txt")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceSymlink(t, "../../traffic", filepath.Join(root, "tasks", "5", "l"))
	if _, err := os.Stat(filepath.Join(root, "Tasks")); err != nil {
		t.Skipf("this file system is case-sensitive, so Tasks is not another name of tasks: %v", err)
	}
	s := &Server{m: &Manager{dir: root}}

	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		// 読む操作を先に置く。書く・消す操作が先だと、読む操作の確認が空振りする。
		{s.wsDownload, workspaceTestRequest("GET", "download", "Tasks/5/l/secret.txt", nil)},
		{s.wsList, workspaceTestRequest("GET", "list", "TASKS/5/l", nil)},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"Tasks/5/l/secret.txt","content":"overwrite"}`))},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"tASKS/5/l/secret.txt","content":"overwrite"}`))},
		{s.wsMkdir, workspaceTestRequest("POST", "mkdir", "", strings.NewReader(`{"path":"Tasks/5/l/created"}`))},
		{s.wsDelete, workspaceTestRequest("DELETE", "delete", "Tasks/5/l/secret.txt", nil)},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code < 400 || strings.Contains(w.Body.String(), "original") || strings.Contains(w.Body.String(), "secret.txt\"") {
			t.Errorf("%s %s reached outside the runner folder: status %d, body %s", tc.request.Method, tc.request.URL, w.Code, w.Body)
		}
	}
	if data, err := os.ReadFile(secret); err != nil || string(data) != "original" {
		t.Fatalf("data outside the runner folder changed: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(root, "traffic", "created")); !os.IsNotExist(err) {
		t.Fatalf("a folder was created outside the runner folder: %v", err)
	}
}

// ランナーのフォルダーそのものの削除、まだないフォルダーへの書き込み、フォルダーへの
// アップロードは、これまでどおり使える。
func TestWorkspaceRunnerFolderItself(t *testing.T) {
	root := t.TempDir()
	s := &Server{m: &Manager{dir: root}}
	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
		status  int
	}{
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"tasks/new.txt","content":"x"}`)), 200},
		{s.wsUpload, workspaceUploadNamed(t, "tasks", "up.txt", "y"), 200},
		{s.wsMkdir, workspaceTestRequest("POST", "mkdir", "", strings.NewReader(`{"path":"sessions"}`)), 200},
		{s.wsDelete, workspaceTestRequest("DELETE", "delete", "tasks", nil), 200},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code != tc.status {
			t.Errorf("%s %s: status %d (%s), want %d", tc.request.Method, tc.request.URL, w.Code, w.Body, tc.status)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "tasks")); !os.IsNotExist(err) {
		t.Errorf("tasks was not deleted: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(root, "sessions")); err != nil || !fi.IsDir() {
		t.Errorf("sessions was not created: %v", err)
	}
}

// 同じランナーのフォルダーの中を指すリンクは、これまでどおりたどる（ランナー自身が届く範囲）。
func TestWorkspaceRunnerFolderLinksWithinStillWork(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tasks", "6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tasks", "6", "a.txt"), []byte("peer"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceSymlink(t, "../6", filepath.Join(root, "tasks", "5", "peer"))
	s := &Server{m: &Manager{dir: root}}
	w := httptest.NewRecorder()
	s.wsRead(w, workspaceTestRequest("GET", "read", "tasks/5/peer/a.txt", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "peer") {
		t.Fatalf("a link inside the runner folder: status %d, body %s", w.Code, w.Body)
	}
}

// 名前付きパイプは、読む・落とす・一覧・書く・アップロードのどれでも、止まらずに断る。
func TestWorkspaceDoesNotBlockOnNamedPipe(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tasks", "5"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 操作ごとに別のパイプにする。止まった読み手が残ると、次の書き込みの確認が空振りする。
	for _, name := range []string{"read", "download", "list", "write", "upload"} {
		if err := mkfifo(filepath.Join(root, "tasks", "5", name)); err != nil {
			t.Skipf("named pipes unsupported on this platform: %v", err)
		}
	}
	s := &Server{m: &Manager{dir: root}}
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		{"read", s.wsRead, workspaceTestRequest("GET", "read", "tasks/5/read", nil)},
		{"download", s.wsDownload, workspaceTestRequest("GET", "download", "tasks/5/download", nil)},
		{"list", s.wsList, workspaceTestRequest("GET", "list", "tasks/5/list", nil)},
		{"write", s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"tasks/5/write","content":"x"}`))},
		{"upload", s.wsUpload, workspaceUploadNamed(t, "tasks/5", "upload", "x")},
	} {
		done := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			tc.handler(w, tc.request)
			done <- w.Code
		}()
		select {
		case code := <-done:
			if code < 400 {
				t.Errorf("%s on a named pipe: status %d, want an error", tc.name, code)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s stalled on a named pipe", tc.name)
		}
	}
}
