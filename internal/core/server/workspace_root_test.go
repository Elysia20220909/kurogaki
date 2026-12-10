package server

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func workspaceTestRequest(method, route, path string, body io.Reader) *http.Request {
	return httptest.NewRequest(method, "/api/workspace/"+route+"?path="+url.QueryEscape(path), body)
}

func workspaceTestUpload(t *testing.T, path string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	f, err := w.CreateFormFile("file", "sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, "uploaded"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r := workspaceTestRequest("POST", "upload", path, &body)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}

func TestWorkspaceRootRegularOperations(t *testing.T) {
	root := t.TempDir()
	s := &Server{m: &Manager{dir: root}}
	download := workspaceTestRequest("GET", "download", "folder/sample.txt", nil)
	download.Header.Set("Range", "bytes=0-2")
	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
		status  int
		content string
	}{
		{s.wsMkdir, workspaceTestRequest("POST", "mkdir", "", strings.NewReader(`{"path":"folder"}`)), 200, "folder"},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"folder/sample.txt","content":"example"}`)), 200, "folder/sample.txt"},
		{s.wsList, workspaceTestRequest("GET", "list", "folder", nil), 200, "sample.txt"},
		{s.wsRead, workspaceTestRequest("GET", "read", "folder/sample.txt", nil), 200, "example"},
		{s.wsDownload, download, 206, "exa"},
		{s.wsUpload, workspaceTestUpload(t, "folder"), 200, `"uploaded":1`},
		{s.wsRead, workspaceTestRequest("GET", "read", "folder/sample.txt", nil), 200, "uploaded"},
		{s.wsDelete, workspaceTestRequest("DELETE", "delete", "folder", nil), 200, `"ok":true`},
		{s.wsRead, workspaceTestRequest("GET", "read", "../sample.txt", nil), 400, ""},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.content) {
			t.Errorf("%s %s: status %d, body %s", tc.request.Method, tc.request.URL, w.Code, w.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "folder")); !os.IsNotExist(err) {
		t.Fatalf("deleted directory still present: %v", err)
	}
}

func TestWorkspaceRootRejectsOutsideDirectorySymlink(t *testing.T) {
	testWorkspaceOutsideDir(t, func(target, link string) {
		if err := os.Symlink(target, link); err != nil {
			if windowsSymlinkUnavailable(err) {
				t.Skipf("symlinks are unavailable: %v", err)
			}
			t.Fatal(err)
		}
	})
}

func testWorkspaceOutsideDir(t *testing.T, link func(target, name string)) {
	t.Helper()
	root, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "sample.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link(outside, filepath.Join(root, "out"))
	s := &Server{m: &Manager{dir: root}}
	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		{s.wsList, workspaceTestRequest("GET", "list", "out", nil)},
		{s.wsRead, workspaceTestRequest("GET", "read", "out/sample.txt", nil)},
		{s.wsDownload, workspaceTestRequest("GET", "download", "out/sample.txt", nil)},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"out/sample.txt","content":"overwrite"}`))},
		{s.wsMkdir, workspaceTestRequest("POST", "mkdir", "", strings.NewReader(`{"path":"out/created"}`))},
		{s.wsUpload, workspaceTestUpload(t, "out")},
		{s.wsDelete, workspaceTestRequest("DELETE", "delete", "out/sample.txt", nil)},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code < 400 || strings.Contains(w.Body.String(), "original") {
			t.Errorf("outside access via %s %s: status %d", tc.request.Method, tc.request.URL, w.Code)
		}
	}
	t.Run("directory replaced during upload", func(t *testing.T) {
		dir := filepath.Join(root, "swap")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		r := workspaceTestUpload(t, "swap")
		r.Body = &workspaceSwapBody{ReadCloser: r.Body, swap: func() {
			if err := os.Rename(dir, filepath.Join(root, "moved")); err != nil {
				t.Fatal(err)
			}
			link(outside, dir)
		}}
		w := httptest.NewRecorder()
		s.wsUpload(w, r)
		if w.Code < 400 {
			t.Fatalf("upload through replaced directory: status %d", w.Code)
		}
	})
	if data, err := os.ReadFile(target); err != nil || string(data) != "original" {
		t.Fatalf("outside file changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "created")); !os.IsNotExist(err) {
		t.Fatalf("outside directory was created: %v", err)
	}
}

type workspaceSwapBody struct {
	io.ReadCloser
	swap func()
}

func (b *workspaceSwapBody) Read(p []byte) (int, error) {
	if b.swap != nil {
		b.swap()
		b.swap = nil
	}
	return b.ReadCloser.Read(p)
}

func TestWorkspaceRootRejectsOutsideFileSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "sample.txt")); err != nil {
		if windowsSymlinkUnavailable(err) {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: root}}
	for _, tc := range []struct {
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		{s.wsRead, workspaceTestRequest("GET", "read", "sample.txt", nil)},
		{s.wsDownload, workspaceTestRequest("GET", "download", "sample.txt", nil)},
		{s.wsWrite, workspaceTestRequest("POST", "write", "", strings.NewReader(`{"path":"sample.txt","content":"overwrite"}`))},
		{s.wsUpload, workspaceTestUpload(t, "")},
	} {
		w := httptest.NewRecorder()
		tc.handler(w, tc.request)
		if w.Code < 400 || strings.Contains(w.Body.String(), "original") {
			t.Errorf("outside access via %s %s: status %d", tc.request.Method, tc.request.URL, w.Code)
		}
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "original" {
		t.Fatalf("outside file changed: %v", err)
	}
}

func windowsSymlinkUnavailable(err error) bool {
	// ERROR_PRIVILEGE_NOT_HELD does not match os.ErrPermission on Windows.
	return runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314))
}
