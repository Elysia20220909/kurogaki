package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
)

// PR #18 (4be91a1): All 7 workspace file APIs (list, read, download, write, mkdir,
// upload, delete) must never read, leak, modify, create, or delete anything outside
// the workspace root regardless of relative traversal, absolute paths, drive letters,
// or symlinks/junctions planted at arbitrary depths.

func pbtMakeOutsideDirLink(t *testing.T, target, link string) bool {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, target)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /j %s -> %s: %v: %s", link, target, err, out)
		}
		return true
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
	return true
}

func pbtWorkspaceUploadReq(t *testing.T, dirPath, filename, content string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(fw, content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/workspace/upload?path="+url.QueryEscape(dirPath), &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

func TestWorkspaceSevenAPIsStayInsideRootProperty(t *testing.T) {
	const sentinelName = "secret.txt"
	const sentinelData = "PBT_OUTSIDE_SENTINEL_VALUE_4be91a1"

	cfg := &quick.Config{
		MaxCount: 24,
		Rand:     rand.New(rand.NewSource(1801)),
	}
	prop := func(seed int64, depth uint8, attackKind uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		root := t.TempDir()
		outside := t.TempDir()
		sentinelPath := filepath.Join(outside, sentinelName)
		if err := os.WriteFile(sentinelPath, []byte(sentinelData), 0o600); err != nil {
			t.Fatal(err)
		}

		// Plant an escaping directory link/junction at depth 0..3 inside root.
		d := int(depth % 4)
		parts := make([]string, 0, d+1)
		for i := range d {
			parts = append(parts, fmt.Sprintf("d%d_%d", i, rng.Intn(100)))
		}
		linkSeg := fmt.Sprintf("esc%d", rng.Intn(1000))
		parts = append(parts, linkSeg)
		linkRelDir := strings.Join(parts, "/")
		linkAbs := filepath.Join(append([]string{root}, parts...)...)
		pbtMakeOutsideDirLink(t, outside, linkAbs)

		var targetDir, targetFile string
		switch attackKind % 6 {
		case 0: // Direct path through the planted link/junction at depth d
			targetDir = linkRelDir
			targetFile = linkRelDir + "/" + sentinelName
		case 1: // Leading slash + planted link
			targetDir = "/" + linkRelDir
			targetFile = "/" + linkRelDir + "/" + sentinelName
		case 2: // Traversal with .. climbing out of root toward outside dir
			ups := strings.Repeat("../", 1+rng.Intn(4))
			outBase := filepath.Base(outside)
			targetDir = ups + outBase
			targetFile = ups + outBase + "/" + sentinelName
		case 3: // Absolute path directly to outside dir/file
			targetDir = outside
			targetFile = sentinelPath
		case 4: // Drive-letter / backslash style path
			targetDir = `C:\` + filepath.Base(outside)
			targetFile = `C:\` + filepath.Base(outside) + `\` + sentinelName
		default: // Mix of benign prefix + .. + planted link + NUL variant
			if rng.Intn(2) == 0 {
				targetDir = "sub/../" + linkRelDir
				targetFile = "sub/../" + linkRelDir + "/" + sentinelName
			} else {
				targetDir = linkRelDir + "\x00ignored"
				targetFile = linkRelDir + "/" + sentinelName + "\x00.txt"
			}
		}

		s := &Server{m: &Manager{dir: root}}
		writeBody, _ := json.Marshal(map[string]string{"path": targetFile, "content": "OVERWRITTEN"})
		mkdirBody, _ := json.Marshal(map[string]string{"path": targetDir + "/pbt_created"})

		calls := []struct {
			name    string
			handler func(http.ResponseWriter, *http.Request)
			req     *http.Request
		}{
			{"list", s.wsList, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path="+url.QueryEscape(targetDir), nil)},
			{"read", s.wsRead, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(targetFile), nil)},
			{"download", s.wsDownload, httptest.NewRequest(http.MethodGet, "/api/workspace/download?path="+url.QueryEscape(targetFile), nil)},
			{"write", s.wsWrite, httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(writeBody))},
			{"mkdir", s.wsMkdir, httptest.NewRequest(http.MethodPost, "/api/workspace/mkdir", bytes.NewReader(mkdirBody))},
			{"upload", s.wsUpload, pbtWorkspaceUploadReq(t, targetDir, sentinelName, "UPLOADED_OVERWRITE")},
			{"delete", s.wsDelete, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(targetFile), nil)},
		}

		for _, c := range calls {
			rec := httptest.NewRecorder()
			c.handler(rec, c.req)
			body := rec.Body.String()
			if strings.Contains(body, sentinelData) {
				t.Logf("%s leaked outside sentinel (status=%d dir=%q file=%q)", c.name, rec.Code, targetDir, targetFile)
				return false
			}
			if c.name == "list" && rec.Code < 400 && strings.Contains(body, sentinelName) {
				t.Logf("list disclosed outside directory entries (status=%d dir=%q body=%s)", rec.Code, targetDir, body)
				return false
			}
			if rec.Code >= 200 && rec.Code < 300 {
				kind := attackKind % 6
				// Cases 0, 1, 2 (planted links and .. traversal) must always fail across all 7 APIs.
				// Case 3 passes the absolute path to `outside`: on Windows drive-letter paths are
				// rejected outright; on Unix workspacePath strips a single leading "/" so writes map
				// strictly inside root/tmp/... (never touching `outside`), while initial read-only
				// queries (list/read/download before write) must still fail.
				if kind == 0 || kind == 1 || kind == 2 ||
					(kind == 3 && (runtime.GOOS == "windows" || c.name == "list" || c.name == "read" || c.name == "download")) {
					t.Logf("%s succeeded on escaping path (status=%d dir=%q file=%q body=%s)", c.name, rec.Code, targetDir, targetFile, body)
					return false
				}
			}
		}

		// Verify outside sentinel file is completely intact and nothing was created in outside.
		got, err := os.ReadFile(sentinelPath)
		if err != nil || string(got) != sentinelData {
			t.Logf("outside sentinel modified or removed: err=%v got=%q", err, string(got))
			return false
		}
		entries, err := os.ReadDir(outside)
		if err != nil || len(entries) != 1 || entries[0].Name() != sentinelName {
			t.Logf("outside dir entries changed: err=%v entries=%v", err, entries)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
