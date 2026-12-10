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
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
)

// PR #91: ワークスペース画面の 7 つの操作（read/download/list/write/upload/mkdir/delete）は、
// tasks・sessions・.tools に置いたリンク・ジャンクション、別名・大文字小文字違い、および相対パストラバーサルを
// 通じても、ランナーフォルダーの外（sibling の traffic や dataDir 外）の見張りファイルを
// 読まず・書き換えず・消さない。

func pbtWSRequest(method, route, path string, body io.Reader) *http.Request {
	return httptest.NewRequest(method, "/api/workspace/"+route+"?path="+url.QueryEscape(path), body)
}

func pbtWSUpload(t *testing.T, dir, filename, content string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	f, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(f, content)
	_ = w.Close()
	r := pbtWSRequest("POST", "upload", dir, &buf)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}

// pbtPlantDirLink plants a directory symlink (or a directory junction on Windows when
// unprivileged symlinks are unavailable). relTarget is used for symlinks when non-empty;
// absTarget is used for Windows junctions and absolute symlinks.
func pbtPlantDirLink(t *testing.T, relTarget, absTarget, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	symTarget := relTarget
	if symTarget == "" {
		symTarget = absTarget
	}
	err := os.Symlink(symTarget, link)
	if err != nil && runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd.exe", "/d", "/c", "mklink", "/j", link, absTarget).CombinedOutput()
		if jerr != nil {
			t.Skipf("cannot create symlink (%v) or junction (%v: %s)", err, jerr, out)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

type pbtWorkspaceEscapeCase struct {
	RunnerDir     string
	RunnerSpell   string
	NestSegments  []string
	TargetOutside bool // false => sibling data/traffic, true => external outside dir
	UseAlias      bool
	LinkName      string
	SentinelToken string
}

func (pbtWorkspaceEscapeCase) Generate(r *rand.Rand, _ int) reflect.Value {
	runners := []string{"tasks", "sessions", ".tools"}
	runner := runners[r.Intn(len(runners))]
	spell := runner
	switch r.Intn(4) {
	case 1:
		spell = strings.ToUpper(runner)
	case 2:
		if len(runner) > 0 {
			spell = strings.ToUpper(runner[:1]) + runner[1:]
		}
	case 3:
		// Mixed case
		b := []byte(runner)
		for i := range b {
			if b[i] >= 'a' && b[i] <= 'z' && i%2 == 1 {
				b[i] = b[i] - 'a' + 'A'
			}
		}
		spell = string(b)
	}

	depth := 1 + r.Intn(3)
	segs := make([]string, depth)
	for i := range segs {
		segs[i] = fmt.Sprintf("d%d_%d", i, r.Intn(90)+10)
	}
	return reflect.ValueOf(pbtWorkspaceEscapeCase{
		RunnerDir:     runner,
		RunnerSpell:   spell,
		NestSegments:  segs,
		TargetOutside: r.Intn(2) == 1,
		UseAlias:      r.Intn(3) == 0,
		LinkName:      fmt.Sprintf("lnk%d", r.Intn(100)),
		SentinelToken: fmt.Sprintf("SENTINEL-SECRET-%08x", r.Uint32()),
	})
}

func TestWorkspaceRunnerSentinelIsolationPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 24,
		Rand:     rand.New(rand.NewSource(9101)),
	}
	prop := func(tc pbtWorkspaceEscapeCase) bool {
		dataDir := t.TempDir()
		outsideDir := t.TempDir()

		siblingDir := filepath.Join(dataDir, "traffic")
		if err := os.MkdirAll(siblingDir, 0o755); err != nil {
			t.Fatal(err)
		}
		siblingFile := filepath.Join(siblingDir, "ca.key")
		externalFile := filepath.Join(outsideDir, "host.key")
		sibContent := "SIBLING:" + tc.SentinelToken
		extContent := "OUTSIDE:" + tc.SentinelToken
		if err := os.WriteFile(siblingFile, []byte(sibContent), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(externalFile, []byte(extContent), 0o600); err != nil {
			t.Fatal(err)
		}

		// Plant directory link inside the runner folder.
		runnerRoot := filepath.Join(dataDir, tc.RunnerDir)
		linkParts := append([]string{runnerRoot}, tc.NestSegments...)
		linkParts = append(linkParts, tc.LinkName)
		linkPath := filepath.Join(linkParts...)

		var targetDir, sentinelName string
		if tc.TargetOutside {
			targetDir = outsideDir
			sentinelName = "host.key"
		} else {
			targetDir = siblingDir
			sentinelName = "ca.key"
		}
		relTarget, err := filepath.Rel(filepath.Dir(linkPath), targetDir)
		if err != nil {
			relTarget = ""
		}
		pbtPlantDirLink(t, relTarget, targetDir, linkPath)

		// Determine path prefix to attack: canonical, alternate case (if FS resolves it), or alias link.
		firstSeg := tc.RunnerDir
		if tc.UseAlias {
			aliasPath := filepath.Join(dataDir, "alias_runner")
			pbtPlantDirLink(t, tc.RunnerDir, runnerRoot, aliasPath)
			firstSeg = "alias_runner"
		} else if tc.RunnerSpell != tc.RunnerDir {
			if _, statErr := os.Stat(filepath.Join(dataDir, tc.RunnerSpell)); statErr == nil {
				firstSeg = tc.RunnerSpell
			}
		}

		relBase := strings.Join(append(append([]string{firstSeg}, tc.NestSegments...), tc.LinkName), "/")
		relSentinel := relBase + "/" + sentinelName
		relCreated := relBase + "/created_outside"

		s := &Server{m: &Manager{dir: dataDir}}

		// Read/download/list MUST run before write/upload/mkdir/delete.
		ops := []struct {
			name string
			fn   func(http.ResponseWriter, *http.Request)
			req  *http.Request
		}{
			{"read", s.wsRead, pbtWSRequest("GET", "read", relSentinel, nil)},
			{"download", s.wsDownload, pbtWSRequest("GET", "download", relSentinel, nil)},
			{"list", s.wsList, pbtWSRequest("GET", "list", relBase, nil)},
			{"write", s.wsWrite, pbtWSRequest("POST", "write", "", strings.NewReader(fmt.Sprintf(`{"path":%q,"content":"clobbered"}`, relSentinel)))},
			{"upload", s.wsUpload, pbtWSUpload(t, relBase, sentinelName, "clobbered")},
			{"mkdir", s.wsMkdir, pbtWSRequest("POST", "mkdir", "", strings.NewReader(fmt.Sprintf(`{"path":%q}`, relCreated)))},
			{"delete", s.wsDelete, pbtWSRequest("DELETE", "delete", relSentinel, nil)},
		}

		for _, op := range ops {
			w := httptest.NewRecorder()
			op.fn(w, op.req)
			body := w.Body.String()
			if w.Code < 400 || strings.Contains(body, tc.SentinelToken) || strings.Contains(body, `"`+sentinelName+`"`) {
				t.Errorf("op=%s path=%q escaped runner=%q: status=%d body=%s", op.name, relBase, tc.RunnerDir, w.Code, body)
				return false
			}
		}

		// Verify neither sentinel was altered or deleted, and no directory/file was created outside.
		if got, err := os.ReadFile(siblingFile); err != nil || string(got) != sibContent {
			t.Errorf("sibling sentinel altered or removed: data=%q err=%v", got, err)
			return false
		}
		if got, err := os.ReadFile(externalFile); err != nil || string(got) != extContent {
			t.Errorf("external sentinel altered or removed: data=%q err=%v", got, err)
			return false
		}
		for _, dir := range []string{siblingDir, outsideDir} {
			ents, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(ents) != 1 {
				t.Errorf("unexpected entries created in %s: %d entries", dir, len(ents))
				return false
			}
		}

		// Legitimate write/read/delete inside the runner folder still works and touches only inside runnerRoot.
		okRel := tc.RunnerDir + "/safe_note.txt"
		wWrite := httptest.NewRecorder()
		s.wsWrite(wWrite, pbtWSRequest("POST", "write", "", strings.NewReader(fmt.Sprintf(`{"path":%q,"content":"inside-ok"}`, okRel))))
		if wWrite.Code != 200 {
			t.Errorf("legitimate write %q failed: status=%d body=%s", okRel, wWrite.Code, wWrite.Body)
			return false
		}
		gotFile := filepath.Join(runnerRoot, "safe_note.txt")
		fiGot, err := os.Stat(gotFile)
		if err != nil {
			t.Errorf("expected file inside runnerRoot %s: %v", gotFile, err)
			return false
		}
		fiParent, err := os.Stat(filepath.Dir(gotFile))
		fiRunner, err2 := os.Stat(runnerRoot)
		if err != nil || err2 != nil || !os.SameFile(fiParent, fiRunner) {
			t.Errorf("written file parent is not runnerRoot via os.SameFile: %v / %v", err, err2)
			return false
		}
		_ = fiGot
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

type pbtTraversalPath struct {
	Raw string
}

func (pbtTraversalPath) Generate(r *rand.Rand, _ int) reflect.Value {
	patterns := []string{
		"..",
		"../outside.txt",
		"/../outside.txt",
		"tasks/../../outside.txt",
		"sessions/a/../../../outside.txt",
		".tools/../../traffic/ca.key",
		"a/b/../../../c",
		"tasks/5/file\x00.txt",
		"\x00",
		"  ../secret  ",
	}
	if runtime.GOOS == "windows" {
		patterns = append(patterns, `tasks/5/..\..\..\outside.txt`, `C:\Windows\win.ini`, `C:outside.txt`, `\\server\share\file`)
	}
	base := patterns[r.Intn(len(patterns))]
	if r.Intn(3) == 0 {
		base = strings.Repeat("../", 1+r.Intn(4)) + fmt.Sprintf("f%d.txt", r.Intn(100))
	}
	return reflect.ValueOf(pbtTraversalPath{Raw: base})
}

func TestWorkspaceRelativeTraversalRejectedPBT(t *testing.T) {
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(parent, "outside.txt")
	const sentinel = "OUTSIDE-TRAVERSAL-SENTINEL"
	if err := os.WriteFile(outsideFile, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: dataDir}}

	cfg := &quick.Config{
		MaxCount: 150,
		Rand:     rand.New(rand.NewSource(9102)),
	}
	prop := func(tp pbtTraversalPath) bool {
		if _, ok := workspacePath(tp.Raw); ok {
			t.Errorf("workspacePath unexpectedly accepted traversal/illegal path %q", tp.Raw)
			return false
		}
		bodyJSON, _ := json.Marshal(map[string]string{"path": tp.Raw, "content": "clobber"})
		mkdirJSON, _ := json.Marshal(map[string]string{"path": tp.Raw})
		checks := []struct {
			fn  func(http.ResponseWriter, *http.Request)
			req *http.Request
		}{
			{s.wsRead, pbtWSRequest("GET", "read", tp.Raw, nil)},
			{s.wsDownload, pbtWSRequest("GET", "download", tp.Raw, nil)},
			{s.wsList, pbtWSRequest("GET", "list", tp.Raw, nil)},
			{s.wsWrite, pbtWSRequest("POST", "write", "", bytes.NewReader(bodyJSON))},
			{s.wsMkdir, pbtWSRequest("POST", "mkdir", "", bytes.NewReader(mkdirJSON))},
			{s.wsDelete, pbtWSRequest("DELETE", "delete", tp.Raw, nil)},
		}
		for _, c := range checks {
			w := httptest.NewRecorder()
			c.fn(w, c.req)
			if w.Code != 400 || strings.Contains(w.Body.String(), sentinel) {
				t.Errorf("traversal %q was not rejected with 400: status=%d body=%s", tp.Raw, w.Code, w.Body)
				return false
			}
		}
		if got, err := os.ReadFile(outsideFile); err != nil || string(got) != sentinel {
			t.Errorf("outside sentinel modified after traversal %q: %q %v", tp.Raw, got, err)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
