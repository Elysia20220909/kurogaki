package winsensor

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/defense/investigation"
)

const importPath = "github.com/Elysia20220909/liminwall/internal/defense/winsensor"

// The converter is a bytes-to-bytes transformation (RFC 0012). Anything that could
// reach the network, start a process, open a file, or call the OS is off the list,
// so adding such an import fails here before it reaches review.
func TestWinsensorHasNoNetworkExecOrSyscallImports(t *testing.T) {
	allowed := map[string]bool{
		"bytes": true, "encoding/binary": true, "encoding/json": true, "encoding/xml": true,
		"errors": true, "fmt": true, "io": true, "regexp": true, "sort": true, "strconv": true,
		"strings": true, "time": true, "unicode/utf16": true, "unicode/utf8": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !allowed[path] {
				t.Errorf("%s imports %q, which is not on the converter's allowlist", name, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no source files were checked")
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// Only the local CLI may reach the converter. The agent tools, MCP, and the HTTP
// server must not import it: the sensor has no remote entry and no AI caller
// (RFC 0012 "やらないこと", RFC 0009 "AI と強制執行層の完全分離").
func TestSensorNotExposedToAgentToolsOrServer(t *testing.T) {
	root := repoRoot(t)
	allowedDirs := map[string]bool{
		filepath.Join(root, "cmd", "liminwall"):                 true,
		filepath.Join(root, "internal", "defense", "winsensor"): true,
	}
	scanned := 0
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			scanned++
			for _, imp := range f.Imports {
				if p, _ := strconv.Unquote(imp.Path.Value); p == importPath && !allowedDirs[filepath.Dir(path)] {
					rel, _ := filepath.Rel(root, path)
					t.Errorf("%s imports the sensor converter; only cmd/liminwall may", rel)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 100 {
		t.Fatalf("only %d files scanned; the walk did not cover the repository", scanned)
	}
}

// The converter's limits are copies, because importing the upload parser would
// pull net/url into a package that must stay free of it. This keeps the copies honest.
func TestLimitsMatchInvestigationLimits(t *testing.T) {
	if MaxOutputBytes != investigation.MaxUploadBytes || MaxEvents != investigation.MaxEvents || MaxRecordBytes != investigation.MaxRecordBytes {
		t.Fatalf("limits drifted: output=%d/%d events=%d/%d record=%d/%d",
			MaxOutputBytes, investigation.MaxUploadBytes, MaxEvents, investigation.MaxEvents, MaxRecordBytes, investigation.MaxRecordBytes)
	}
	if MaxEvents > investigation.MaxRows {
		t.Fatalf("MaxEvents %d exceeds the upload row limit %d", MaxEvents, investigation.MaxRows)
	}
}

// The output goes to the existing independent-case upload unchanged. If either
// side renames a field or tightens a format, this fails.
func TestOutputAcceptedByInvestigationParseFiles(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary, mask: "0x10000", image: `C:\Users\alice\AppData\Local\Temp\a.exe`}
	res := convert(t, export(prev, hit, now), mark(prev))

	scope := investigation.Scope{Target: testTarget, Start: base.Add(-1e9), End: at(61)}
	got, err := investigation.ParseFiles(
		[]investigation.InputFile{{Name: "canary.jsonl", Content: string(res.JSONL)}},
		scope, investigation.DefaultMapping(), true, false, nil)
	if err != nil {
		t.Fatalf("ParseFiles rejected the converter's output: %v", err)
	}
	if got.Stats.Selected != 3 || got.Stats.InvalidEvents != 0 || got.Stats.OutsideWindow != 0 || got.Stats.UnrelatedTarget != 0 || !got.Complete {
		t.Fatalf("stats = %+v complete=%v warnings=%v", got.Stats, got.Complete, got.Warnings)
	}
	e := got.Events[1]
	if e.ID != "win-security-4" || e.Action != "delete" || e.EventKind != "audit" || e.Target != testTarget || !e.Timestamp.Equal(at(10)) {
		t.Fatalf("mapped event = %+v", e)
	}
	if e.Path != "" || e.User != "" || e.SourceIP != "" || e.Session != "" {
		t.Fatalf("a sensor field collided with a web-request field: %+v", e)
	}
	if !strings.Contains(e.Raw, `"canary":"docs-passwords"`) || !strings.Contains(e.Raw, `"process_image":"%USERPROFILE%`) {
		t.Fatalf("endpoint fields were not kept in the stored row: %s", e.Raw)
	}
}
