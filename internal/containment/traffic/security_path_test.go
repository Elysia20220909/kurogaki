package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeRejectsDotTraversalComponents(t *testing.T) {
	for _, raw := range []string{".", "..", "../etc", `..\win`, "foo..bar", "..."} {
		got := sanitize(raw)
		if got == "." || got == ".." || strings.Contains(got, "..") || strings.ContainsAny(got, `/\`) {
			t.Fatalf("sanitize(%q) = %q, must not be '.' or contain '..' or separators", raw, got)
		}
	}
}

func TestStageTreesRejectsPathsOutsideStore(t *testing.T) {
	tr, dir := openTraffic(t)
	outside := filepath.Join(filepath.Dir(dir), "sibling-keep-"+filepath.Base(dir))
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outside) })

	if _, _, err := tr.stageTrees([]string{outside}); err == nil {
		t.Fatalf("stageTrees(%q) succeeded; expected error refusing path outside traffic dir", outside)
	}
	if _, _, err := tr.stageTrees([]string{dir}); err == nil {
		t.Fatalf("stageTrees(%q) succeeded on store root itself; expected rejection", dir)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("sibling directory outside traffic dir was altered: %v", err)
	}
}
