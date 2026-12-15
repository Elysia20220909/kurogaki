package report

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// Regression (#254): FindingFilename must truncate on UTF-8 rune boundaries,
// always emit valid UTF-8, and preserve the trailing #ID suffix.
func TestFindingFilenameUTF8TruncationAndIDSuffix(t *testing.T) {
	longJP := strings.Repeat("日本語脆弱性タイトル", 20) // 180 runes, 540 bytes
	f1 := &db.DBFinding{ID: 42, Severity: "critical", Name: longJP}
	f2 := &db.DBFinding{ID: 43, Severity: "critical", Name: longJP}

	name1 := FindingFilename(f1)
	name2 := FindingFilename(f2)

	for _, tc := range []struct {
		name   string
		suffix string
	}{
		{name1, "_#42.md"},
		{name2, "_#43.md"},
	} {
		if !utf8.ValidString(tc.name) {
			t.Fatalf("filename is invalid UTF-8: %q", tc.name)
		}
		if !strings.HasSuffix(tc.name, tc.suffix) {
			t.Fatalf("filename %q lost ID suffix %q", tc.name, tc.suffix)
		}
		stem := strings.TrimSuffix(tc.name, ".md")
		if len(stem) > 120 {
			t.Fatalf("filename stem %q exceeds 120 bytes (%d)", stem, len(stem))
		}
		if strings.ContainsAny(tc.name, `/\`) {
			t.Fatalf("filename contains path separator: %q", tc.name)
		}
	}
	if name1 == name2 {
		t.Fatalf("distinct findings collided on filename: %q", name1)
	}

	// 4-byte UTF-8 runes (supplementary characters) must also truncate cleanly.
	f4 := &db.DBFinding{ID: 99, Severity: "high", Name: strings.Repeat("𠮷", 50)}
	name4 := FindingFilename(f4)
	if !utf8.ValidString(name4) || !strings.HasSuffix(name4, "_#99.md") {
		t.Fatalf("4-byte UTF-8 filename broken: %q", name4)
	}
	if len(strings.TrimSuffix(name4, ".md")) > 120 {
		t.Fatalf("4-byte UTF-8 stem too long: %d", len(strings.TrimSuffix(name4, ".md")))
	}

	// Path traversal / punctuation-only titles still yield a safe fallback with #ID.
	fBad := &db.DBFinding{ID: 7, Severity: "...", Name: "../../.."}
	nameBad := FindingFilename(fBad)
	if !utf8.ValidString(nameBad) || !strings.HasSuffix(nameBad, "_#7.md") || strings.ContainsAny(nameBad, `/\`) {
		t.Fatalf("unsafe filename for traversal title: %q", nameBad)
	}
}
