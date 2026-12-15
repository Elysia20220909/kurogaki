package server

import (
	"fmt"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"strings"
	"testing"
)

// TestSkillZipErrorsLocalized guards the F3b skill_zip.go bundle: every user-facing
// skill-upload error response (fsUploadSkill surfaces these via
// writeErr(400, err.Error()), see server_mgmt.go) must be Japanese, and no zip-method
// display name may stay Chinese. Reverting any of these literals to Chinese fails here.
func TestSkillZipErrorsLocalized(t *testing.T) {
	// Message constants rendered with sample arguments.
	assertJapaneseError(t, "errSkillZipParse",
		fmt.Errorf(errSkillZipParse, fmt.Errorf("boom")).Error())
	assertJapaneseError(t, "errSkillZipEncrypted",
		fmt.Sprintf(errSkillZipEncrypted, "demo/SKILL.md"))
	assertJapaneseError(t, "errSkillZipUnsupported",
		fmt.Sprintf(errSkillZipUnsupported, "LZMA", 14, "demo/SKILL.md"))

	// A non-zip upload must reach the user as a Japanese hint, not a raw stdlib error.
	if _, err := newSkillZipReader([]byte("this is not a zip archive")); err == nil {
		t.Fatal("zip 以外の入力はエラーを返すべきです")
	} else {
		assertJapaneseError(t, "newSkillZipReader", err.Error())
		if want := locale.T("圧縮ファイル"); !strings.Contains(err.Error(), want) {
			t.Fatalf("parse error = %q, want %q の案内", err.Error(), want)
		}
	}

	// No zip-method display name may carry a Chinese Han ideograph; the two
	// translated ones (AES, unknown fallback) must be Japanese.
	for m, name := range zipMethodNames {
		if r, ok := localetest.FirstLeak(name); ok {
			t.Fatalf("zipMethodNames[%d] = %q に簡体字が残っています(%q)", m, name, r)
		}
	}
	assertJapaneseError(t, "zipMethodName(AES)", zipMethodName(zipMethodAES))
	assertJapaneseError(t, "zipMethodName(unknown)", zipMethodName(0xffff))
}
