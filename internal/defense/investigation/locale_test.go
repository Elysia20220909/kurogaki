package investigation

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// LIMINWALL_LOCALE=ja: validation text and the static plan switch language, and the
// vulnerability-class keyword match also recognises Japanese finding text.
func TestJapaneseLocale(t *testing.T) {
	defer locale.SetForTest(locale.JA)()
	err := ValidateScope(Scope{Target: "example.com/path"}, time.Now())
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "対象") {
		t.Fatalf("ja validation message expected, got %v", err)
	}
	plan := BuildPlan(FindingContext{Name: "サーバーサイドリクエストフォージェリ"})
	if plan.Family != "ssrf" {
		t.Fatalf("Japanese SSRF wording should select the ssrf family, got %q", plan.Family)
	}
	if strings.ContainsAny(plan.Summary, "가나다라마바사아자차카타파하") {
		t.Fatalf("ja plan summary must not contain Korean: %q", plan.Summary)
	}
}
