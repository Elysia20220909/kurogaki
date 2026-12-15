package securitysource

import (
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// LIMINWALL_LOCALE=ja: validation text is Japanese and still wraps ErrInvalid.
func TestFileConfigValidationJapanese(t *testing.T) {
	defer locale.SetForTest(locale.JA)()
	_, err := ValidateFileConfig(FileConfig{})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
	if strings.ContainsAny(err.Error()[len(ErrInvalid.Error()):], "가나다라마바사아자차카타파하") {
		t.Fatalf("ja validation detail must not contain Korean: %v", err)
	}
}
