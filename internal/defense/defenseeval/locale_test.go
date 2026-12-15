package defenseeval

import (
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// LIMINWALL_LOCALE=ja では検証エラーの文言が日本語になり、ErrInvalid の判別は維持される。
func TestInvalidMessagesJapanese(t *testing.T) {
	defer locale.SetForTest(locale.JA)()
	_, err := Evaluate(`{"version":2}`, "[]", "[]")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
	if !strings.Contains(err.Error(), "ルール") {
		t.Fatalf("ja message expected, got %q", err.Error())
	}
	_, err = Evaluate(actionRule, "{not json", "[]")
	// ErrInvalid 自体の文言はプロセス起動時に一度だけ決まるので（LIMINWALL_LOCALE）、
	// ここでは呼び出しごとに選ばれる詳細文言だけを確認する。
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "ログ") {
		t.Fatalf("ja parse detail expected, got %v", err)
	}
}
