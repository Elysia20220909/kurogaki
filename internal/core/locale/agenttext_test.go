package locale

import (
	"errors"
	"fmt"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

func hasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

func assertDisplayJapanese(t *testing.T, label, s string) {
	t.Helper()
	localetest.Assert(t, label, s)
	if !hasKana(s) {
		t.Errorf("%s: かながありません: %q", label, s)
	}
}

// エージェントが読む Error() は、渡した原文と 1 バイトも違わない。
func TestAgentErrorKeepsAgentTextByteIdentical(t *testing.T) {
	err := AgentError("value 不能为空", "値は必須です")
	if got := err.Error(); got != "value 不能为空" {
		t.Fatalf("Error() = %q, want the agent text unchanged", got)
	}
	errf := AgentErrorf("字段 %s 需要整数值: %s", "フィールド %s には整数を指定してください: %s", "port", "x")
	if got, want := errf.Error(), fmt.Sprintf("字段 %s 需要整数值: %s", "port", "x"); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

// 画面には日本語が出る。
func TestDisplayReturnsJapaneseForAgentError(t *testing.T) {
	err := AgentError("value 不能为空", "値は必須です")
	if got := Display(err); got != "値は必須です" {
		t.Fatalf("Display = %q, want the Japanese display text", got)
	}
	errf := AgentErrorf("字段 %s 需要整数值: %s", "フィールド %s には整数を指定してください: %s", "port", "x")
	if got := Display(errf); got != "フィールド port には整数を指定してください: x" {
		t.Fatalf("Display = %q", got)
	}
}

// 外側で fmt.Errorf("...: %w") に包まれても、包まれた部分だけを日本語に置き換える。
// 外側の文言（訳していない部分）はそのまま残る。
func TestDisplayReplacesWrappedAgentText(t *testing.T) {
	inner := AgentError("漏洞不存在", "脆弱性が見つかりません")
	wrapped := fmt.Errorf("%w：finding_id=7", inner)
	if got, want := wrapped.Error(), "漏洞不存在：finding_id=7"; got != want {
		t.Fatalf("Error() = %q, want %q (agent bytes must not change)", got, want)
	}
	if got, want := Display(wrapped), "脆弱性が見つかりません：finding_id=7"; got != want {
		t.Fatalf("Display = %q, want %q", got, want)
	}
}

// AgentErrorf の %w は、エージェント側では fmt.Errorf と同じ鎖を作り、表示側では包んだエラーの
// 表示文言を使う。errors.Is による判定は変わらない。
func TestAgentErrorfWrapsForBothSides(t *testing.T) {
	sentinel := AgentError("意图冲突", "意図が衝突しました")
	err := AgentErrorf("%w: 意图 %d", "%w: 意図 %d", sentinel, 3)
	if !errors.Is(err, sentinel) {
		t.Fatal("errors.Is(err, sentinel) = false")
	}
	if got, want := err.Error(), "意图冲突: 意图 3"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if got, want := Display(err), "意図が衝突しました: 意図 3"; got != want {
		t.Fatalf("Display = %q, want %q", got, want)
	}
}

// センチネルとして使ったときも、同じ値どうしは errors.Is で一致する。
func TestAgentErrorSentinelIdentity(t *testing.T) {
	a := AgentError("流量证据不存在", "トラフィックの証跡が見つかりません")
	b := AgentError("流量证据不存在", "トラフィックの証跡が見つかりません")
	if !errors.Is(fmt.Errorf("x: %w", a), a) {
		t.Fatal("wrapped sentinel is not errors.Is itself")
	}
	if errors.Is(a, b) {
		t.Fatal("two distinct sentinels must not match each other")
	}
}

// 表示文言を持たないエラーは、Error() がそのまま出る（従来の writeErr(err.Error()) と同じ）。
func TestDisplayLeavesPlainErrorsUnchanged(t *testing.T) {
	if got := Display(nil); got != "" {
		t.Fatalf("Display(nil) = %q", got)
	}
	plain := errors.New("database unavailable")
	if got := Display(plain); got != "database unavailable" {
		t.Fatalf("Display(plain) = %q", got)
	}
}

// 表示文言が日本語として成り立っていることを、共通の判定で確かめる。
func TestDisplayTextPassesJapaneseCheck(t *testing.T) {
	assertDisplayJapanese(t, "AgentError", Display(AgentError("text 不能为空", "テキストは必須です")))
}
