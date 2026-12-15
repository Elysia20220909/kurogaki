package sidequestion

import (
	"errors"
	"fmt"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"testing"
	"unicode"
)

// assertJapanese fails if msg is empty or is not Japanese by the shared localetest
// rule: Japanese script present, no Hangul, no simplified-Chinese-only character
// (= leftover untranslated Chinese). ASCII field names and the "1–4000"-style
// ranges are fine.
func assertJapanese(t *testing.T, label, msg string) {
	t.Helper()
	if msg == "" {
		t.Fatalf("%s: 空のメッセージ", label)
	}
	localetest.Fatal(t, label, msg)
}

// TestSideQuestionOutputsLocalized guards F21: every user-facing side-question
// (ちょっと質問) error and answer-text literal produced by this package must be Japanese.
// These surface through /api/.../side-questions into the chat ちょっと質問 panel, so a
// revert to Chinese here is a user-visible regression and must fail the build.
func TestSideQuestionOutputsLocalized(t *testing.T) {
	assertJapanese(t, "ErrContextBudget", ErrContextBudget.Error())
	assertJapanese(t, "errSideModelInterrupted", errSideModelInterrupted.Error())
	assertJapanese(t, "errSideNoAnswer", errSideNoAnswer.Error())
	assertJapanese(t, "msgSideToolUnavailable", msgSideToolUnavailable)
	assertJapanese(t, "errSideSummaryCallCap", errSideSummaryCallCap.Error())
	assertJapanese(t, "sideSummaryFailedPrefix", sideSummaryFailedPrefix)
	assertJapanese(t, "errSideSummaryIncomplete", errSideSummaryIncomplete.Error())
	assertJapanese(t, "errSideSummaryOverBudget", errSideSummaryOverBudget.Error())
	assertJapanese(t, "errSideHistoryCursor", errSideHistoryCursor.Error())
	assertJapanese(t, "errSideCompactionStalled", errSideCompactionStalled.Error())
}

// TestSideQuestionBudgetSentinelPreserved: localizing the message must not break
// callers that branch on the ErrContextBudget sentinel with errors.Is (see
// context_test.go, which relies on it after the recovery path gives up).
func TestSideQuestionBudgetSentinelPreserved(t *testing.T) {
	if !errors.Is(fmt.Errorf("prepare: %w", ErrContextBudget), ErrContextBudget) {
		t.Fatal("ErrContextBudget センチネルの識別(errors.Is)が壊れています")
	}
}

// TestSideQuestionBrainPreserved: the agent-brain prompts (the answering
// instruction and the summary instruction) must stay in their benchmarked
// Chinese. BRIEF の現地化方針は、頭脳の本文は翻訳せず出力言語だけを日本語に
// 強制するというものなので、この二つのプロンプトが日本語に変わるとベンチマークの挙動がドリフトする。
func TestSideQuestionBrainPreserved(t *testing.T) {
	for _, c := range []struct{ label, text string }{
		{"instruction", instruction},
		{"summaryInstruction", summaryInstruction},
	} {
		han := false
		for _, r := range c.text {
			if unicode.Is(unicode.Han, r) {
				han = true
				break
			}
		}
		if !han {
			t.Errorf("%s: 頭脳プロンプトが中国語ではなくなりました(ベンチマークがドリフトする危険)", c.label)
		}
	}
}
