package intercept

import (
	"fmt"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"strings"
	"testing"
)

// assertJapanese fails unless s is Japanese by the shared localetest rule: Japanese
// script present, no Hangul, no simplified-Chinese-only character. Reverting any
// localized message back to Chinese trips the rule, so the test is not vacuous.
func assertJapanese(t *testing.T, label, s string) {
	t.Helper()
	localetest.Assert(t, label, s)
}

// TestInterceptMessagesLocalized pins the user-facing judge/approval messages to
// Japanese. These surface in the approval record reason, the activity stream, and
// the 409 response for an already-decided request.
func TestInterceptMessagesLocalized(t *testing.T) {
	for _, c := range []struct{ name, s string }{
		{"msgReviewContextIncomplete", msgReviewContextIncomplete},
		{"msgModelApprovalFailed", msgModelApprovalFailed},
		{"msgModelOutputUnparsable", msgModelOutputUnparsable},
		{"reasonWorkCanceled", reasonWorkCanceled},
		{"reasonWorkCanceledPreExec", reasonWorkCanceledPreExec},
		{"reasonApprovalTimeout", reasonApprovalTimeout},
		{"reasonManualDeny", reasonManualDeny},
		{"reasonManualAllow", reasonManualAllow},
		{"msgRulesUnreadable", msgRulesUnreadable},
		{"ErrAlreadyDecided", ErrAlreadyDecided.Error()},
	} {
		assertJapanese(t, c.name, c.s)
	}
}

// TestJudgeActionLabelLocalized checks the three judge verdict labels are Japanese
// (許可 / ブロック / 確認を求める, per the glossary) and that an unknown action still
// passes through untranslated.
func TestJudgeActionLabelLocalized(t *testing.T) {
	for _, action := range []string{"allow", "deny", "ask"} {
		assertJapanese(t, "judgeActionLabel("+action+")", judgeActionLabel(action))
	}
	if got := judgeActionLabel("weird"); got != "weird" {
		t.Errorf("judgeActionLabel(weird) = %q, want passthrough", got)
	}
}

// TestDefaultMessageLocalized checks the rule-derived deny/ask messages are Japanese
// and still embed the rule name, while allow stays empty.
func TestDefaultMessageLocalized(t *testing.T) {
	for _, action := range []string{"deny", "ask"} {
		msg := defaultMessage(action, "R1")
		assertJapanese(t, "defaultMessage("+action+")", msg)
		if !strings.Contains(msg, "R1") {
			t.Errorf("defaultMessage(%s) dropped rule name: %q", action, msg)
		}
	}
	if got := defaultMessage("allow", "R1"); got != "" {
		t.Errorf("defaultMessage(allow) = %q, want empty", got)
	}
}

// TestToolApprovalSummaryLocalized checks the activity summary is Japanese and stays
// parseable by transcript.tsx, which extracts the pending id via /\(#(\d+)\)/ and
// the tool name via /ツール\s+(\S+)\s+の承認/.
func TestToolApprovalSummaryLocalized(t *testing.T) {
	s := fmt.Sprintf(msgToolApprovalRequestFmt, "Bash", 42)
	assertJapanese(t, "msgToolApprovalRequestFmt", s)
	if !strings.Contains(s, "(#42)") {
		t.Errorf("summary lost the (#N) marker (transcript.tsx pending_id regex): %q", s)
	}
	if want := locale.T("ツール Bash の承認"); !strings.Contains(s, want) {
		t.Errorf("summary lost the %q shape (transcript.tsx toolName regex): %q", want, s)
	}
}
