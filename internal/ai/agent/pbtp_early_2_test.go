package agent

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// pbtpSimplifiedOnly mirrors simplified-Chinese-only characters absent from Japanese.
// Kept local so this test does not depend on helpers added by the fixing PR.
const pbtpSimplifiedOnly = "个这为见无务请选开关应该错误资户组档项联发过页现时让还话说书买实对经变从结论样头问题总车导计认记证评议转软运达进远邮钱长门间闻阅难领风飞饭马验态压视频单删编输释储终线络级钥签获启载显设备"

func pbtpFirstSimplifiedLeak(s string) (rune, bool) {
	for _, r := range s {
		if !unicode.Is(unicode.Han, r) {
			continue
		}
		if strings.ContainsRune(pbtpSimplifiedOnly, r) {
			return r, true
		}
	}
	return 0, false
}

func pbtpStripInputs(s string, inputs ...string) string {
	for _, in := range inputs {
		if in != "" {
			s = strings.ReplaceAll(s, in, "")
		}
	}
	return s
}

func pbtpRandToken(rng *rand.Rand, alphabet []rune, minLen, maxLen int) string {
	n := minLen + rng.IntN(maxLen-minLen+1)
	var b strings.Builder
	for range n {
		b.WriteRune(alphabet[rng.IntN(len(alphabet))])
	}
	return b.String()
}

// PR #2 (6d2a680): Under LIMINWALL_LOCALE=ja (default), template-derived text from
// terminalText and AbortCause must never leak simplified-Chinese-only characters
// across arbitrary reasons, causes, tool names, partial outputs, durations, and turns.
func TestPBTP2TerminalAndAbortTextNoSimplifiedLeakUnderJA(t *testing.T) {
	if loc := strings.ToLower(strings.TrimSpace(os.Getenv("LIMINWALL_LOCALE"))); loc != "" && loc != "ja" {
		t.Skipf("ja-only property (LIMINWALL_LOCALE=%q)", loc)
	}

	knownReasons := []harness.TerminalReason{
		"",
		harness.ReasonCompleted,
		harness.ReasonBlockingLimit,
		harness.ReasonImageError,
		harness.ReasonModelError,
		harness.ReasonAbortedStreaming,
		harness.ReasonAbortedTools,
		harness.ReasonPromptTooLong,
		harness.ReasonStopHookPrevented,
		harness.ReasonHookStopped,
		harness.ReasonMaxTurns,
		harness.ReasonTimeout,
	}

	namedCauses := []*AbortCause{
		AbortPausedByUser,
		AbortPausedByOrchestrator,
		AbortTaskDeleted,
		AbortPausedOnReload,
		AbortGoalMet,
		AbortSettleDrainTimeout,
		AbortKilledByPlanner,
		AbortWorkPausedByUser,
		AbortWorkCancelledByUser,
		AbortWorkFinished,
		AbortPausedRaceGuard,
		AbortChatStoppedByUser,
		AbortChatPausedWithTask,
		AbortChatTurnFinished,
		AbortShutdown,
		AbortRunHardTimeout,
	}

	for _, c := range namedCauses {
		if r, leaked := pbtpFirstSimplifiedLeak(c.Short); leaked {
			t.Errorf("cause %s Short leaked simplified char %q: %q", c.Code, r, c.Short)
		}
		if r, leaked := pbtpFirstSimplifiedLeak(c.Text); leaked {
			t.Errorf("cause %s Text leaked simplified char %q: %q", c.Code, r, c.Text)
		}
	}

	rng := rand.New(rand.NewPCG(20260201, 20260202))
	asciiAlpha := []rune("abcdefghijklmnopqrstuvwxyz0123456789_-")
	mixedAlpha := []rune("abcxyz_日本語テスト个这为错误数据0123")

	for i := range 250 {
		var reason harness.TerminalReason
		var customReason string
		if rng.IntN(len(knownReasons)+2) < len(knownReasons) {
			reason = knownReasons[rng.IntN(len(knownReasons))]
		} else {
			customReason = "custom_" + pbtpRandToken(rng, asciiAlpha, 3, 12)
			reason = harness.TerminalReason(customReason)
		}

		var ctx context.Context
		var cancel context.CancelFunc
		var customCauseErr string
		switch rng.IntN(5) {
		case 0:
			ctx = context.Background()
		case 1:
			var cc context.CancelCauseFunc
			ctx, cc = context.WithCancelCause(context.Background())
			cc(namedCauses[rng.IntN(len(namedCauses))])
		case 2:
			ctx, cancel = context.WithCancel(context.Background())
			cancel()
		case 3:
			var cancelTimeout context.CancelFunc
			ctx, cancelTimeout = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancelTimeout()
		case 4:
			var cc context.CancelCauseFunc
			ctx, cc = context.WithCancelCause(context.Background())
			customCauseErr = "err_" + pbtpRandToken(rng, mixedAlpha, 4, 24)
			cc(errors.New(customCauseErr))
		}

		tr := &runTrace{}
		if rng.IntN(4) != 0 {
			dur := time.Duration(rng.IntN(7200*1000)) * time.Millisecond
			tr.startedAt = time.Now().Add(-dur)
		}
		var toolName, toolInput string
		switch rng.IntN(3) {
		case 0:
			// no tool started
		case 1:
			toolName = "tool_" + pbtpRandToken(rng, mixedAlpha, 2, 16)
			toolInput = fmt.Sprintf(`{"arg":"%s"}`, pbtpRandToken(rng, mixedAlpha, 0, 40))
			tr.start("tu_"+fmt.Sprint(i), toolName, toolInput)
			tr.at = time.Now().Add(-time.Duration(rng.IntN(600)) * time.Second)
		case 2:
			toolName = "tool_" + pbtpRandToken(rng, mixedAlpha, 2, 16)
			toolInput = fmt.Sprintf(`{"arg":"%s"}`, pbtpRandToken(rng, mixedAlpha, 0, 40))
			tr.start("tu_"+fmt.Sprint(i), toolName, toolInput)
			tr.done("tu_" + fmt.Sprint(i))
		}

		var termErr error
		var termErrStr string
		if rng.IntN(2) == 0 {
			termErrStr = "downstream_" + pbtpRandToken(rng, mixedAlpha, 4, 30)
			termErr = errors.New(termErrStr)
		}
		var partialText string
		if rng.IntN(2) == 0 {
			partialText = "partial_" + pbtpRandToken(rng, mixedAlpha, 5, 40)
		}

		term := &harness.Terminal{
			Reason: reason,
			Err:    termErr,
			Text:   partialText,
			Turns:  rng.IntN(200),
			Usage: llm.Usage{
				InputTokens:      rng.IntN(50000),
				OutputTokens:     rng.IntN(10000),
				CacheReadTokens:  rng.IntN(20000),
				CacheWriteTokens: rng.IntN(10000),
			},
		}

		sum, detail := terminalText(ctx, term, tr)
		// Remove user/input-derived fragments (including rune-capped previews) before checking template text.
		inputs := []string{
			customReason,
			toolName,
			toolInput,
			firstLine(toolInput, 300),
			termErrStr,
			partialText,
			customCauseErr,
			firstLine(customCauseErr, 80),
		}
		cleanedSum := pbtpStripInputs(sum, inputs...)
		cleanedDetail := pbtpStripInputs(detail, inputs...)

		if r, leaked := pbtpFirstSimplifiedLeak(cleanedSum); leaked {
			t.Fatalf("trial %d (reason=%q): simplified char %q leaked in summary: %q", i, reason, r, sum)
		}
		if r, leaked := pbtpFirstSimplifiedLeak(cleanedDetail); leaked {
			t.Fatalf("trial %d (reason=%q): simplified char %q leaked in detail:\n%s", i, reason, r, detail)
		}
	}
}
