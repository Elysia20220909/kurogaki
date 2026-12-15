package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         locale.T("モデルはこのターンを正常に終了しましたが、文章の要約を残していません。事実と資産は、このターンのツール呼び出しの記録を正とします"),
	harness.ReasonMaxTurns:          locale.T("ステップ数の上限(MaxTurns)に達しました：SDK が締めくくりを実行して事実と資産を書き戻し、意図は exhausted としてマークされます。プランナーが方針を変えて続けられるようにするためで、失敗としては扱いません"),
	harness.ReasonTimeout:           locale.T("1回の実行のウォールクロック予算(MaxDuration)に達しました：時刻になると、実行中のツールを中断してその場で締めくくりに入り、識別済みの事実と資産を書き戻します。意図は exhausted としてマークされます"),
	harness.ReasonModelError:        locale.T("モデルまたは API の呼び出しに失敗しました（ネットワーク、認証、レート制限、プロバイダーの 5xx など）。リトライを使い切ったあと、意図は blocked としてマークされます——通信層の障害により、この意図はほとんど実際には探索されていません。実行過程（get_worker_trace）を確認してから、再割り当てするか方法を変えるかを決めてください"),
	harness.ReasonBlockingLimit:     locale.T("コンテキスト長がハードリミットに達し、リクエストは送信前にブロックされました。意図の粒度を絞るか、ツールの返り値を圧縮してください"),
	harness.ReasonPromptTooLong:     locale.T("プロンプトが長すぎ、コンテキスト圧縮のリトライも使い切ったため、実行を続けられません"),
	harness.ReasonImageError:        locale.T("現在のモデルは、このターンのマルチモーダルな内容に対応していません。画像に対応したモデルに切り替えるか、ツールが画像を返さないようにしてください"),
	harness.ReasonStopHookPrevented: locale.T("Stop フックがこのターンの終了を阻止し、その後、続行できませんでした。タスクの Guard ルールが厳しすぎないか確認してください"),
	harness.ReasonHookStopped:       locale.T("ツールまたはフックが、範囲外の対象や禁止コマンドなどを理由に、実行の継続を自ら停止しました。最後の tool_result にあるブロックの説明を確認してください"),
	harness.ReasonAbortedStreaming:  locale.T("実行は、モデルの出力をストリーミング生成している段階でキャンセルされました"),
	harness.ReasonAbortedTools:      locale.T("実行は、ツールの実行段階でキャンセルされました"),
}

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var sum string
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = locale.T("キャンセルの原因を取得できませんでした")
		}
		stage := locale.T("実行の途中")
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = locale.T("モデルの出力中")
		case harness.ReasonAbortedTools:
			stage = locale.T("ツールの実行中")
		}
		sum = locale.T("（実行が中断されました：") + short + locale.T("；中断した段階：") + stage + progressSuffix(term, tr) + locale.T("、未完了）")
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		sum = locale.T("（実行の予算上限(") + string(reason) + locale.T(")に達したため、締めくくりとして事実を書き戻しました") + progressSuffix(term, tr) + locale.T("；今回は文章の要約がありません）")
	} else {
		hint := terminalReasonHint(reason)
		sum = locale.T("（文章の要約なし、終了状態 ") + terminalReasonLabel(reason) + "：" + firstLine(hint, 80) + "）"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	fmt.Fprintf(&b, locale.T("- **終了状態**: `%s` - %s\n"), displayReason, terminalReasonHint(reason))
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, locale.T("- **中断の原因** (`%s`): %s\n"), code, why)
		} else {
			b.WriteString(locale.T("- **中断の原因**: 取得できません。キャンセルした側が context.WithCancelCause で名前付きの原因を付けていない可能性があります\n"))
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, locale.T("- **下位のエラー**: `%v`\n"), term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString(locale.T("- **キャンセル前に生成済みの部分的な出力**:\n\n"))
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, locale.T("- **実行済み**: モデルのターン %d 回\n"), term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, locale.T("- **今回の実行時間**: %s\n"), roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, locale.T("- **累計トークン**: 入力 %d / 出力 %d / キャッシュ読み取り %d / キャッシュ書き込み %d\n"),
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	if tr.name == "" {
		b.WriteString(locale.T("- **ツール呼び出し**: 今回の実行は、ツールを呼び出す前に終了しました\n"))
	} else if tr.pending {
		fmt.Fprintf(&b, locale.T("- **中断時に実行中だったツール**: `%s`（%s 実行、**結果は未返却**）\n\n  ```json\n  %s\n  ```\n"),
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else {
		fmt.Fprintf(&b, locale.T("- **中断前の最後のツール**: `%s`（正常に返却済み）\n"), tr.name)
	}
	return sum, b.String()
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason harness.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return locale.T("実行の context はキャンセルされましたが、下位で Terminal イベントが発生しませんでした")
	}
	return locale.T("不明な終了状態です。harness が新しい TerminalReason を追加した可能性があります。reasonHint に追記してください")
}

func progressSuffix(term *harness.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf(locale.T("%d ターン"), term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return locale.T("、これまでの実行：") + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
