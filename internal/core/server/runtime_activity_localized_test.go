package server

import (
	"fmt"
	"strings"
	"testing"
)

// engine.go・engine_timeout.go・goals.go の「表示専用」ランタイム活動要約定数を日本語のまま
// 維持する回帰防御テストである。これらの要約はダッシュボードのトランスクリプト（activity transcript）に出るが、
// node_id を付けない（タスク単位）ため、どのエージェントのコンテキストにも読み戻されない — フィードバック
// 経路（planner.workerOutput・get_worker_output ツール）は intent 範囲（node_id）の 'result'/
// 'text' 活動だけを拾うからである。そのため日本語化は頭脳への入力（BRIEF 境界 #1）に触れない。
// 逆に頭脳へフィードバックされる要約（seed 意図の要約 `完成任务目标…`・既定の説明 `未命名任务`
// など）は原文を保持するので、このテストの対象ではない。日本語判定は assertJapaneseError（日本語の文字を含み、
// ハングルと簡体字だけの字は 0、intercept_archive_localized_test.go）を再利用する。[[G132]]
func TestRuntimeActivitySummariesLocalized(t *testing.T) {
	// フォーマット引数のない固定要約: そのまま日本語でなければならない。
	plain := map[string]string{
		"goalless_task_done": goallessTaskDoneSummary,
		"goal_breakdown_r0":  goalBreakdownRound0Summary,
		"queued_no_llm":      queuedNoLLMSummary,
		"queued_fifo":        queuedFIFOSummary,
	}
	for label, msg := range plain {
		assertJapaneseError(t, label, msg)
	}

	// %d の書式文字列: 書式引数が残っていて、整形した結果も日本語であり、数字が実際に
	// 反映されることを確認する。
	fmtCases := map[string]string{
		"planner_round":       plannerRoundSummaryFmt,
		"timeout_final_round": timeoutFinalRoundSummaryFmt,
		"queued_conc_limit":   queuedConcurrencyLimitSummaryFmt,
	}
	for label, f := range fmtCases {
		if !strings.Contains(f, "%d") {
			t.Fatalf("%s: 書式引数 %%d が消えました: %q", label, f)
		}
		got := fmt.Sprintf(f, 7)
		assertJapaneseError(t, label, got)
		if !strings.Contains(got, "7") {
			t.Fatalf("%s: 書式引数が結果に反映されていません: %q", label, got)
		}
	}
}
