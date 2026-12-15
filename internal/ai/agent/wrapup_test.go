package agent

import (
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"strings"
	"testing"
)

// A2: wrap-up / settlement プロンプトの日本語化。
//
// これらの定数は、run または task がステップ／時間の予算に達して終了するとき、settlement 段階で
// 注入され、ユーザーにそのまま見える最終要約を直接指示する。したがって (1) 日本語で
// 書かれていること、(2) 中国語（CJK 漢字）の残りがないこと、(3) ツール名と
// 「1文の純粋なテキスト」のような指示の意味が保たれていることが必要である。
//
// DB のシードは wrapup_prompt / task_timeout_wrapup_prompt を空文字のままにし（db/db.go の
// builtin エージェント INSERT はこの列を埋めない）、空ならこの定数に落ちる。
// つまりこれらの定数が wrap-up 文言の唯一の源泉である。
func TestWrapupPromptsLocalizedToJapanese(t *testing.T) {
	all := map[string]string{
		"settleWrapUpPrompt":        settleWrapUpPrompt,
		"plannerWrapUpDefault":      plannerWrapUpDefault,
		"mainAgentWrapUpDefault":    mainAgentWrapUpDefault,
		"genericWrapUpDefault":      genericWrapUpDefault,
		"workerTaskTimeoutDefault":  workerTaskTimeoutDefault,
		"plannerTaskTimeoutDefault": plannerTaskTimeoutDefault,
	}

	// ツール名は ASCII なので翻訳対象ではない。日本語の文字があり、ハングルと
	// 簡体字（中国語）が混ざらないことを確かめる。
	for name, p := range all {
		localetest.Assert(t, name, p)
	}

	// ツール名は識別子なので翻訳せず、そのまま保つ。
	// worker 系（per-run・task-timeout）は record_fact で結論を、report_finding で
	// 脆弱性を書き、最後に 1 文の純粋なテキストで要約するよう指示し続ける。
	mustContain := func(name, p string, subs ...string) {
		for _, s := range subs {
			if !strings.Contains(p, s) {
				t.Errorf("%s: 指示の意味 %q が残っているべきなのにない", name, s)
			}
		}
	}
	mustContain("settleWrapUpPrompt", settleWrapUpPrompt,
		"insert_assets", "record_fact", "report_finding", locale.T("1文"), locale.T("純粋なテキスト"))
	mustContain("workerTaskTimeoutDefault", workerTaskTimeoutDefault,
		"insert_assets", "record_fact", "report_finding", locale.T("1文"), locale.T("純粋なテキスト"))
	mustContain("genericWrapUpDefault", genericWrapUpDefault, locale.T("1文"), locale.T("純粋なテキスト"))
	mustContain("mainAgentWrapUpDefault", mainAgentWrapUpDefault, locale.T("1文"), locale.T("純粋なテキスト"))
	// planner は要約文を出さず（判定だけして終了し）、意図・目標・やることのツールを維持する。
	mustContain("plannerWrapUpDefault", plannerWrapUpDefault, "add_intent", "prove_goal", "TodoWrite")
	mustContain("plannerTaskTimeoutDefault", plannerTaskTimeoutDefault, "prove_goal")
}

// per-run と task-timeout は意味が異ならなければならない（特に planner）。per-run は「今回のラウンドだけが
// 終わる」であり、task-timeout は「タスク全体が終わる」。定数の対応が入れ替わってはならない。
func TestWrapupDefaultsRouting(t *testing.T) {
	if WrapupDefault("worker") != settleWrapUpPrompt {
		t.Error("worker per-run の既定値が settleWrapUpPrompt ではない")
	}
	if WrapupDefault("planner") != plannerWrapUpDefault {
		t.Error("planner per-run の既定値が plannerWrapUpDefault ではない")
	}
	if WrapupDefault("mainagent") != mainAgentWrapUpDefault {
		t.Error("mainagent per-run の既定値が mainAgentWrapUpDefault ではない")
	}
	// 未登録のキー（カスタムエージェント）は generic に落ちる。
	if WrapupDefault("unknown-agent") != genericWrapUpDefault {
		t.Error("未登録キーが genericWrapUpDefault に落ちない")
	}
	// task-timeout は worker/planner にだけあり、それ以外は空文字（呼び出し側が per-run に戻る）。
	if TaskTimeoutWrapupDefault("worker") != workerTaskTimeoutDefault {
		t.Error("worker task-timeout の既定値が workerTaskTimeoutDefault ではない")
	}
	if TaskTimeoutWrapupDefault("planner") != plannerTaskTimeoutDefault {
		t.Error("planner task-timeout の既定値が plannerTaskTimeoutDefault ではない")
	}
	if TaskTimeoutWrapupDefault("mainagent") != "" {
		t.Error("mainagent には task-timeout の文言がないべきです(空文字列)")
	}
	// per-run と task-timeout の文言が同じなら、意味の区別が消えたことになる。
	if workerTaskTimeoutDefault == settleWrapUpPrompt {
		t.Error("worker の per-run と task-timeout の文言が同一です")
	}
	if plannerTaskTimeoutDefault == plannerWrapUpDefault {
		t.Error("planner の per-run と task-timeout の文言が同一です")
	}
}
