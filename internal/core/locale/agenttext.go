package locale

import (
	"errors"
	"fmt"
	"strings"
)

// 画面とエージェントの両方に届くエラーの文言を、届く先ごとに分ける。
//
// 同じエラーの値が、HTTP の応答（writeErr）とエージェントの道具の結果（actool.Errorf(err.Error())）の
// 両方に返ることがある。エージェントが読む文言（頭脳の入力）は、ベンチマークした原文のまま
// 1 バイトも変えない。画面に出す文言だけを日本語にする。
//
//   - Error() は、渡した原文をそのまま返す。道具の結果・ログ・errors.Is の判定は従来と同じになる。
//   - Display(err) は、画面用の日本語を返す。HTTP ハンドラーは writeErr(w, code, locale.Display(err)) と書く。
//
// 目録 testdata/agent_text.golden にある原文（#14 の残り）を 1 バイトでも変えると、
// locale/agenttext_golden_test.go が落ちる。目録にない原文は、テストで固定していない。
// 第 1 引数（エージェント側）にかなを書いたときも、同じテストファイルが落ちる。

// agentTextError は、エージェント向けの原文と画面向けの日本語の両方を持つエラーである。
type agentTextError struct {
	agent   error  // Error() と Unwrap() の元。原文のまま。
	display string // 画面に出す日本語。
}

func (e *agentTextError) Error() string { return e.agent.Error() }

// Unwrap は原文側のエラーを返す。AgentErrorf の %w で包んだエラーも、errors.Is・errors.As で
// たどれる。
func (e *agentTextError) Unwrap() error { return e.agent }

// AgentError は、エージェントには agent を、画面には display を見せるエラーを作る。
// 呼ぶたびに別の値になるので、パッケージ変数に置いてセンチネルとして使える。
func AgentError(agent, display string) error {
	return &agentTextError{agent: errors.New(agent), display: display}
}

// AgentErrorf は AgentError の書式版である。
//
// エージェント側は fmt.Errorf(agentFormat, args...) と同じ文字列と %w の鎖を作る。
// 画面側は displayFormat の %w を %v として扱い、引数のエラーは Display を通した文言で埋める。
// 包んだエラーが AgentError なら、画面側ではその日本語が使われる。
func AgentErrorf(agentFormat, displayFormat string, args ...any) error {
	shown := make([]any, len(args))
	for i, arg := range args {
		if err, ok := arg.(error); ok {
			shown[i] = Display(err)
		} else {
			shown[i] = arg
		}
	}
	return &agentTextError{
		agent:   fmt.Errorf(agentFormat, args...),
		display: fmt.Sprintf(strings.ReplaceAll(displayFormat, "%w", "%v"), shown...),
	}
}

// Display は、利用者に見せる文言を返す。
//
// err の鎖に AgentError（または AgentErrorf）があれば、Error() の中のその原文の部分を日本語に
// 置き換える。外側で fmt.Errorf("...: %w", err) と包んだ文言は、そのまま残る。
// 鎖に表示文言がないエラーは、Error() をそのまま返す（従来の writeErr(err.Error()) と同じ）。
func Display(err error) string {
	if err == nil {
		return ""
	}
	full := err.Error()
	var text *agentTextError
	if !errors.As(err, &text) {
		return full
	}
	// 外側から見て最初に見つかったものだけを置き換える。AgentErrorf の表示文言は、内側の
	// AgentError の日本語をすでに含んでいる。
	agent := text.Error()
	if !strings.Contains(full, agent) {
		return full
	}
	return strings.Replace(full, agent, text.display, 1)
}
