// Package locale は、バックエンドがユーザーに返す文言を日本語で返す。
//
// このリポジトリは日本語版である。以前の韓国語ロケール（LIMINWALL_LOCALE=ko）は廃止し、
// 未設定・ko・未知の値はすべて日本語に落とす。ウェブ UI の NEXT_PUBLIC_LOCALE も
// 同じ既定（ja）で、対応するのは ja だけである。
// 決定はプロセス起動時に一度だけ読む。パッケージ広域の変数
// （var errXxx = locale.T(...)）から呼んでも安全で、実行中の切り替えはサポートしない。
//
// 翻訳対象はユーザーに見える応答（エラーメッセージ・通知・レポート本文）だけである。
// エージェントの性能を左右する内部推論プロンプト（agent/prompt.go の行動指針本文）は
// このパッケージを使わず、原文のまま残す。出力言語の指定だけは日本語に固定する。
//
// 画面とエージェントの両方に届くエラーは、AgentError / AgentErrorf で原文と表示用の日本語を
// 別に持たせ、HTTP の応答では Display を使う（agenttext.go）。#14 で扱った原文（#14 の残り）は
// testdata/agent_text.golden の目録で固定する。目録にない原文は、テストで固定していない。
package locale

import "os"

// Lang は対応するロケール値である。
type Lang string

const (
	// JA は唯一のユーザー向け言語である。
	JA Lang = "ja"
)

// current は LIMINWALL_LOCALE を読んでロケールを固定する。パッケージ var の初期化時
// （プロセス起動時）に一度だけ評価されるよう、sync.Once ではなく素の var にする。
var current = resolve(os.Getenv("LIMINWALL_LOCALE"))

func resolve(v string) Lang {
	// 日本語版では選択の余地はない。ko を含む未知の値も日本語に落とす。
	return JA
}

// Current は、いまのプロセスが使うロケールを返す。常に日本語である。
func Current() Lang {
	return current
}

// T はユーザーに見せる日本語の文言を返す。引数は日本語だけを置く。
func T(ja string) string {
	return ja
}

// SetForTest はテスト専用にロケールを一時的に変える。返る関数を defer で呼び、
// 元の値に戻す。本番コードでは使わない（ロケールは起動時に一度だけ決まる、
// という設計をテストの外で壊さないため）。
func SetForTest(l Lang) func() {
	prev := current
	current = l
	return func() { current = prev }
}
