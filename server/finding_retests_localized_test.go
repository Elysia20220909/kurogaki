package server

import "testing"

// finding_retests.go の利用者に見える HTTP エラー応答の文言を日本語のまま保つ回帰防御
// テストである。日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を
// 再利用する。四つの文言を返す startFindingRetest ハンドラーは先頭で s.pg(w)（DB）
// ゲートを通るので、DB のないこのホストでは最後まで動かせず、定数そのものをピンする
// （finding_traffic・goals_api・notify_api の DB ゲート経路と同じやり方）。誰かがこの
// リテラルを中国語に戻すと、このテストは失敗する。
//
// ツール説明（get_finding_retest_context・record_finding_retest_result）・パラメータ説明・
// actool.Errorf（ラウンド未接続の案内）と seedFindingRetester の DB シードのエージェント名・
// プロファイル・note は、エージェントが読む頭脳入力かシードなので、意図的に原文（中国語）を
// 保ち、このテストの断言対象ではない（finding_retests.go の定数ブロックのコメントを参照）。
func TestFindingRetestErrorsLocalized(t *testing.T) {
	for _, c := range []struct {
		label, msg string
	}{
		{"notes_too_long", errFindingRetestNotesTooLong},
		{"agent_missing", errFindingRetestAgentMissing},
		{"tool_required", errFindingRetestToolRequired},
		{"service_stopping", errFindingRetestServiceStopping},
	} {
		assertJapaneseError(t, c.label, c.msg)
	}
}
