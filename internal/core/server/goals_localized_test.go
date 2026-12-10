package server

import "testing"

// goals.go のタスク再開（admitPausedTask）の事前条件チェックのエラー文言を日本語のまま保つ
// 回帰防御テストである。日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、
// ハングルと簡体字だけの字は 0）を再利用する。二つの文言を返す admitTaskWhen（requirePaused=true）経路は
// s.concMu のロックのあと s.m.Task()・s.engine.IsDeleting()・beginTaskOperation() のエンジンゲートを
// 通るので、DB・エンジンのないこのホストでは最後まで動かせず、定数そのものをピンする
// （finding_retests・finding_traffic のゲート後の経路と同じやり方）。誰かがこのリテラルを
// 中国語に戻すと、このテストは失敗する。
//
// 呼び出しグラフの判定（goals.go の定数ブロックのコメントを参照）: 二つの文言は単件（server.go:1194 →
// writeErr 409）・バッチ（task_control.go:298 → items[].error）のタスク制御応答としてだけ出る、
// 利用者専用である。オーケストレーター経路（orchestration.go:343）は action="pause" に固定されていて
// 再開チェックに届かないので、頭脳入力ではない。
func TestGoalResumeErrorsLocalized(t *testing.T) {
	for _, c := range []struct {
		label, msg string
	}{
		{"resume_terminal", errGoalResumeTerminal},
		{"resume_not_paused", errGoalResumeNotPaused},
	} {
		assertJapaneseError(t, c.label, c.msg)
	}
}
