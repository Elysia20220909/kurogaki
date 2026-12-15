package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// engine.go のタスク制御・意図介入のエラーのうち「利用者に見える」文言を日本語のまま保つ回帰
// 防御テストである。日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を
// 再利用する。
//
// 呼び出しグラフの判定（engine.go の定数ブロックのコメントを参照）:
//   - ControlWork の四つのエラー（実行中の work なし・すでに制御中・仕上げ待ちの取り消し・仕上げ待ちの
//     タイムアウト）→ applyIntentControl（task_control.go）→ controlIntent（server.go）→
//     writeErr 409。利用者専用であり、エージェントツール（actool）の経路には届かない。
//   - runDetachedIntent の二つのエラー（Worker 未準備・再開の CAS 衝突）→
//     sendWorkerMessage（intent_intervention.go）→ writeErr。利用者専用である。
//   - 反対に SteerWork・KillWork（steer_work・kill_work ツールの actool.Errorf）の中国語は
//     頭脳入力なので保ち、このテストの対象ではない。
//   - transitionIntentState の衝突文言は、runIntent のログと pause・cancel 時の
//     ControlWork（writeErr 409）にだけ出て、エージェントツールには届かないため日本語にする。

// TestControlWorkNoRunningWorkErrorLocalized は、実行中の work がないとき ControlWork が
// 実際に日本語のエラーを返すかを、DB・エンジンなしで直接動かす。run==nil の分岐は e.work マップだけを
// 見るので NewEngine(nil) で最後まで到達する。%w で errWorkControlConflict センチネルを包むので、
// errors.Is の関係も一緒に保たれるかを確認する。誰かがこのリテラルを中国語に戻すと失敗する。
func TestControlWorkNoRunningWorkErrorLocalized(t *testing.T) {
	e := NewEngine(nil)
	err := e.ControlWork(context.Background(), 42, "pause")
	if err == nil {
		t.Fatal("実行中の work がないのに ControlWork が nil を返しました")
	}
	if !errors.Is(err, errWorkControlConflict) {
		t.Fatalf("errors.Is(err, errWorkControlConflict) = false, err=%v", err)
	}
	assertJapaneseError(t, "control_work_no_running", err.Error())
}

// TestEngineUserFacingErrorsLocalized は、エンジン/DB ゲートやゴルーチンのタイミングの後ろにあって最後まで
// 動かしにくい、残りの利用者向け書式文字列をピンする（finding_retests・
// finding_traffic のゲート後の経路と同じやり方）。書式文字列は代表引数で埋めてから判定する。
func TestEngineUserFacingErrorsLocalized(t *testing.T) {
	transitionErr := fmt.Errorf(errIntentStateTransitionConflictFmt, db.ErrIntentStateConflict, int64(42), "running")
	if !errors.Is(transitionErr, db.ErrIntentStateConflict) {
		t.Fatalf("errors.Is(transitionErr, db.ErrIntentStateConflict) = false, err=%v", transitionErr)
	}
	for _, c := range []struct {
		label, msg string
	}{
		{"work_control_busy", fmt.Errorf(errWorkControlBusyFmt, errWorkControlConflict, int64(42), "pause").Error()},
		{"work_control_wait", fmt.Errorf(errWorkControlWaitFmt, int64(42), "pause", context.DeadlineExceeded).Error()},
		{"detached_worker_not_ready", errDetachedWorkerNotReady},
		{"detached_state_conflict", fmt.Errorf(errIntentCtrlStateConflictFmt, db.ErrIntentStateConflict).Error()},
		{"intent_state_transition_conflict", transitionErr.Error()},
	} {
		assertJapaneseError(t, c.label, c.msg)
		if !containsKana(c.msg) {
			t.Errorf("%s: かながありません: %q", c.label, c.msg)
		}
	}
}
