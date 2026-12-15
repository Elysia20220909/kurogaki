package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", locale.T("ユーザーがタスクを一時停止しました"),
		locale.T("ユーザーがタスク制御 API（POST /api/tasks/{id}/control、action=pause）でタスクを一時停止しました。今回の Planner/Worker の実行は意図的にキャンセルされ、実行中の意図は frontier(open) に戻ります。タスクを再開すると、再び受け取って最初から実行します"))
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", locale.T("オーケストレーション Agent がタスクを一時停止しました"),
		locale.T("オーケストレーション Agent が pause_task ツールを呼び出して、このタスクを一時停止しました。今回の Planner/Worker の実行は意図的にキャンセルされ、実行中の意図は frontier(open) に戻ります。再開後に再実行します"))
	AbortQuarantined = cause("quarantined", locale.T("タスクを隔離しました"),
		locale.T("このタスクの Agent が、禁止された操作を試みました。プラットフォームがタスクを隔離し、実行中の Planner・Worker・メイン Agent をキャンセルしました。人が解除するまで、タスクは動きません（RFC 0005）"))
	AbortQuarantinedRepeatedDenials = cause("quarantined", locale.T("タスクを隔離しました"),
		locale.T("このタスクで拒否された操作が繰り返されたため、プラットフォームがタスクを隔離し、実行中の Planner・Worker・メイン Agent をキャンセルしました。人が解除するまで、タスクは動きません（RFC 0005）"))
	AbortQuarantinedRecordUnreadable = cause("quarantined", locale.T("タスクを隔離しました"),
		locale.T("起動時に隔離の記録を読めなかったため、プラットフォームが念のためタスクを隔離し、実行中の Planner・Worker・メイン Agent をキャンセルしました。記録を確かめて人が解除するまで、タスクは動きません（RFC 0005）"))
	AbortTaskDeleted = cause("task_deleted", locale.T("タスクが削除されました"),
		locale.T("タスクは削除中（DELETE /api/tasks/{id}）で、削除バリアが、そのタスクで実行中の Planner・Worker・メイン Agent をキャンセルしました。今回の実行結果は、以後使用されません"))
	AbortPausedOnReload = cause("paused_on_reload", locale.T("バックエンドがタスクの一時停止状態を復元しました"),
		locale.T("バックエンドの起動時に、データベースに永続化された状態に基づいて、タスクの一時停止を復元しました。今回の実行はキャンセルされます。通常、復元の段階では実行中の Agent はありません"))
	AbortGoalMet = cause("goal_met", locale.T("プランナーがタスクの目標を達成したと判定しました"),
		locale.T("プランナーがタスクの目標を達成したと判定してタスクを done にし、その後、まだ実行中の Worker をキャンセルしました。これらの意図は、失敗ではなく stopped としてマークされます"))
	AbortSettleDrainTimeout = cause("settle_drain_timeout", locale.T("タスクのタイムアウト後の締めくくりの待ち時間を使い切りました"),
		locale.T("タスクが timeout に達したあと、実行中の Worker が穏やかに締めくくるのを待ちましたが、90 秒の drain の猶予でも足りなかったため、強制キャンセルを実行しました。意図は exhausted としてマークされ、締めくくりの段階ですでに書き込まれた事実と資産は保持されます"))

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", locale.T("プランナーがこの意図を終了しました"),
		locale.T("プランナーが kill_work を呼び出して、この意図を自ら終了しました。通常は、方向がずれた、または続ける価値がなくなったことを示します。意図は stopped としてマークされ、自動では再び受け取られません"))
	AbortWorkPausedByUser = cause("work_paused_by_user", locale.T("ユーザーがこの Worker の意図を一時停止しました"),
		locale.T("ユーザーが、実行中の Worker を一時停止しました。今回の呼び出しはキャンセルされ、意図は paused になります。登録済みの意図・事実・脆弱性・アクティビティの記録はすべて保持され、再開後に最初から再実行します"))
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", locale.T("ユーザーがこの Worker の意図を削除しました"),
		locale.T("ユーザーが、実行中の Worker を削除しました。今回の呼び出しはキャンセルされます。Worker が書き込み領域から抜けたあと、サーバーは、ユーザーが選んだ削除モードに従ってその意図を処理します——論理削除は削除済みとしてマークするだけで、すべての成果物を保持し、物理削除は、その意図と、それだけに支えられている下流のノードを連鎖的に取り除きます"))
	AbortWorkFinished = cause("work_finished", locale.T("Worker は正常に終了し、context を解放しました"),
		locale.T("Worker は正常に終了し、エンジンが detachWork でその context のリソースを解放しました。これは実行の中断ではありません。中断のメッセージに現れた場合は、キャンセルと終了処理のイベントが競合したことを示します"))
	AbortPausedRaceGuard = cause("paused_race_guard", locale.T("タスクの一時停止中は、新しい実行の開始を拒否しました"),
		locale.T("タスクが一時停止の状態にあるとき、エンジンは新しい実行用の context の発行を拒否します。claim と一時停止の競合により Worker が起動し続けてしまうのを防ぐためです。受け取り済みの意図は frontier に戻ります"))

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", locale.T("ユーザーがこの回の対話を停止しました"),
		locale.T("ユーザーが停止をクリックし、この回のメイン Agent またはセッション Agent の実行を自ら中止しました。すでに生成されたアクティビティの記録は保持され、次のメッセージを続けて送れます"))
	AbortChatPausedWithTask = cause("chat_paused_with_task", locale.T("タスクの一時停止により、メイン Agent の対話を中止しました"),
		locale.T("ユーザーがタスクを一時停止したとき、実行中のメイン Agent の対話も同時にキャンセルされました。すでに生成されたアクティビティの記録は保持され、タスクを再開しても、この回のメッセージは自動では再生されません"))
	AbortChatTurnFinished = cause("chat_turn_finished", locale.T("この回の対話は正常に終了し、context を解放しました"),
		locale.T("この回の対話は正常に終了し、サーバーがその回の context のリソースを解放しています。これは実行の中断ではありません。中断のメッセージに現れた場合は、キャンセルと終了処理のイベントが競合したことを示します"))

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", locale.T("バックエンドのプロセスを終了しています"),
		locale.T("バックエンドのプロセスが SIGINT または SIGTERM を受け取り、再起動・更新・終了しています。実行中のすべての Agent はキャンセルされます。再起動後に残った running の意図は open に戻り、再実行されます"))
	AbortRunHardTimeout = cause("run_hard_timeout", locale.T("1回の実行のハードタイムアウトの保険が作動しました"),
		locale.T("1回の実行が、ソフトなウォールクロック予算と追加の猶予を超えました。モデルのリクエストまたはあるツールが長時間返らず、通常のターン境界での締めくくりを実行できなかったことを示します。中断前の最後の未返却のツール呼び出しを、重点的に確認してください"))
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", locale.T("上流の context が deadline に達しました"),
			locale.T("上流の context が deadline に達しましたが、設定した側が WithTimeoutCause で名前付きの原因を付けていません: ") + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", locale.T("キャンセルした側が名前付きの原因を付けていません"),
			locale.T("上流の context がキャンセルされましたが、キャンセルした側が context.WithCancelCause で名前付きの原因を付けていません。agent/cancelcause.go に原因を登録し、そのキャンセル箇所に組み込んでください"), true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
