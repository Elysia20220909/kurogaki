package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// task_control.go のタスク・意図の制御 API エラー応答を日本語のまま維持する回帰防御テストである。
// 日本語判定は F3a の assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を、応答本文の抽出は
// task_categories テストの decodeErrorField を再利用する（同じ package server）。

// TestTaskControlErrorConstantsLocalized は、制御応答の定数 10 種がすべて日本語であることを
// 断言する。意図の制御経路（applyIntentControl）は最初の行で t.Store.GetNode（DB）を通らなければ
// 到達しないので、DB のないこのホストでは最後まで駆動できず、その 6 種は定数そのものを断言する
// （intent_intervention・goals_api の先例）。タスク制御・バッチ経路は、下の 2 つのテストが実際の
// 関数実行と HTTP 応答本文まで確認する。
func TestTaskControlErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"task_deleting":          errTaskCtrlDeleting,
		"task_terminal_pause":    errTaskCtrlTerminalPause,
		"task_already_paused":    errTaskCtrlAlreadyPaused,
		"batch_size":             errTaskCtrlBatchSizeFmt,
		"intent_inherited":       errIntentCtrlInheritedReadonly,
		"intent_only_running":    errIntentCtrlOnlyRunningPause,
		"intent_only_paused":     errIntentCtrlOnlyPausedResume,
		"intent_state_conflict":  errIntentCtrlStateConflictFmt,
		"intent_only_deletable":  errIntentCtrlOnlyDeletable,
		"intent_reason_required": errIntentCtrlReasonRequired,
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestTaskControlApplyResponsesLocalized は、DB・エンジン状態を通らずに終わる pause 制御
// 経路を applyTaskControl で実際に実行し、定数が戻りエラーに実際に載る接続を
// 確認する。3 つの分岐はどれも s.m.Task（マップ参照）→ 削除の壁 → t.lifecycleSnapshot()（インメモリの
// フィールド Status/Paused を直接読む）の順なので、tasks マップにタスク 1 つと空の Engine があれば
// Store・DB なしで動く。成功経路（実際の一時停止）は ApplyTaskPause（DB）を通るので
// ここでは駆動しない — エラー分岐はどれもその前に返る。
func TestTaskControlApplyResponsesLocalized(t *testing.T) {
	// 終了状態のタスク: isTerminalStatus(done) 分岐。
	terminalServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "done"}
		return &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}, tk
	}
	// すでに一時停止した実行中タスク: lifecycle.Paused 分岐。
	pausedServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "running", Paused: true}
		return &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}, tk
	}
	// 削除の壁が立ったタスク: IsDeleting 分岐。
	deletingServer := func() (*Server, *Task) {
		tk := &Task{ID: "1", Status: "running"}
		s := &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}
		s.engine.deleting.Store("1", true)
		return s, tk
	}

	cases := []struct {
		name  string
		setup func() (*Server, *Task)
		want  string
	}{
		{"terminal", terminalServer, errTaskCtrlTerminalPause},
		{"already-paused", pausedServer, errTaskCtrlAlreadyPaused},
		{"deleting", deletingServer, errTaskCtrlDeleting},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, tk := c.setup()
			_, err := s.applyTaskControl(tk, "pause")
			if err == nil {
				t.Fatalf("エラーを期待しましたが nil が返されました")
			}
			if err.Error() != c.want {
				t.Fatalf("返されたエラー = %q, 期待 = %q", err.Error(), c.want)
			}
			assertJapaneseError(t, c.name, err.Error())
		})
	}
}

// TestControlTasksBatchResponsesLocalized は、バッチ制御エンドポイントの応答本文を実際の
// HTTP で検査する。① 空の task_ids は s.m に触れる前に writeErr で 400 + サイズエラーを出すので
// &Server{} でも到達する。② 終了状態のタスク 1 つをバッチ pause すると 200 の items[].error に
// タスク制御エラーがそのまま載り、applyTaskControl のエラーがバッチ JSON まで伝播する接続を
// 確認する。
func TestControlTasksBatchResponsesLocalized(t *testing.T) {
	t.Run("size-error", func(t *testing.T) {
		s := &Server{}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/control",
			strings.NewReader(`{"task_ids":[],"action":"pause"}`))
		rec := httptest.NewRecorder()
		s.controlTasksBatch(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("ステータスコード = %d, 期待 = 400 (本文 %q)", rec.Code, rec.Body.String())
		}
		got := decodeErrorField(t, rec.Body.Bytes())
		want := fmt.Sprintf(errTaskCtrlBatchSizeFmt, maxBatchControlIDs)
		if got != want {
			t.Fatalf("応答文言 = %q, 期待 = %q", got, want)
		}
		if !strings.Contains(got, "100") {
			t.Fatalf("上限 100 が文言に反映されていません: %q", got)
		}
		assertJapaneseError(t, "size-error", got)
	})

	t.Run("item-error-surfaces", func(t *testing.T) {
		tk := &Task{ID: "1", Status: "done"}
		s := &Server{m: &Manager{tasks: map[string]*Task{"1": tk}}, engine: &Engine{}}
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/control",
			strings.NewReader(`{"task_ids":["1"],"action":"pause"}`))
		rec := httptest.NewRecorder()
		s.controlTasksBatch(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("ステータスコード = %d, 期待 = 200 (本文 %q)", rec.Code, rec.Body.String())
		}
		var out struct {
			Items []struct {
				ID    string `json:"id"`
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("応答 JSON の解析に失敗しました: %v (本文 %q)", err, rec.Body.String())
		}
		if len(out.Items) != 1 {
			t.Fatalf("items の件数 = %d, 期待 = 1", len(out.Items))
		}
		if out.Items[0].OK || out.Items[0].Error != errTaskCtrlTerminalPause {
			t.Fatalf("items[0] = %+v, error の期待 = %q", out.Items[0], errTaskCtrlTerminalPause)
		}
		assertJapaneseError(t, "item-error", out.Items[0].Error)
	})
}

// TestIntentStateConflictWrapsSentinel は、意図の状態衝突の文言が日本語でありながら %w で
// db.ErrIntentStateConflict をそのまま包み、errors.Is の識別が壊れないことを確認する。
// enum 値 paused は原文のまま保持されなければならない。
func TestIntentStateConflictWrapsSentinel(t *testing.T) {
	err := fmt.Errorf(errIntentCtrlStateConflictFmt, db.ErrIntentStateConflict)
	if !errors.Is(err, db.ErrIntentStateConflict) {
		t.Fatalf("errors.Is(.., ErrIntentStateConflict) = false, %%w のラップが壊れています: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "paused") {
		t.Fatalf("enum paused が文言に残っていません: %q", err.Error())
	}
	assertJapaneseError(t, "state-conflict", err.Error())
}
