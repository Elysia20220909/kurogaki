package db

import (
	"context"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// 画面にだけ出るエラー文言が、日本語であることを守る。
//
// ここで確かめる文言は、HTTP の応答（server の writeErr）にだけ出て、エージェントの道具の
// 結果には返らない。エージェントにも返る文言（範囲の解析、DSL、トラフィックの証跡など）は、
// 頭脳の入力になるので原文のままにする。その分は、このテストの対象ではない。

// hasKana は、ひらがなかカタカナがあるかを返す。共通の判定（localetest）は、日本語と共通の
// 漢字だけで書かれた中国語（「目标不存在」など）を見分けられないので、かなも確かめる。
func hasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

func assertUIErrorJapanese(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: エラーを期待しましたが nil でした", name)
		return
	}
	localetest.Assert(t, name, err.Error())
	if !hasKana(err.Error()) {
		t.Errorf("%s: かながありません: %q", name, err.Error())
	}
}

// 画面の応答にだけ使う、決まったエラーの値。
func TestUIOnlySentinelErrorsLocalized(t *testing.T) {
	for name, err := range map[string]error{
		"ErrInvalidChatMentionCursor":      ErrInvalidChatMentionCursor,
		"ErrInterceptTaskDeleted":          ErrInterceptTaskDeleted,
		"ErrInterceptSessionDeleted":       ErrInterceptSessionDeleted,
		"ErrInterceptExecutionUnavailable": ErrInterceptExecutionUnavailable,
		"ErrNotificationChannelNotFound":   ErrNotificationChannelNotFound,
		"ErrSideBusy":                      ErrSideBusy,
		"ErrSideParentGone":                ErrSideParentGone,
	} {
		assertUIErrorJapanese(t, name, err)
	}
}

// 入力の検証で、DB に触る前に返るエラー。
func TestUIOnlyValidationErrorsLocalized(t *testing.T) {
	ctx := context.Background()
	d := &DB{}

	_, err := d.SearchChatMentionsPage(ctx, "no-such-kind", "", "")
	assertUIErrorJapanese(t, "SearchChatMentionsPage: 対応していない種類", err)

	_, err = d.SaveNotificationChannel(ctx, &NotificationChannel{RatePerMin: -1})
	assertUIErrorJapanese(t, "SaveNotificationChannel: 負のレート制限", err)

	role := "no-such-role"
	err = d.EditFindingTraffic(ctx, 1, 1, 1, &role, nil, false, nil)
	assertUIErrorJapanese(t, "EditFindingTraffic: 無効な用途", err)
}

// 対象の行がないときのエラー。目標・制約・通知の配信の管理画面に出る。
func TestUIOnlyNotFoundErrorsLocalized(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "画面だけに出るエラー")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	const missing = int64(1) << 60

	assertUIErrorJapanese(t, "UpdateGoalPayload", es.UpdateGoalPayload(missing, "x", ""))
	assertUIErrorJapanese(t, "DeleteGoal", es.DeleteGoal(missing))
	assertUIErrorJapanese(t, "UpdateConstraint", es.UpdateConstraint(missing, "allow", "x"))
	assertUIErrorJapanese(t, "DeleteConstraint", es.DeleteConstraint(missing))
	assertUIErrorJapanese(t, "RetryNotificationDelivery", d.RetryNotificationDelivery(context.Background(), missing))
}
