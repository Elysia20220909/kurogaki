package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F3b(update.go): セルフアップデートエンドポイントのユーザー向け文言が日本語であることを守る回帰テスト。
// フロントエンド（system/settings の update-card）が progress.message・reason・writeErr の本文をそのまま
// 描画するので、この文言が中国語に戻るとアップデート画面に中国語のトーストと進行メッセージが再び出る。
// assertJapaneseError・decodeErrorField ヘルパーは、先行する F3b テストファイル（同じ package server）から再利用する。

func TestUpdateMessageConstantsLocalized(t *testing.T) {
	assertJapaneseError(t, "updateMsgPreparing", updateMsgPreparing)
	assertJapaneseError(t, "updateMsgFailed", updateMsgFailed)
	assertJapaneseError(t, "updateMsgStaged", updateMsgStaged)
	assertJapaneseError(t, "updateErrInProgress", updateErrInProgress)
	assertJapaneseError(t, "updateErrRollbackInProgress", updateErrRollbackInProgress)

	// 書式文字列の定数は、プレースホルダーを埋めてから検査する（%q/%s が置換され、漢字は 0）。
	notRelease := fmt.Sprintf(updateErrNotReleaseFmt, "v0.0.0-dev")
	assertJapaneseError(t, "updateErrNotReleaseFmt", notRelease)
	if !strings.Contains(notRelease, "v0.0.0-dev") {
		t.Fatalf("updateErrNotReleaseFmt: バージョンのプレースホルダが置換されていません: %q", notRelease)
	}
	latest := fmt.Sprintf(updateErrAlreadyLatestFmt, "v1.2.3")
	assertJapaneseError(t, "updateErrAlreadyLatestFmt", latest)
	if !strings.Contains(latest, "v1.2.3") {
		t.Fatalf("updateErrAlreadyLatestFmt: バージョンのプレースホルダが置換されていません: %q", latest)
	}
}

// begin/finish が SSE で出す進行メッセージが日本語の定数に設定されるかを、実際のコード経路で確認する。
// グローバルな updHub の汚染を避けるため、ローカルインスタンスを使う（DB・ネットワークは不要）。
func TestUpdateProgressMessagesLocalized(t *testing.T) {
	h := &updateHub{subs: map[chan updateProgress]struct{}{}}

	if !h.begin("v1.2.3") {
		t.Fatal("begin は最初の呼び出しで true であるべきです")
	}
	cur, running := h.snapshot()
	if !running {
		t.Fatal("begin の後は running であるべきです")
	}
	if cur.Message != updateMsgPreparing {
		t.Fatalf("準備中メッセージが一致しません: %q", cur.Message)
	}
	if h.begin("v1.2.4") {
		t.Fatal("進行中なら begin は false であるべきです")
	}

	h.finish(errors.New("ダウンロード失敗"))
	cur, running = h.snapshot()
	if running {
		t.Fatal("finish の後は running が解除されるべきです")
	}
	if cur.Message != updateMsgFailed {
		t.Fatalf("失敗メッセージが一致しません: %q", cur.Message)
	}

	h.finish(nil)
	cur, _ = h.snapshot()
	if cur.Message != updateMsgStaged {
		t.Fatalf("準備完了メッセージが一致しません: %q", cur.Message)
	}
}

// updateRollback の「進行中のためロールバック不可」409 応答が日本語かを、DB なしの実際の HTTP で確認する。
func TestUpdateRollbackInProgressLocalized(t *testing.T) {
	updHub.mu.Lock()
	prev := updHub.running
	updHub.running = true
	updHub.mu.Unlock()
	defer func() {
		updHub.mu.Lock()
		updHub.running = prev
		updHub.mu.Unlock()
	}()

	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/update/rollback", nil)
	rec := httptest.NewRecorder()
	s.updateRollback(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("ステータスコード 409 を期待、実際 %d (本文 %s)", rec.Code, rec.Body.Bytes())
	}
	msg := decodeErrorField(t, rec.Body.Bytes())
	assertJapaneseError(t, "updateRollback 進行中 409", msg)
	if msg != updateErrRollbackInProgress {
		t.Fatalf("ロールバック拒否の文言が一致しません: %q", msg)
	}
}
