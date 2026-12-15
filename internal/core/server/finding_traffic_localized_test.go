package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// finding_traffic.go の利用者に見える HTTP エラー応答の文言を日本語のまま保つ回帰防御
// テストである。日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を
// 再利用する。四つの文言を返す経路（findingTrafficAccess・bindFindingTraffic・
// editFindingTraffic）はすべて s.m.pg.GetFinding（DB）ゲートの後ろなので、DB のないこのホストでは
// 最後まで動かせず、定数そのものをピンする（goals_api・notify_api の DB ゲート
// 経路と同じやり方）。誰かがこのリテラルを中国語に戻すと、このテストは失敗する。
//
// readEvidencePreview の errors.New（offset/length の検証）・バイナリ本文のプレースホルダと
// roTool("get_finding_traffic") のツール説明は、エージェントツールの結果として戻る頭脳
// 入力なので、意図的に原文（中国語）を保ち、このテストの断言対象ではない。
func TestFindingTrafficErrorsLocalized(t *testing.T) {
	for _, c := range []struct {
		label, msg string
	}{
		{"inherited_readonly", errFindingTrafficInheritedReadonly},
		{"select_required", errFindingTrafficSelectRequired},
		{"version_required", errFindingTrafficVersionRequired},
		{"binding_ids_required", errFindingTrafficBindingIDsRequired},
	} {
		assertJapaneseError(t, c.label, c.msg)
	}
}

// evidenceError（HTTP の応答）は、エージェントにも返る証跡のエラーを、画面には日本語で出す。
// 同じエラーの Error()（エージェントの道具の結果）は原文のまま変えない。DB は使わない。
func TestEvidenceErrorShowsJapaneseWhileAgentTextStays(t *testing.T) {
	_, negativeErr := readEvidencePreview(nil, db.TrafficEvidenceSnapshot{}, "response", -1, 0)
	for _, c := range []struct {
		label  string
		err    error
		status int
		agent  string
	}{
		{"finding_not_found", fmt.Errorf("bind: %w", db.ErrFindingNotFound), 404, "bind: 漏洞不存在"},
		{"evidence_not_found", db.ErrEvidenceNotFound, 404, "流量证据不存在"},
		{"evidence_conflict", db.ErrEvidenceConflict, 409, "流量证据已变更，请刷新后重试"},
		{"offset_negative", negativeErr, 422, "offset / length 不能为负数"},
		{"offset_beyond", errEvidenceOffsetBeyond, 422, "offset 超出正文长度"},
	} {
		if c.err == nil {
			t.Fatalf("%s: エラーを期待しましたが nil でした", c.label)
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.label, got, c.agent)
		}
		w := httptest.NewRecorder()
		evidenceError(w, c.err)
		if w.Code != c.status {
			t.Errorf("%s: status = %d, want %d", c.label, w.Code, c.status)
		}
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: 応答が JSON ではありません: %v", c.label, err)
		}
		assertJapaneseError(t, c.label, body.Error)
		if !containsKana(body.Error) {
			t.Errorf("%s: 画面の文言にかながありません: %q", c.label, body.Error)
		}
	}
}

// investigationError の 404 も、脆弱性が見つからないときは画面に日本語を出す。
func TestInvestigationErrorShowsJapaneseForFindingNotFound(t *testing.T) {
	w := httptest.NewRecorder()
	investigationError(w, db.ErrFindingNotFound)
	if w.Code != 404 {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	assertJapaneseError(t, "investigation_finding_not_found", body.Error)
	if body.Error == db.ErrFindingNotFound.Error() {
		t.Fatalf("画面に原文がそのまま出ています: %q", body.Error)
	}
}

// containsKana は、ひらがなかカタカナがあるかを返す。共通の判定（localetest）は、日本語と
// 共通の漢字だけで書かれた中国語（「漏洞不存在」など）を見分けられないので、かなも確かめる。
func containsKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}
