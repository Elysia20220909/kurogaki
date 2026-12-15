package notify

import (
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"strings"
	"testing"
)

// hasHan は文字列に CJK 統合漢字が一つでもあれば true を返す。
// 翻訳したラベルが中国語に戻ると（回帰）、この判定が捉える。
func hasHan(s string) bool { return localetest.ChineseLeak(s) }

// assertJapanese はラベルが日本語の文字を含み、ハングルと簡体字だけの字がないことを断定する。
func assertJapanese(t *testing.T, where, got string) {
	t.Helper()
	localetest.Assert(t, where, got)
}

// TestSeverityLabelLocalized はすべての深刻度 enum が日本語ラベルになるかを検査する。
// ラベルはすべての通知チャネル（telegram・email・html・markdown・webhook・feishu・dingtalk・wecom）が
// 共有するので、一つでも中国語に戻ると全チャネルのメッセージが混在する。
func TestSeverityLabelLocalized(t *testing.T) {
	// 中国語ラベル（严重/高危/中危/低危）→ 日本語の四段階（緊急/高/中/低）。UI status.severity と揃える。
	want := map[string]string{
		"critical": locale.T("緊急"),
		"high":     locale.T("高"),
		"medium":   locale.T("中"),
		"low":      locale.T("低"),
	}
	for sev, label := range want {
		got := SeverityLabel(sev)
		assertJapanese(t, "SeverityLabel("+sev+")", got)
		if !strings.Contains(got, label) {
			t.Errorf("SeverityLabel(%q)=%q, %q を含むべきです", sev, got, label)
		}
	}
	// 未知の深刻度は原文をそのまま返す（ない値を作り出さない）。
	if got := SeverityLabel("made_up"); got != "made_up" {
		t.Errorf("未知の深刻度は原文のままであるべきです。受け取った値 %q", got)
	}
}

// TestStatusLabelLocalized は対応状態 9 種がすべて日本語になるかを検査する。
// UI status.finding 名前空間（B4a）と同じ表記でなければ、状態変更の通知と画面が食い違う。
func TestStatusLabelLocalized(t *testing.T) {
	want := map[string]string{
		"pending":        locale.T("対応待ち"),
		"in_progress":    locale.T("対応中"),
		"confirmed":      locale.T("確認済み"),
		"resolved":       locale.T("対応済み"),
		"fixed":          locale.T("修正済み"),
		"false_positive": locale.T("誤検知"),
		"ignored":        locale.T("無視"),
		"duplicate":      locale.T("重複"),
		"risk_accepted":  locale.T("リスク受容"),
	}
	for status, label := range want {
		got := StatusLabel(status)
		assertJapanese(t, "StatusLabel("+status+")", got)
		if got != label {
			t.Errorf("StatusLabel(%q)=%q, %q を期待しました", status, got, label)
		}
	}
	// 未知の状態は原文のまま返す（ないラベルを作り出さない）。
	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Errorf("未知の状態は原文のままであるべきです。受け取った値 %q", got)
	}
}

// TestItemTitlePlaceholderLocalized は名前・種類がともに空の項目の代替題名が
// 日本語のプレースホルダ（名前のない脆弱性）かを検査する。空の題名は決して出さない。
func TestItemTitlePlaceholderLocalized(t *testing.T) {
	got := Item{}.Title()
	assertJapanese(t, "Item{}.Title()", got)
	// 名前があればその名前を、種類だけあれば種類を優先する（代替ロジックが回帰していないことの確認）。
	if n := (Item{Name: "ログイン SQLi"}).Title(); n != "ログイン SQLi" {
		t.Errorf("名前を優先するロジックが壊れています。受け取った値 %q", n)
	}
	if v := (Item{VulnClass: "XSS"}).Title(); v != "XSS" {
		t.Errorf("種類で代替するロジックが壊れています。受け取った値 %q", v)
	}
}

// TestAssetLineLocalized は資産列挙の区切り・総数表記が日本語/ASCII かを検査する。
// 中国語の句読点（、）·等·个 が戻ると、通知本文に混在が生じる。
func TestAssetLineLocalized(t *testing.T) {
	// 上限以下: すべて列挙し、区切りは ASCII のカンマ。
	if got := assetLine([]string{"a.example.com", "b.example.com"}, 3); got != "a.example.com, b.example.com" {
		t.Errorf("区切りは ASCII のカンマであるべきです。受け取った値 %q", got)
	}
	// 上限超過: 先頭 limit 件 + 日本語の「ほか N件」（N は全体の件数）。
	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	if hasHan(got) {
		t.Errorf("資産の列挙に簡体字が残っています: %q", got)
	}
	if !strings.Contains(got, locale.T("ほか 5件")) {
		t.Errorf("全件数 5 を『など 5件』と表記すべきです。受け取った値 %q", got)
	}
}
