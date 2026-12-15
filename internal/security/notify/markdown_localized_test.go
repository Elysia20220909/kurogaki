package notify

import (
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// hanFreeItems は CJK 漢字のない項目（ASCII の件名・種類・要約）だけを作る。
// ラベルが中国語に戻ると描画結果全体に漢字が出るので、データが
// 漢字 0 のときだけ「出力全体が漢字 0」という断定がラベルの回帰を正確に捉えられる。
func hanFreeItems(n int) []Item {
	items := make([]Item, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, Item{
			FindingID: int64(i + 1),
			Name:      "login-flaw",
			VulnClass: "SQLi",
			Severity:  "high",
			Summary:   "SQL injection via q param",
			Assets:    []string{"a.example.com"},
		})
	}
	return items
}

// TestMarkdownTitleLocalized は markdown 系チャネル（dingtalk・wecom）と件名を
// 共有する feishu・html・telegram・webhook が一緒に使う markdownTitle が日本語かを
// 検査する。一つでも中国語に戻ると、この五チャネルの件名がすべて混在する。
func TestMarkdownTitleLocalized(t *testing.T) {
	// 複数件（汇总）: 「脆弱性のまとめ · 全N件」
	got := markdownTitle(Message{Batch: true, Items: hanFreeItems(3)})
	assertJapanese(t, "markdownTitle(batch)", got)
	if !strings.Contains(got, locale.T("脆弱性のまとめ")) || !strings.Contains(got, locale.T("全3件")) {
		t.Errorf("複数件のタイトルは『脆弱性のまとめ · 全3件』の形であるべきです。受け取った値 %q", got)
	}
	// 項目なし: 「脆弱性の通知」
	empty := markdownTitle(Message{})
	assertJapanese(t, "markdownTitle(empty)", empty)
	if empty != locale.T("脆弱性の通知") {
		t.Errorf("空メッセージのタイトルは『脆弱性の通知』であるべきです。受け取った値 %q", empty)
	}
}

// TestMarkdownBatchIntroLocalized はダイジェスト前文（時間窓・件数・超過の案内）が
// 日本語かを検査する。項目データは漢字 0 なので、出力に漢字が見えれば前文の
// 文言が中国語に回帰したことになる。
func TestMarkdownBatchIntroLocalized(t *testing.T) {
	items := hanFreeItems(3)

	// 時間窓あり: 「直近N分間の新規脆弱性 N件」
	win := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 3)
	if hasHan(win) {
		t.Errorf("時間窓の前文に簡体字が残っています: %q", win)
	}
	if !strings.Contains(win, locale.T("直近30分間")) || !strings.Contains(win, locale.T("新規脆弱性 3件")) {
		t.Errorf("時間窓の前文は『直近30分間の新規脆弱性 3件』の形であるべきです。受け取った値 %q", win)
	}

	// 時間窓なし: 「新規脆弱性 N件」（分間の表記なし）
	noWin := markdownBatchIntro(Message{Batch: true}, items, 3)
	if hasHan(noWin) {
		t.Errorf("前文に簡体字が残っています: %q", noWin)
	}
	if !strings.Contains(noWin, locale.T("新規脆弱性 3件")) || strings.Contains(noWin, locale.T("分間")) {
		t.Errorf("時間窓のない前文は『新規脆弱性 3件』(分間の表記なし)であるべきです。受け取った値 %q", noWin)
	}

	// 一部だけ入ったとき: 「（このメッセージには先頭の N 件のみ … 残りの N 件は次のメッセージで …）」
	trunc := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 5)
	if hasHan(trunc) {
		t.Errorf("超過の案内に簡体字が残っています: %q", trunc)
	}
	for _, want := range []string{locale.T("先頭の3件のみ"), locale.T("残りの2件"), locale.T("次のメッセージで")} {
		if !strings.Contains(trunc, want) {
			t.Errorf("超過の案内に %q があるべきです。受け取った値 %q", want, trunc)
		}
	}
}

// TestWriteItemLabelsLocalized は単件詳細の描画（markdown の 3 チャネル共有経路）の
// フィールドラベル（状態変更・種類・資産・概要）と詳細リンクが日本語かを検査する。
func TestWriteItemLabelsLocalized(t *testing.T) {
	it := Item{
		Name:       "login-flaw",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "SQL injection via q param",
		Assets:     []string{"a.example.com"},
		DetailURL:  "https://platform.example/finding/1",
		FromStatus: "pending",
		ToStatus:   "fixed",
	}
	var b strings.Builder
	writeItem(&b, it, "", true)
	got := b.String()

	assertJapanese(t, "writeItem(single)", got)
	for _, want := range []string{
		locale.T("**状態変更**: 対応待ち → 修正済み"),
		locale.T("**種類**: SQLi"),
		locale.T("**資産**: a.example.com"),
		locale.T("**概要**: SQL injection via q param"),
		locale.T("[詳細を見る](https://platform.example/finding/1)"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("単件の描画に %q があるべきです:\n%s", want, got)
		}
	}
}

// TestMarkdownBodyFooterLocalized は複数件本文の末尾にあるプラットフォーム入口リンクが
// 日本語かを検査する（HomeURL があるときだけ付く）。
func TestMarkdownBodyFooterLocalized(t *testing.T) {
	m := Message{Batch: true, HomeURL: "https://platform.example", Items: hanFreeItems(2)}
	body, kept := markdownBody(m, 0)
	if kept != 2 {
		t.Fatalf("上限なし(0)なら 2 件とも入るべきです。受け取った値 %d", kept)
	}
	if !strings.Contains(body, locale.T("[プラットフォームで全体を見る](https://platform.example)")) {
		t.Errorf("本文の末尾に『プラットフォームで全体を見る』リンクがあるべきです:\n%s", body)
	}
}
