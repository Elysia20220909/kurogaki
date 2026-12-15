package report

import (
	"encoding/json"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// containsHan は文字列に簡体字だけの字（中国語）が混ざっていれば、その字と true を返す。
// 日本語と共通の漢字・かな・英字・数字・記号は引っかからない。
func containsHan(s string) (rune, bool) { return localetest.FirstLeak(s) }

func sampleFindingNode(t *testing.T) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "SQL Injection",
		"name":      "ログインフォーム SQL インジェクション",
		"severity":  "high",
		"summary":   "ログインパラメータでエラーベースの SQL インジェクションを確認しました。",
		"evidence":  map[string]string{"poc": "' OR '1'='1"},
	})
	if err != nil {
		t.Fatalf("payload の直列化に失敗しました: %v", err)
	}
	return &db.Node{ID: 1, Kind: "finding", Payload: payload}
}

func sampleDBFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:              123,
		VulnClass:       "SQL Injection",
		Name:            "ログインフォーム SQL インジェクション",
		Severity:        "high",
		Summary:         "ログインパラメータでエラーベースの SQL インジェクションを確認しました。",
		Evidence:        "' OR '1'='1",
		Status:          "confirmed",
		Report:          "詳細分析の本文。",
		CreatedAt:       time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		EvidenceVersion: 2,
		TaskDescription: "デモ対象のペネトレーションテスト",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   9,
				Role: "request",
				Note: "インジェクションペイロードの送信地点",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://sandbox.local/login",
					Status: 200,
				},
			},
		},
	}
}

// TestReportMarkdownLocalized は探索グラフのレポート（report.Markdown）の骨格が日本語で、
// 中国語の漢字がまったくないことを検証する。
func TestReportMarkdownLocalized(t *testing.T) {
	out := Markdown(Input{
		Title:       "デモ作業",
		Goal:        "サンドボックスの総点検",
		GeneratedAt: time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		AssetCounts: map[string]int{"host": 2, "url": 5},
		Findings:    []*db.Node{sampleFindingNode(t)},
	})
	if r, ok := containsHan(out); ok {
		t.Fatalf("報告書の骨格に簡体字 %q が残っています:\n%s", string(r), out)
	}
	for _, want := range []string{
		locale.T("# ペネトレーションテスト報告書: ") + "デモ作業",
		locale.T("- **タスクの目標**: ") + "サンドボックスの総点検",
		locale.T("- **作成日時**:"),
		locale.T("## 要約"),
		locale.T("- 確認された脆弱性: **1**件"),
		locale.T("## 脆弱性"),
		locale.T("**PoC / 証跡:**"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("報告書の骨格に %q がありません", want)
		}
	}
}

// TestReportMarkdownEmptyLocalized は脆弱性がないときの案内文言が日本語であることを検証する。
func TestReportMarkdownEmptyLocalized(t *testing.T) {
	out := Markdown(Input{Title: "空の作業", GeneratedAt: time.Now()})
	if r, ok := containsHan(out); ok {
		t.Fatalf("空の報告書に簡体字 %q が残っています:\n%s", string(r), out)
	}
	if !strings.Contains(out, locale.T("_今回確認された脆弱性はありません。_")) {
		t.Errorf("空の報告書の案内が日本語ではありません:\n%s", out)
	}
}

// TestFindingsMarkdownLocalized は脆弱性の要約／詳細 Markdown エクスポートの骨格と深刻度ラベルが
// 日本語で、中国語の漢字がないことを検証する。
func TestFindingsMarkdownLocalized(t *testing.T) {
	f := sampleDBFinding()
	out := FindingsMarkdown([]*db.DBFinding{f}, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsHan(out); ok {
		t.Fatalf("脆弱性要約の報告書に簡体字 %q が残っています:\n%s", string(r), out)
	}
	for _, want := range []string{
		locale.T("# 脆弱性の要約レポート"),
		locale.T("- **作成日時**:"),
		locale.T("- **脆弱性の合計**: 1件"),
		locale.T("## 要約"),
		locale.T("| 深刻度 | 件数 |"),
		locale.T("| 緊急 |"), locale.T("| 高 |"), locale.T("| 中 |"), locale.T("| 低 |"), // 深刻度ラベル（UI status.severity と同じ）
		locale.T("## 脆弱性の詳細"),
		locale.T("- **種類**: ") + "SQL Injection",
		locale.T("- **状態**: ") + "confirmed",
		locale.T("- **所属タスク**: ") + "デモ対象のペネトレーションテスト",
		locale.T("- **発見日時**:"),
		locale.T("**証跡:**"),
		locale.T("**詳細レポート:**"),
		locale.T("## 関連するトラフィック証跡"),
		locale.T("証跡のバージョン: 2、バインディング数: 1。"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("要約報告書に %q がありません", want)
		}
	}

	single := SingleFindingMarkdown(f, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsHan(single); ok {
		t.Fatalf("単件の報告書に簡体字 %q が残っています:\n%s", string(r), single)
	}
	for _, want := range []string{
		locale.T("- **深刻度**: ") + "high",
		locale.T("## 概要"),
		locale.T("## 証跡"),
		locale.T("## 詳細レポート"),
		locale.T("[リクエストメッセージ](evidence/123/9/request.http)"),
		locale.T("[レスポンスメッセージ](evidence/123/9/response.http)"),
	} {
		if !strings.Contains(single, want) {
			t.Errorf("単件の報告書に %q がありません", want)
		}
	}
}

// TestFindingsCSVLocalized は CSV エクスポートのヘッダーが日本語で、中国語の漢字がないことを検証する。
// （BOM の後ろのヘッダー行だけが日本語であればよい。データの値は原文のまま残す。）
func TestFindingsCSVLocalized(t *testing.T) {
	raw := FindingsCSV([]*db.DBFinding{sampleDBFinding()})
	out := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	header := strings.SplitN(out, "\n", 2)[0]
	if r, ok := containsHan(header); ok {
		t.Fatalf("CSV ヘッダに簡体字 %q が残っています: %s", string(r), header)
	}
	for _, col := range []string{"ID",
		locale.T("名前"), locale.T("種類"), locale.T("深刻度"), locale.T("状態"),
		locale.T("所属タスク"), locale.T("発見日時"), locale.T("概要"),
		locale.T("トラフィック証跡の件数"), locale.T("トラフィック証跡 ID")} {
		if !strings.Contains(header, col) {
			t.Errorf("CSV ヘッダに %q 列がありません: %s", col, header)
		}
	}
}
