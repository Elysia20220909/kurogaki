package server

import "testing"

// TestReporterSeedLabelsLocalized は、シードされる reporter エージェントの表示専用ラベル
// （reporterAgentName・reporterAgentDescription）が日本語のまま維持されることを守る回帰防御
// テストである。この 2 つの文字列は `agentDTO`（server_mgmt.go）によって system/agents UI にだけ描画され、
// どのエージェントの system プロンプトにも（renderSystem は key→段[A] agent.ReporterDefaultPrompt
// だけで組み立てる）、モデルベースのエージェント選択にも（reporter のトリガーは report_finding ツール呼び出しベースの
// OnToolCall・決定的）入らない純粋な UI ラベルである。そのため日本語化は BRIEF 境界 #1
// （頭脳は未翻訳）に触れない。逆に reporter の頭脳本文（agent.ReporterDefaultPrompt）
// とトリガー注入メッセージ（reporterToolCallMessage）はモデル入力なので中国語原文を保持し、
// このテストの対象ではない。日本語判定は assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0、
// intercept_archive_localized_test.go）を再利用する。[[F35]] [[G133]]
func TestReporterSeedLabelsLocalized(t *testing.T) {
	assertJapaneseError(t, "reporter_name", reporterAgentName)
	assertJapaneseError(t, "reporter_description", reporterAgentDescription)
}
