package investigation

import "github.com/Elysia20220909/liminwall/internal/core/locale"

// BuildDefensivePlan starts with a user-selected asset/time range and evidence,
// without inventing a vulnerability. An optional finding is handled separately
// by the case snapshot and does not establish that an intrusion occurred.
func BuildDefensivePlan() Plan {
	return Plan{EngineVersion: EngineVersion, Method: locale.T("ログの根拠に基づく独立調査"), Family: "defensive",
		Summary: locale.T("選択した対象・期間の実際のログから、観測された行動と正常な代替説明を検討します。"),
		Hypotheses: []Hypothesis{
			{ID: "path_access", Title: locale.T("調査範囲のアクセス記録"), Statement: locale.T("ログに記録されたアクセスを確認します。アクセス記録だけでは、攻撃や侵害を確定しません。"), RequiredLogs: []string{locale.T("選択した対象のリクエスト・監査ログ")}, RequiredFields: []string{locale.T("時刻"), locale.T("対象"), locale.T("パスまたはイベント種別")}, Hunt: locale.T("調査の対象・期間・パスに一致するイベントを確認し、登録済みの Liminwall 検証リクエストを区別します。"), BenignAlternatives: []string{locale.T("通常のユーザー活動"), locale.T("承認済みのセキュリティ点検"), locale.T("運用・監視作業")}, NextSteps: []string{locale.T("元のイベントと承認済みの作業履歴を照合してください。")}},
			{ID: "multi_path", Title: locale.T("同一ログ出所のリクエストフロー"), Statement: locale.T("同一の出所・対象・セッションまたは送信元による、複数パスへのリクエストを検討します。同一 IP だけで同一の行為者とは断定しません。"), RequiredLogs: []string{locale.T("Web リクエスト・セッションログ")}, RequiredFields: []string{locale.T("時刻"), locale.T("対象"), locale.T("パス"), locale.T("セッションまたは送信元")}, Hunt: locale.T("同じ出所から 10 分以内に異なるパスへ届いたリクエストを確認し、通常のリソース読み込みと照合します。"), BenignAlternatives: []string{locale.T("通常のブラウザーリクエスト"), locale.T("NAT・共有プロキシ"), locale.T("承認済みの点検")}, NextSteps: []string{locale.T("セッション・アカウント・運用履歴でリクエストの流れを確認してください。")}},
			{ID: "additional_evidence", Title: locale.T("アラートと後続活動の根拠"), Statement: locale.T("アラートそのものと攻撃の成功は区別します。認証・ホスト・ネットワークの活動は、該当する元ログがある場合に確認します。"), RequiredLogs: []string{locale.T("アラートの原本"), locale.T("必要な認証・ホスト・ネットワークログ")}, RequiredFields: []string{locale.T("時刻"), locale.T("対象"), locale.T("イベント種別"), locale.T("アカウントまたはセッション")}, Hunt: locale.T("元のアラートを確認し、必要な追加ログと調査範囲を記録します。"), BenignAlternatives: []string{locale.T("検知の誤検知"), locale.T("承認済みの管理作業")}, NextSteps: []string{locale.T("存在しないログを推測せず、必要な資料を確保してください。")}},
		}, Limitations: []string{locale.T("この記録は、脆弱性診断なしで開始した独立の防御調査です。"), locale.T("静的分析は、範囲内のイベントと限定的なリクエストフローを整理するもので、侵害の有無は確定しません。"), locale.T("AI 調査は別途開始し、許可された範囲内の読み取り専用の根拠のみを使用します。")}}
}
