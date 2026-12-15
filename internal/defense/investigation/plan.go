package investigation

import (
	"regexp"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// BuildPlan uses documented templates. Finding text only selects a family; it
// cannot issue instructions, introduce new URLs, or establish an attack fact.
func BuildPlan(f FindingContext) Plan {
	text := strings.ToLower(f.Name + " " + f.VulnClass + " " + f.Summary)
	family := "generic"
	switch {
	case containsAny(text, "ssrf", "server-side request", "サーバー側リクエスト", "サーバーサイドリクエスト", "サーバサイドリクエスト"):
		family = "ssrf"
	case containsAny(text, "remote code", "command injection", "コード実行", "コマンド実行", "コマンドインジェクション", "コマンド注入") || regexp.MustCompile(`\brce\b`).MatchString(text):
		family = "code_execution"
	case containsAny(text, "authentication", "credential", "認証回避", "認証バイパス", "認証失敗", "アカウント乗っ取り", "アカウント奪取", "brute force"):
		family = "authentication"
	case containsAny(text, "information", "disclosure", "exposure", "directory", "listing", "情報漏えい", "情報漏洩", "情報露出", "ファイル露出", "ディレクトリリスティング", "/ftp"):
		family = "information_exposure"
	}
	refs := []Reference{
		{Title: locale.T("CTID 脆弱性マッピング方法論"), URL: "https://ctid.mitre.org/mappings/about/methodology/cve-methodology/"},
		{Title: "NIST SP 800-61r3", URL: "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf"},
	}
	base := Hypothesis{ID: "path_access", Title: locale.T("脆弱なパスへのアクセスの痕跡"), Statement: locale.T("脆弱なパスが調査期間中にリクエストされた可能性があります。アクセス記録だけでは、悪用の成否や侵害を確定しません。"), Preconditions: []string{locale.T("調査当時も、その資産・パスに脆弱性が存在していたかを確認する")}, RequiredLogs: []string{locale.T("Web サーバーまたはリバースプロキシのリクエストログ")}, RequiredFields: []string{locale.T("時刻"), locale.T("対象資産"), locale.T("リクエストパス")}, Hunt: locale.T("選択した資産・期間・パスに一致するリクエストを探し、既知の Liminwall 検証リクエストは別に表示します。"), BenignAlternatives: []string{locale.T("管理者・ユーザーによる通常のアクセス"), locale.T("承認済みの脆弱性点検"), locale.T("検索エンジンや監視のリクエスト")}, NextSteps: []string{locale.T("当時の公開状況とアクセス制御設定を確認する"), locale.T("元のリクエストのメソッド・セッション・応答を、承認済みの点検スケジュールと照合する")}, References: refs}
	hs := []Hypothesis{base}
	switch family {
	case "information_exposure":
		hs = append(hs, Hypothesis{ID: "multi_path", Title: locale.T("複数の下位ファイルへのリクエストフロー"), Statement: locale.T("同一のログ出所の同一セッションまたは送信元から、短時間に複数の下位パスがリクエストされた可能性があります。同一 IP は同一の攻撃者を意味しません。"), Preconditions: []string{locale.T("対象パスに複数のファイルまたは下位リソースが存在する"), locale.T("セッションまたは送信元フィールドが、実際のリクエストログに存在する")}, RequiredLogs: []string{locale.T("パスごとの Web リクエストログ"), locale.T("送信完了・応答バイト数のログ")}, RequiredFields: []string{locale.T("時刻"), locale.T("リクエストパス"), locale.T("セッションまたは送信元"), locale.T("対象資産")}, Hunt: locale.T("同一のファイル出所・セッション（なければ送信元）から、10 分以内に異なる下位パスが 2 個以上観測されるかを確認します。アラートの重複はリクエスト数として数えません。"), BenignAlternatives: []string{locale.T("通常のブラウザーによる複数リソースの読み込み"), locale.T("共有プロキシ・NAT"), locale.T("許可された収集・バックアップ作業")}, NextSteps: []string{locale.T("リクエストされたファイルの内容と機微度を確認する"), locale.T("送信完了・バイト数・認証状態を確認し、実際の配信範囲を判断する")}, References: refs}, Hypothesis{ID: "exposed_credentials", Title: locale.T("公開された情報の後続での悪用の有無"), Statement: locale.T("公開されたファイルに、当時有効だった認証情報が実際に含まれていた場合は、そのアカウントの後続での利用を調査する必要があります。"), Preconditions: []string{locale.T("公開されたファイルの実際の内容から認証情報を確認する"), locale.T("その認証情報が調査当時に有効だったかを確認する"), locale.T("アカウント識別子と認証ログを確保する")}, RequiredLogs: []string{locale.T("当時のファイル内容または保存されたコピー"), locale.T("認証・アカウント監査ログ")}, RequiredFields: []string{locale.T("アカウント"), locale.T("認証時刻"), locale.T("認証結果"), locale.T("セッション"), locale.T("送信元")}, Hunt: locale.T("確認されたアカウントを基準に、ログインと権限変更を照合します。情報の公開や同じ IP だけでは、アカウント乗っ取りを推定しません。"), BenignAlternatives: []string{locale.T("アカウント所有者による通常の利用"), locale.T("すでに破棄済みのサンプル認証情報")}, NextSteps: []string{locale.T("ファイルの保存コピーと認証ログを確保する"), locale.T("アカウント担当者に、活動が承認されたものかを確認する")}, References: refs})
	case "authentication":
		hs = append(hs, Hypothesis{ID: "account_misuse", Title: locale.T("認証回避・アカウント利用の調査"), Statement: locale.T("認証の脆弱性が実際に悪用された場合、通常の認証フローとは異なるセッション発行・権限使用の痕跡が残っている可能性があります。"), Preconditions: []string{locale.T("脆弱な認証パスと必要な条件を確認する"), locale.T("アカウント・セッションの監査ログを確保する")}, RequiredLogs: []string{locale.T("認証の成功・失敗ログ"), locale.T("セッション発行および権限変更のログ")}, RequiredFields: []string{locale.T("アカウント"), locale.T("セッション"), locale.T("時刻"), locale.T("認証結果"), locale.T("権限")}, Hunt: locale.T("脆弱なパスへのリクエストとアカウント活動を、実際のセッション・アカウント識別子で照合し、承認の有無を確認します。"), BenignAlternatives: []string{locale.T("通常のログイン再試行"), locale.T("SSO・サービスアカウントの活動")}, NextSteps: []string{locale.T("認証ログを確保したうえで、アカウント担当者に確認する"), locale.T("権限変更の承認記録を照合する")}, References: refs})
	case "code_execution":
		hs = append(hs, Hypothesis{ID: "host_execution", Title: locale.T("後続プロセス・永続化の痕跡の調査"), Statement: locale.T("サーバー上でコードが実際に実行された場合は、Web プロセスの子プロセスと、ファイル・ネットワークの活動を調査する必要があります。"), Preconditions: []string{locale.T("実行条件と影響を受けるサーバーを確認する"), locale.T("ホスト監査または EDR の資料を確保する")}, RequiredLogs: []string{locale.T("EDR・プロセス生成ログ"), locale.T("ファイル変更・ネットワーク接続ログ")}, RequiredFields: []string{locale.T("ホスト"), locale.T("プロセス ID"), locale.T("親プロセス"), locale.T("コマンドライン"), locale.T("時刻")}, Hunt: locale.T("Web プロセスの子プロセスと、ファイル・外部接続を、ホスト識別子で照合します。HTTP 応答だけでは、コード実行の成功を確定しません。"), BenignAlternatives: []string{locale.T("アプリケーションによる通常の外部コマンド実行"), locale.T("デプロイ・バックアップ・管理作業")}, NextSteps: []string{locale.T("EDR・ホストの原本証跡を確保する"), locale.T("デプロイおよび管理者の作業履歴を照合する")}, References: refs})
	case "ssrf":
		hs = append(hs, Hypothesis{ID: "server_egress", Title: locale.T("サーバー側の後続リクエストの調査"), Statement: locale.T("サーバー側リクエストの誘導が実際に発生した場合は、サーバーから出た接続と、リクエスト先の記録を調査できます。"), Preconditions: []string{locale.T("脆弱なリクエストとサーバー識別子を確認する"), locale.T("サーバー発信の接続資料を確保する")}, RequiredLogs: []string{locale.T("サーバーの DNS・プロキシ・ネットワーク送信ログ"), locale.T("リクエスト先サービスのアクセスログ")}, RequiredFields: []string{locale.T("発信元ホスト"), locale.T("宛先"), locale.T("時刻"), locale.T("リクエスト ID またはプロセス")}, Hunt: locale.T("入力リクエストとサーバーの送信イベントを、リクエスト ID・プロセス・時間で照合します。時間的な近さだけでは、因果関係を確定しません。"), BenignAlternatives: []string{locale.T("通常の URL プレビュー・Webhook"), locale.T("定期的なサーバー間通信")}, NextSteps: []string{locale.T("送信および宛先の監査ログを確保する"), locale.T("機微な対象の実際の応答・アクセス制御を確認する")}, References: refs})
	default:
		hs = append(hs, Hypothesis{ID: "impact_review", Title: locale.T("脆弱性の影響と後続行動の手動調査"), Statement: locale.T("現在の分類からは、後続の攻撃を断定できません。脆弱性の成立条件と影響を確認したうえで、必要なログを選択します。"), Preconditions: []string{locale.T("脆弱性の実際の成立条件と、当時の資産の状態を確認する")}, RequiredLogs: []string{locale.T("アプリケーション監査ログ"), locale.T("影響に応じた認証またはホストのログ")}, RequiredFields: []string{locale.T("資産"), locale.T("時刻"), locale.T("リクエスト・セッション・アカウント識別子")}, Hunt: locale.T("観測されたリクエストと実際の影響の関連を確認できる資料を確保します。"), BenignAlternatives: []string{locale.T("通常機能の利用"), locale.T("承認済みのテスト")}, NextSteps: []string{locale.T("脆弱性の影響範囲を確認する"), locale.T("必要なログとフィールドを具体化する")}, References: refs})
	}
	return Plan{EngineVersion: EngineVersion, Method: locale.T("根拠に基づく条件付き調査テンプレート"), Family: family, Summary: locale.T("想定される攻撃経路と、観測された行動を分けて調査します。後続の悪用は、成立条件と別の証跡がある場合にのみ判断します。"), Hypotheses: hs, Limitations: []string{locale.T("この計画は脆弱性の分類に合わせた調査テンプレートであり、LLM による分析や実際の侵害判定ではありません。"), locale.T("脆弱性の発見時点と、過去の脆弱な状態は異なる場合があります。"), locale.T("自動分析が扱うのは、対象・パスへのアクセスと、限定的な複数パスのリクエストフローです。認証・ホスト・送信の相関分析は、手動での確認が必要です。")}}
}
func containsAny(s string, values ...string) bool {
	for _, v := range values {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}
