# AegisLoop のソース分析と最初の実装範囲


最初の分析基準は、ローカルの Liminwall 拡張の `a530a22` です。その後に追加した独立案件・オフライン評価・実際の実行ループの接続点も、あわせて記録します。上流リポジトリの最新実装を確認した、という意味ではありません。既存の診断・防御検証・侵害調査の機能を再利用します。

## 実際の実行構造

| 役割 | 確認したソースと接続 |
|---|---|
| ウェブ・API | Next.js の静的エクスポート → Go バイナリ内蔵 UI。[`server/server.go`](../../internal/core/server/server.go) の `Handler` が、認証を適用した API を登録します。 |
| タスク実行 | [`server/engine.go`](../../internal/core/server/engine.go) の `Engine.Run` → `plannerLoop` / `workerLoop` → `Planner.Plan` / `Worker.Execute` または `ExecuteWithMessage`。 |
| メインエージェント | [`agent/mainagent.go`](../../internal/ai/agent/mainagent.go) の `MainAgent.Chat` を、タスクの対話から呼びます。計画・実行エージェントとは役割が分かれます。 |
| 計画・ツール実行 | [`agent/planner.go`](../../internal/ai/agent/planner.go)、[`agent/worker.go`](../../internal/ai/agent/worker.go) が norma の `agentcore` を使います。[`agent/tools.go`](../../internal/ai/agent/tools.go) の `ToolSet` と [`agent/tools_insert.go`](../../internal/ai/agent/tools_insert.go) のツール構成を再利用します。 |
| 診断結果 | [`agent/finding_recorder.go`](../../internal/ai/agent/finding_recorder.go) の `FindingRecorder` で、保存の責任をホストに委譲します。脆弱性・資産・トラフィックの根拠は既存の DB 構造に残ります。 |
| 防御検証 | [`server/purple_execution.go`](../../internal/core/server/purple_execution.go)、[`server/purple_upload.go`](../../internal/core/server/purple_upload.go)、[`db/purple_execution.go`](../../internal/core/db/purple_execution.go) が、再検証の実行とファイル/Splunk の収集結果をつなぎます。 |
| ログ収集 | [`investigation/parse.go`](../../internal/defense/investigation/parse.go) のファイルパーサ、[`securitysource`](../../internal/defense/securitysource/) の範囲を限った Splunk 検索を再利用します。 |
| AI 侵害調査 | [`agent/investigator.go`](../../internal/ai/agent/investigator.go) の `RunInvestigation` → Planner の仮説・計画 → Worker の照会・原文確認・観測の記録 → 再計画。攻撃ツール一式は渡しません。 |
| 実際の実行ループ | [`server/closedloop_live.go`](../../internal/core/server/closedloop_live.go) → [`db/closedloop_live.go`](../../internal/core/db/closedloop_live.go) → 既存の Liminwall 再検証。[`securitysource/closedloop_rule.go`](../../internal/defense/securitysource/closedloop_rule.go) が、実際のファイル/Splunk 監査根拠に構造化ルールを適用します。 |
| 保存・マイグレーション | [`db/db.go`](../../internal/core/db/db.go) が、内蔵の [`db/schema.sql`](../../internal/core/db/schema.sql) を起動時に適用します。既存テーブルと暗号化された認証情報を残す、追加スキーマの方式です。 |

既存の `finding_investigations` と `finding_investigation_runs` は、脆弱性の外部キーが必須です。したがって、メニューを移すだけでは、アラートやログから独立して調査を始められません。

## 再利用と追加開発

| 区分 | 範囲 |
|---|---|
| そのまま再利用 | Offensive のタスク・Planner・Worker・ツール、脆弱性とトラフィックの根拠、認証、LLM 設定、ファイルパーサ、Splunk 接続、制限された調査エンジン。 |
| 最小の修正 | 既存のウェブメニューを、統合概要・Offensive・Defensive・Closed-loop に構成。既存のダッシュボードと詳細ページのパスは維持し、Offensive の概要を別に提供。 |
| 新規 | 脆弱性なしで作る防御案件、案件ごとの不変ログスナップショットと AI 実行記録、ルール候補の別データ評価、実際の再検証の一対と観測・ルール revision、原本のエクスポート。 |

最初の実装の接続キーは `finding_id`（任意）、`case_id`（任意）、評価 iteration ID と原本の SHA-256 です。リンクは関連する根拠をつなぐものであり、そのログが実際の攻撃実行から生じた事実を自動では証明しません。

実際の実行ループは、原本の `finding_id`、baseline/current の防御 execution ID、それぞれ異なる検証 UUID と再検証の時間区間を、一緒に保存します。原本の計画・根拠とログ接続の変更状態を確認し、現在のルール revision およびログの SHA-256 に観測をつなぎます。既存 alert と、新しい再実行の同じ監査ログから計算した基準/候補の shadow 結果は、別に保存します。運用 SIEM への候補の自動配布は、この API に含まれません。

## UI の選択

既存の Next.js UI の拡張を選びます。ログイン・権限・設定・静的デプロイ・コンポーネントを再利用でき、二つのフロントエンドの認証・型・デプロイを同期するコストを避けられます。各業務の API と保存構造は分かれているので、独立したテストができます。既存の Offensive ダッシュボードは `/offensive`、統合概要は `/dashboard`、独立案件は `/defensive`、評価履歴は `/closed-loop` です。

## 今回の MVP と後続の要件

今回の実装は、**独立案件の調査、オフラインのルール改善評価、ユーザーが開始する実際の実行ループ**を提供します。実際のループは、基準の Liminwall 再検証 → 実際のファイル/Splunk 根拠 → 基準監査ログでの候補改善 → 新しい UUID での再検証 → 根拠の比較です。一つのループは二回の実行に固定し、実際のアラートとシャドウのルール一致を区別します。攻撃二回だけでは precision/recall/FPR/MTTD/MTTR を算出しません。

既存のログルール評価タブでは、候補を改善用データだけを見て生成し、同じ評価用データに基準・候補ルールをそれぞれ適用して TP/FP/TN/FN と precision/recall/FPR を計算します。反復、または同一内容の改善・評価イベントを拒否し、分母のない指標は `null` のままにします。このタブの合成例の数値を、実際の実行ループの性能数値としては使いません。

次の項目は、別の実装と検証が必要です。既存の汎用ツール実行がある、という理由で専用機能が実装済みだとはみなしません。

- コード・バイナリ分析、Scanner・Fuzzer の構造化アダプタと、実行証拠の契約。
- 正解のある脆弱性ベンチマーク、攻撃経路・PoC の再現性、診断の誤検知評価。
- Sigma・Suricata 実行エンジンを使うルール検証と、運用システムへの配布承認。
- ATT&CK coverage の分母とシナリオ範囲を明示した評価。
- 実際のアラート受信に基づく Alert Triage と運用対応 Playbook、MTTR の測定。
- 評価結果を、ポリシーと承認を経て Offensive の計画へ反映する自動化。

**扱い（2026-11-30）：上の項目は見送り、Issue にもしていません。** どこまでを製品の範囲にするか、攻撃の自動化（とくに最後の項目）にどんな制限をかけるかを、先に別途判断する必要があるためです。その判断が決まったら、項目ごとに RFC か Issue にするかを見直します。

今回のルール比較は、制限された JSON フィールドマッチャであり、Sigma・Suricata の実行を代行しません。ラベルの正しさは、アップロードした人の確認に依存します。評価用データも繰り返し見てルールを調整すると、評価情報が改善に使われるので、研究としての最終性能の主張は、使っていない別データで再検証する必要があります。

Cyber Range と Juice Shop は、別の演習対象です。製品の基本インストールは、Liminwall と PostgreSQL の二つのサービスを維持します。AWS は実際の動作を示し証跡を集めるための一時環境であり、長期のサービス基盤の運用は製品の目標と分けます。
