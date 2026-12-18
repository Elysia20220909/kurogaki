# 文書の目次

`docs/` の文書を、用途ごとに並べた一覧です。全体の紹介は、リポジトリの [README](../README.md) にあります。

## 使い方

- AegisLoop 利用ガイド：[日本語](guides/USER_GUIDE_JA.md) · [English](guides/USER_GUIDE.en.md)（診断、防御の検証、侵害調査の主な手順）
- AegisLoop 利用案内：[日本語](security/aegisloop.md) · [English](security/aegisloop.en.md)（実際の攻撃、ログの収集、候補ルールの改善と再実行）
- [Liminwall 診断と実際の防御検証](lab/purple-validation.md)：再検証、根拠、判定の意味と限界。
- [脆弱性に基づく侵害調査](security/cert-investigation.md)：ログの根拠の準備から AI 調査まで。
- 脆弱性の複数トラフィック証跡：[日本語](security/finding-traffic-evidence-ja.md) · [English](security/finding-traffic-evidence-en.md) · [中文](security/finding-traffic-evidence-zh.md)

## 方針と防御

- [ホワイトハット方針（AegisLoop）](security/whitehat-policy.md)：目的、許される利用と禁止事項、責任ある開示。
- 自律型 AI 攻撃の防御・検知ガイド：[日本語](security/defense.md) · [English](security/defense-en.md)
- [通信の暗号](security/transport-encryption.md)
- [出口のファイアウォール（nftables）](security/egress-firewall.md)：コンテナから外へ出る通信を、ホストの側で絞る。

## 演習環境

- [WAF・Splunk 防御検証の演習](lab/purple-lab.md)
- [公式 Splunk Attack Range のローカルインストール](lab/attack-range.md)
- [AWS 演習の準備案](lab/attack-range-aws-plan.md)
- [AWS Windows 演習と Closed-loop 接続](lab/aws-windows-loop.md)

## 開発と配布

- ローカル Docker 開発：[日本語](guides/local-development.md) · [English](guides/local-development.en.md)（初期設定、ログの収集、テスト）
- [Docker を使わない開発セットアップ](guides/dev-autosetup.md)
- ソースの配布と新しいチェックアウトの検証：[日本語](guides/release.md) · [English](guides/release.en.md)
- デプロイとそのほかのインストール方法：[日本語](guides/deployment.md) · [English](guides/deployment-en.md)。上流のイメージを使う構成、ソースからの手動ビルド、ワンクリックアップデート、リバースプロキシの後ろでのデプロイ。
- システムアーキテクチャ：[日本語](guides/architecture.md) · [English](guides/architecture-en.md)。Liminwall（土台となるプロジェクト）の全体の階層、二重グラフ構造、エンジンと意図のライフサイクル。
- [AegisLoop のソース分析と最初の実装範囲](security/aegisloop-source-analysis.md)

## 設計（[RFC 目次：日本語](rfcs/README.md) · [English](rfcs/README.en.md)）

- [RFC 0001：防御中心の構成への組み直し](rfcs/0001-defense-first.md)
- [RFC 0002：攻撃シミュレーションを許可された対象に閉じ込める](rfcs/0002-abuse-resistance.md)
- [RFC 0003：既定のビルドを防御専用にする](rfcs/0003-defense-only-build.md)
- [RFC 0004：コマンドを別のコンテナで実行し、通信の出口を絞る](rfcs/0004-command-runner.md)
- [RFC 0005：決まりを破ろうとしたタスクを隔離し、通信を段階的に絞り、エージェントの判断を試験する](rfcs/0005-task-quarantine.md)
- [RFC 0006：保存している秘密を暗号化する](rfcs/0006-secrets-at-rest.md)
- [RFC 0007：管理者パスワードのハッシュを Argon2id にする](rfcs/0007-password-hashing.md)
- [RFC 0008：耐量子計算機暗号（Post-Quantum Cryptography）アップグレード](rfcs/0008-post-quantum.md)
- [RFC 0009：Liminwall ICE — Active Intrusion Containment & Ejection](rfcs/0009-liminwall-ice.md)
- [RFC 0010：供給網の備え（SBOM・来歴証明・署名付きタグ・更新方針）](rfcs/0010-supply-chain.md)
- [RFC 0011：LIMINWALL // CONTAINMENT OPS — 封じ込め作戦室（本体内蔵ゲームモード・Phase 1 実装済み）](rfcs/0011-game-mode.md)
- [RFC 0012：Windows 端末を観測の対象に加える（第 1 段：おとりファイルと標準の監査ログ、観測のみ・変換を実装済み）](rfcs/0012-windows-endpoint-sensor.md)

## プロジェクト文書

- メンテナー案内（上流同期と翻訳ドリフト防止）：[日本語](project/MAINTAINING.md) · [English](project/MAINTAINING.en.md)
- メンテナー名簿・承認境界：[日本語](../MAINTAINERS.md) · [English](project/MAINTAINERS.en.md)
- 英語版コミュニティ文書：[CHANGELOG.en.md](project/CHANGELOG.en.md) · [CONTRIBUTING.en.md](project/CONTRIBUTING.en.md) · [CODE_OF_CONDUCT.en.md](project/CODE_OF_CONDUCT.en.md) · [SECURITY.en.md](project/SECURITY.en.md)
- ライセンス参考訳：[LICENSE.ja.md](project/LICENSE.ja.md)（法的効力はルート [LICENSE](../LICENSE) のみ）

## 検証の記録と例

- [公開演習の証跡](evidence/README.md)：日付つきの検証記録と画面の一覧。
- `examples/aegisloop/`：AegisLoop のルールと評価データの例（JSON、JSONL）。

## リポジトリ構成（役割・種類別）

| ディレクトリ | 役割 |
|---|---|
| `cmd/liminwall/` | CLI・サーバー本体のエントリーポイント |
| `internal/core/` | コア基盤（`config`・`db`・`locale`・`server`） |
| `internal/defense/` | 防御・検知検証・調査・訓練（`closedloop`・`defenseeval`・`evidence`・`game`・`investigation`・`report`・`securitysource`） |
| `internal/containment/` | 隔離・通信制御・ICE・ランナー（`containment`・`egresstest`・`guard`・`ice`・`intercept`・`launcher`・`ownercheck`・`runner`・`torpolicy`・`traffic`） |
| `internal/ai/` | マルチエージェント・LLM・道具（`agent`・`enrich`・`filetools`・`judgment`・`llmpool`・`llmrec`・`mcphttp`・`sidequestion`・`untrusted`・`webfetch`） |
| `internal/security/` | 暗号・認証・通知・自己更新（`notify`・`passwordhash`・`pqarchive`・`secretbox`・`selfupdate`） |
| `web/` | Next.js フロントエンド（ビルド時に Go バイナリへ埋め込み） |
| `deploy/` | Compose オーバーレイ（`compose/`）、補助 Dockerfile（`docker/`）、`nftables/`、`seccomp/` |
| `scripts/` | 種類別スクリプト（`ci/`・`dev/`・`release/`・`lab/`・`ops/`・`tests/`） |
| `docs/` | 種類別文書（`guides/`・`security/`・`lab/`・`project/`・`rfcs/`・`examples/`・`evidence/`） |
| `detections/` | 配布用 Sigma / Suricata ルール、ATT&CK レイヤー、IoC、ホストトリアージ、検証テスト |
| `lab/`・`skills/`・`screenshots/` | 選択式演習環境、エージェントスキル定義、日本語 UI スクリーンショット |
