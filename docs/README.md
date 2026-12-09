# 文書の目次

`docs/` の文書を、用途ごとに並べた一覧です。全体の紹介は、リポジトリの [README](../README.md) にあります。

## 使い方

- [AegisLoop 利用ガイド](USER_GUIDE_JA.md)：診断、防御の検証、侵害調査の主な手順。
- [AegisLoop 利用案内](aegisloop.md)：実際の攻撃、ログの収集、候補ルールの改善と再実行。
- [Kurogaki 診断と実際の防御検証](purple-validation.md)：再検証、根拠、判定の意味と限界。
- [脆弱性に基づく侵害調査](cert-investigation.md)：ログの根拠の準備から AI 調査まで。
- 脆弱性の複数トラフィック証跡：[日本語](finding-traffic-evidence-ja.md) · [English](finding-traffic-evidence-en.md) · [中文](finding-traffic-evidence-zh.md)

## 方針と防御

- [ホワイトハット方針（AegisLoop）](whitehat-policy.md)：目的、許される利用と禁止事項、責任ある開示。
- 自律型 AI 攻撃の防御・検知ガイド：[日本語](defense.md) · [English](defense-en.md)
- [通信の暗号](transport-encryption.md)
- [出口のファイアウォール（nftables）](egress-firewall.md)：コンテナから外へ出る通信を、ホストの側で絞る。

## 演習環境

- [WAF・Splunk 防御検証の演習](purple-lab.md)
- [公式 Splunk Attack Range のローカルインストール](attack-range.md)
- [AWS 演習の準備案](attack-range-aws-plan.md)
- [AWS Windows 演習と Closed-loop 接続](aws-windows-loop.md)

## 開発と配布

- [ローカル Docker 開発](local-development.md)：初期設定、ログの収集、テスト。
- [Docker を使わない開発セットアップ](dev-autosetup.md)
- [ソースの配布と新しいチェックアウトの検証](release.md)
- デプロイとそのほかのインストール方法：[日本語](deployment.md) · [English](deployment-en.md)。上流のイメージを使う構成、ソースからの手動ビルド、ワンクリックアップデート、リバースプロキシの後ろでのデプロイ。
- システムアーキテクチャ：[日本語](architecture.md) · [English](architecture-en.md)。Kurogaki（土台となるプロジェクト）の全体の階層、二重グラフ構造、エンジンと意図のライフサイクル。
- [AegisLoop のソース分析と最初の実装範囲](aegisloop-source-analysis.md)

## 設計（RFC）

- [RFC 0001：防御中心の構成への組み直し](rfcs/0001-defense-first.md)
- [RFC 0002：攻撃シミュレーションを許可された対象に閉じ込める](rfcs/0002-abuse-resistance.md)
- [RFC 0003：既定のビルドを防御専用にする](rfcs/0003-defense-only-build.md)
- [RFC 0004：コマンドを別のコンテナで実行し、通信の出口を絞る](rfcs/0004-command-runner.md)
- [RFC 0005：決まりを破ろうとしたタスクを隔離し、通信を段階的に絞り、エージェントの判断を試験する](rfcs/0005-task-quarantine.md)
- [RFC 0006：保存している秘密を暗号化する](rfcs/0006-secrets-at-rest.md)
- [RFC 0007：管理者パスワードのハッシュを Argon2id にする](rfcs/0007-password-hashing.md)
- [RFC 0008：耐量子計算機暗号（Post-Quantum Cryptography）アップグレード](rfcs/0008-post-quantum.md)
- [RFC 0009：Kurogaki ICE — Active Intrusion Containment & Ejection](rfcs/0009-kurogaki-ice.md)
- [RFC 0010：供給網の備え（SBOM・来歴証明・署名付きタグ・更新方針）](rfcs/0010-supply-chain.md)
- [RFC 0011：KUROGAKI // CONTAINMENT OPS — 封じ込め作戦室（本体内蔵ゲームモード・Phase 1 実装済み）](rfcs/0011-game-mode.md)

## 検証の記録と例

- [公開演習の証跡](evidence/README.md)：日付つきの検証記録と画面の一覧。
- `examples/aegisloop/`：AegisLoop のルールと評価データの例（JSON、JSONL）。
