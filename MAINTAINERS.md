# メンテナーと運用体制 (Maintainers)

日本語 · [English](docs/project/MAINTAINERS.en.md)

この文書は **Liminwall**（`github.com/Elysia20220909/liminwall`）の保守体制、プライマリメンテナーの責任範囲、リリース承認と署名検証の基準を定めるものです。

## メンテナー一覧

| 役割 | GitHub アカウント | 主な担当範囲 |
|---|---|---|
| Primary Maintainer / Owner | `@Elysia20220909` | アーキテクチャ設計（RFC 0001–0011）、Go バックエンド・ICE 封じ込め・PQC 署名・リリース承認 |
| Core Security & CI Maintenance | `@Elysia20220909` | 依存関係審査（Dependabot）、CodeQL / 供給網検査（`test_supply_chain.py`）、暗号・認証不変条件テスト |

## メンテナーの日常運用ルール

1. **防御中心と安全境界の維持**: 既定のビルドは常に防御専用（Defense-Only、RFC 0003）とし、攻撃シミュレーション経路を既定有効化しません。
2. **Pull Request とテストゲート**:
   - すべての変更は `main` への直接コミットではなく Pull Request と CI ゲート（`ci.yml`, `ci-go.yml`, `ci-web.yml`, `detections.yml`, `runner-isolation.yml`）を通過させます。
   - コミットとリリースタグ（`v*`）は登録済みの OpenPGP 鍵およびオフライン ML-DSA-87 署名鍵（`.github/release-signers.asc`）で署名・検証します。
3. **依存関係と脆弱性対応**:
   - Dependabot の自動 PR を定期的に審査し、CVE・供給網・Go ツールチェーンピン留め検査（`scripts/tests/test_supply_chain.py`）に合格することを確認して取り込みます。
   - 脆弱性報告の手順は [`SECURITY.md`](SECURITY.md) に従います。
4. **コンパニオンデスクトップアプリ**:
   - ネイティブ GUI クライアントは `liminwall-app`（Rust + Tauri v2）として保守しており、REST API 仕様は常に本リポジトリの Go DTO（`internal/core/server/dto.go`）を正本とします。
