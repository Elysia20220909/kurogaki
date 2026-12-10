# RFC 0010：供給網の備え（SBOM・来歴証明・署名付きタグ・更新方針）

- 状態：承認・実装済み（2026-12-06）
- 作成：2026-12-06
- 追跡：旧開発追跡 #250
- 関連：[SECURITY.md](../../SECURITY.md)、[docs/release.md](../guides/release.md)、[MAINTAINING.md](../project/MAINTAINING.md) 9 節、[RFC 0008](0008-post-quantum.md)

## 概要

Kurogaki のリリース配布物およびビルド経路における供給網リスク（CI ビルド汚染・依存スクリプト実行・署名未検証タグ・成果物改ざん）を抑えるため、以下を標準化・機械検査化します。

1. **手動適用のみの更新方針の明記（案 E）：** Kurogaki は新版の**自動インストールは行いません**。画面表示時に `/api/update/check` が GitHub Releases を照会（30 分キャッシュ）しますが、ダウンロードと適用は管理者が明示的に `POST /api/update/apply` を実行したときだけ行われます。
2. **リリースビルド経路の堅牢化（案 E）：**
   - `build.sh` と `update.sh` の `npm ci` に `--ignore-scripts` を付与し、依存パッケージの postinstall スクリプト実行を遮断します。
   - `.github/workflows/release.yml`（`contents: write` 権限）では `setup-go`（`cache: false`）および `setup-node` のキャッシュを完全に無効化し、PR 側のキャッシュ汚染がリリースジョブへ混入する経路を閉じます。
   - 全ワークフローの `uses:` を 40 桁コミット SHA 固定とし、`scripts/tests/test_supply_chain.py` で機械的に検証します。
3. **SBOM 生成と 2 段階オフライン署名による保護（案 A）：**
   - `release.yml` でフロントエンド CycloneDX SBOM（`sbom-web.cdx.json`、`npm sbom --sbom-format=cyclonedx --omit=dev`）および Go モジュール依存一覧（`sbom-go.json`、`go list -m -json all`）を標準ツールのみで生成し、5 プラットフォームの ZIP と共に `SHA256SUMS` に収めます。
   - オフライン鍵による `scripts/release/sign-release.sh` の Ed25519（`SHA256SUMS.sig`）＋ ML-DSA-87（`SHA256SUMS.mldsa87.sig`、RFC 0008）署名が ZIP と SBOM の双方を覆います。`selfupdate/sbom_sums_test.go` で SBOM 行混在時の ZIP 照合互換と 1 バイト改ざん拒否を検証します。
4. **署名付きタグ検証（案 D）：**
   - `scripts/release/verify-release-tag.sh` が `.github/release-signers`（OpenSSH `allowed_signers` 形式）および `.github/release-signers.asc`（OpenPGP 公開鍵ブロック）の双方に対応し、いずれかに公開鍵が登録されると `release.yml` 冒頭で `git verify-tag` を強制します（隔離一時 `GNUPGHOME` で `GOODSIG` + `VALIDSIG` を検査し、秘密鍵混入や未署名タグをフェイルクローズで拒否）。
5. **ビルド来歴証明（案 B）：**
   - `release.yml` に 40 桁 SHA 固定の `actions/attest-build-provenance`（`id-token: write`, `attestations: write`）を追加し、公開リポジトリ上の全 ZIP・SBOM・`SHA256SUMS` に対して `gh attestation verify` で第三者検証できる来歴証明を付与します。

## 障害時の振る舞いと復旧

- リリースワークフローは常に**下書き（`--draft`）**で止まるため、タグ検証・SBOM 生成・整合性検査・来歴証明のいずれかが失敗したビルドは公開されません（fail-closed）。
- 適用済みの更新で障害が起きた場合、管理者は `/api/update/rollback` または自動ロールバック（`selfupdate/bootstrap.go`）で直前の版へ復旧できます。

## 未確認（UNTESTED）と残る限界

- **初回正式リリース（`v0.1.0`）向け運用状態：** `.github/release-signers.asc` にメンテナーの OpenPGP 公開鍵を登録済みです（`scripts/tests/test_supply_chain.py`・`scripts/release/verify-release-tag.sh`・`selfupdate/sbom_sums_test.go` で自動検証）。`v0.1.0` タグ発行後に `release.yml`・オフライン二重署名・`gh attestation verify` の往復確認を記録します。
- **Docker イメージ：** 本リポジトリのリリースワークフローは Docker イメージを発行しないため、イメージ SBOM は対象外です（`MAINTAINING.md` 9.4 節）。
