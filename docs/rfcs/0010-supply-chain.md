# RFC 0010：供給網の備え（SBOM・来歴証明・署名付きタグ・更新方針）

- 状態：承認・実装済み（2026-12-06）
- 作成：2026-12-06
- 追跡：旧開発追跡 #250
- 関連：[SECURITY.md](../../SECURITY.md)、[docs/release.md](../guides/release.md)、[MAINTAINING.md](../project/MAINTAINING.md) 9 節、[RFC 0008](0008-post-quantum.md)

## 概要

Liminwall のリリース配布物およびビルド経路における供給網リスク（CI ビルド汚染・依存スクリプト実行・署名未検証タグ・成果物改ざん）を抑えるため、以下を標準化・機械検査化します。

1. **手動適用のみの更新方針の明記（案 E）：** Liminwall は新版の**自動インストールは行いません**。画面表示時に `/api/update/check` が GitHub Releases を照会（30 分キャッシュ）しますが、ダウンロードと適用は管理者が明示的に `POST /api/update/apply` を実行したときだけ行われます。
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

## 検証済み実績（`v0.1.0`）と残る限界

- **初回正式リリース（`v0.1.0`）の往復確認完了（2026-12-10）：** `main`（`b356f32`）への OpenPGP 署名付きタグ `v0.1.0` に対し `release.yml` が `.github/release-signers.asc` で署名検証・5 プラットフォーム ZIP＋Go/Web SBOM＋`SHA256SUMS`＋ビルド来歴証明を生成し、オフライン鍵（Ed25519＋ML-DSA-87）での二重署名・公開を完了しました。全 8 来歴対象資産（ZIP 5 種・SBOM 2 種・`SHA256SUMS`）の `gh attestation verify` 合格、および公開 `v0.1.0` に対する `selfupdate.FetchLatest`＋`selfupdate.Stage`（二重署名＋SHA-256＋展開・スモークテスト）完走を確認済みです。
- **署名鍵の有効期限監視と 5 プラットフォーム実機スモーク：** `scripts/release/verify-release-tag.sh` は期限切れ・失効鍵（`EXPSIG`/`EXPKEYSIG`/`REVKEYSIG`）を拒否し、`scripts/tests/test_supply_chain.py` が `.github/release-signers.asc` の公開鍵が 90 日以内に失効しないことを CI で継続検査します。全 5 プラットフォーム（`linux-amd64`/`arm64`、`darwin-amd64`/`arm64`、`windows-amd64`）の実機スモークテストは `.github/workflows/release-smoke.yml` から随時に再実行できます。
- **Docker イメージ：** 本リポジトリのリリースワークフローは Docker イメージを発行しないため、イメージ SBOM は対象外です（`MAINTAINING.md` 9.4 節）。
