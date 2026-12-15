## 概要

<!-- 何を、なぜ変えたかを書いてください。関係する Issue があれば `Closes #123` のように書きます。 -->

## 変更の種類

- [ ] 不具合の修正
- [ ] 機能の追加・改善
- [ ] 文書・ローカライズ
- [ ] 検知ルール・検知テスト
- [ ] 依存関係・ビルド・CI
- [ ] リファクタリング・テストのみ

## 検証

<!-- 実際に実行したものに印を付け、実行しなかったものは理由を書いてください。 -->

- [ ] Go：`go build`、`go vet`、`go test`（パッケージは `$(./scripts/ci/go-packages.sh)` で指定）
- [ ] Go の DB 統合テスト：変更したパッケージを、`LIMINWALL_PG_DSN` を渡して、パッケージごとに新しい DB で実行した
- [ ] web：`cd web && npm run build:static`（TypeScript の型検査を含む）
- [ ] 文書：`python3 -I scripts/ci/check-doc-links.py`
- [ ] UI を変えた場合は、変更前後のスクリーンショットを添付した

## チェック

- [ ] 利用者向けの変更なら、[CHANGELOG.md](../blob/main/CHANGELOG.md) の `[Unreleased]` に 1 行を足した
- [ ] 利用者に見える文言は日本語で、サーバー側は `locale.T` を使っている
- [ ] 秘密情報（API キー、パスワード、トークン、診断対象の機密情報）を含めていない
- [ ] 許可の範囲を超えた攻撃を助長する変更ではない（[CONTRIBUTING.md](../blob/main/CONTRIBUTING.md) の「使用の範囲と法的責任」）
