
# ソース配布の検証記録 · 2026-10-09

検証したアプリケーションのソースコミットは `3379aa1` です。その後に追加したこの文書と初期インストールのキャプチャーは、検証結果を記録した資料です。既存の開発環境はコピーせず、その Git コミットを `git clone --no-local` で別のフォルダへ複製しました。

## 新しいインストール

Docker Desktop の Linux ARM64 環境で、次のように既存のアプリと、プロジェクト・イメージ・ポートを分離しました。LLM プロバイダー関連の環境変数は空にしました。

```sh
LIMINWALL_PROJECT_NAME=liminwall-release-check \
LIMINWALL_LOCAL_IMAGE=liminwall-release-check:dev \
LIMINWALL_LOCAL_PORT=18887 \
LIMINWALL_LOCAL_PROXY_PORT=18888 \
./scripts/local-start.sh
```

| 確認項目 | 実際の結果 |
|---|---|
| clone 直後の運用ファイル | `.env.local`、`.local-runtime/`、`data/`、`evidence-local/` はなし |
| 既定のサービス | Liminwall と PostgreSQL の 2 個だけを開始。すべて healthy |
| アプリとプロキシのポート | `127.0.0.1:18887`、`127.0.0.1:18888` |
| 認証の初期化状態 | `/api/auth/status` の `initialized: false` |
| 既存の記録 | タスク、脆弱性、Splunk 接続、侵害調査はそれぞれ 0 件 |
| 最初の画面 | 新しい管理者パスワードの設定画面。[実際のキャプチャー](images/05-clean-install.png) |
| 外部の実行 | 実際の LLM・Splunk の呼び出し、および脆弱性点検の実行はなし |

Juice Shop は、このインストール検証には使いませんでした。ほかの [演習キャプチャー](README.md) は、別に実行していた既存の演習環境で取得しました。

## 実行した検査

| 検査 | 結果と範囲 |
|---|---|
| `LIMINWALL_TEST_PROJECT_NAME=liminwall-release-test ./scripts/local-test.sh` | 新しい clone で上位テスト 150 件が通過。別の一時 PostgreSQL と、模擬 LLM・TLS Splunk を使用 |
| `go test ./... -count=1` | 全パッケージの、DB のないテストが通過。DB 統合の経路は上の別検査で確認 |
| `go vet ./...` | 通過 |
| `npm run build:static` | 静的ウェブのビルドと TypeScript 検査が通過 |
| `npm run check` | エラーなしで通過。既存の警告 126 件と情報 747 件は残っている |
| `python3 -I scripts/check-web-cjk.py` | 生成された HTML 32 件で、漢字の漏れは 0 件 |
| `python3 -I scripts/check-doc-links.py` | 文書内部のリンク・画像・アンカーの検査が通過 |

一般の Go 検査は、外部ネットワークを遮断し、運用 DB とホスト環境を渡さない一時コンテナで実行しました。テストの通過は、実際の侵害検知の精度や、すべてのプロバイダー・運用 SIEM との互換性を証明しません。

## 秘密と運用データの除外

- 配布候補と上流を含む過去の Git 履歴を、Gitleaks 8.30.1 と、別のキー・秘密鍵・JWT パターンの検査で検討しました。実際に使える資格情報として確認された項目はありませんでした。
- Gitleaks の既定規則から出た候補 5 件と履歴 8 件は、マスキングテストの合成文字列と、過去の UI デモの認証例でした。ファイル全体を例外にしたり、スキャナのエラーを無視して通過させたりした結果ではありません。
- 新しい配布の変更分のステージング検査では、Gitleaks の発見は 0 件でした。
- 環境ファイル、JWT キー、運用 DB とダンプ、アップロード原本のログ、結果全体のエクスポートは Git に含めていません。`.gitignore` と二つの Docker ビルド除外ファイルに、除外規則を反映しました。
- 公開画像 5 枚は、別に目視で確認しました。API キーの設定画面、管理者パスワード、接続の認証情報、原本ログの全体は含みません。

スキャナがすべての秘密を検知したり、画像のピクセルを自動検査したりするという意味ではありません。既存の開発者の秘密とデータはローカルにそのまま保存し、配布ソースとは分離します。
