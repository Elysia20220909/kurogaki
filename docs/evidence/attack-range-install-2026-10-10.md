
# Attack Range 管理サービスのインストール確認 — 2026-10-10

公式 Splunk Attack Range のコミット `fc9b9e719d8835da0bbb5c20d46c52a9778d64e2` を、別の非公開パスへ取得し、公式 Dockerfile で API とウェブ UI をビルドして起動しました。[インストール・運用のコマンド](../lab/attack-range.md) に従います。既存の AegisLoop と [実際のウェブ演習環境](purple-lab-ready-2026-10-10.md) は維持しました。

## 実際の確認結果

2026-10-10 22:58 KST に、インストールしたサービスへ GET リクエストを実行しました。

| 項目 | 確認結果 |
| --- | --- |
| API | `127.0.0.1:4000`、コンテナは healthy、`/health` は healthy |
| ウェブ UI | `127.0.0.1:4321`、コンテナは healthy、テンプレートと演習一覧の画面を確認 |
| テンプレート | 公式の一覧 23 件 |
| 保存された演習設定・演習サーバ | それぞれ 0 件 |
| OpenAPI | `/openapi/openapi.json` は正常、OpenAPI 3.1.0、パス 20 件 |
| Swagger UI | 公式イメージの `/openapi/swagger` は 404。正常に提供される OpenAPI JSON で点検 |
| クラウドアカウント・サーバ | 認証は未接続、作成 0 件、シミュレーション実行 0 回 |
| 資源の使用 | API 約 97 MiB、UI 約 92 MiB。製品全体・ウェブ演習・管理コンテナは約 3.8 GiB／Docker の割り当て約 7.75 GiB |

API のメモリ上限は 1 GiB、UI は 512 MiB です。二つのサービスの専用ネットワークだけを作り、ホストの Docker ソケットや既存のクラウド認証ファイルは接続していません。既存製品のデータと LLM 接続キーはコピーしていません。

## ビルドの識別子

| イメージ | Docker image ID |
| --- | --- |
| API `aegis-attack-range-api:fc9b9e719d88` | `sha256:5c105051511ce7c17f499d9b385ea6f016926071a94b0fe946b58a04578ebd9a` |
| UI `aegis-attack-range-app:fc9b9e719d88` | `sha256:b4460d581ef54a6d35bf456e625cf001348b88ff4f9b56d15be4147b03a1ff27` |

上流のバージョン文字列の混在と、変わりうるダウンロードがあるため、ソースのコミットと実際のイメージ ID をあわせて記録しました。同じコミットの再ビルドが、同じイメージのバイト列を作るとは限りません。インストールと照会の集計全体は、Git から除外したパス `.local-runtime/attack-range/installation.json` と `doctor.json` に保存します。

## 実際の画面と範囲

テンプレート画面で、公式の AWS Windows・Linux・AD などの構成を確認しました。下の演習一覧は空です。**管理画面のインストールは、実際の Windows・Linux サーバの構築や、攻撃・検知の性能確認の証拠ではありません。**

![インストールした Attack Range の空の演習一覧](images/real-environment/03-attack-range-empty.jpg)

AWS の演習は 1 日 10 ドルの範囲で準備していますが、アカウントの SSO 接続、実際の Terraform 計画、終了手順の確認の前には、サーバを作成しません。Windows 対象のテストと AegisLoop のログ接続は、後続の段階です。
