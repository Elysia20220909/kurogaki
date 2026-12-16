# ソースの配布と新しいチェックアウトの検証

> **日本語** · [English](release.en.md)


配布の単位は、このリポジトリのソースと文書です。既定の実行は、`deploy/docker/Dockerfile.local` でソースをビルドし、`deploy/compose/local.yml` で **Liminwall と PostgreSQL** を起動します。公開されていない上流の ARTEX イメージ、開発者の API キー、既存の運用 DB は不要です。Juice Shop は画面の証跡を作るときに別に使った演習対象であり、製品の基本配布には含まれません。

[利用ガイド](USER_GUIDE_JA.md) と、自ら行った診断・防御検証・侵害調査のキャプチャ 7 枚を、あわせて提供します。GitHub にはソースと `docs/` を一緒に置かないと画像が表示されません。ZIP だけを置く代わりに、圧縮の中のソースをリポジトリへ反映し、コミットとプッシュはリポジトリの所有者が行います。今回の配布で確認した範囲は [最新の配布検証記録](../evidence/release-guide-validation-2026-10-11.md)（韓国語）にあります。

## 初めて受け取る人の実行順

1. リポジトリを clone するか、ソースの圧縮を取得して展開します。
2. Docker Desktop または Docker Engine と Compose v2 を起動します。
3. リポジトリのルートで次を実行します。

```sh
./scripts/dev/local-start.sh
```

現在の UI と Go バックエンドをコンテナ内でビルドするので、ホストの Go・Node.js は不要です。初回ビルドは、イメージ、パッケージ、ブラウザランタイムを取得します。既定の UI は日本語です。`LIMINWALL_LOCALE=ko` を付けても日本語になります。

[http://localhost:8787/setup/](http://localhost:8787/setup/) で、自分の管理者パスワードを設定します。脆弱性点検・再検証や AI 調査を実行するときは、**システム → LLM 設定** で、自分が使う接続を設定します。初期実行とファイル根拠の準備に、モデルのキーは不要です。Splunk を使うときだけ、自分の検索アカウントまたはトークンで接続します。

スクリプトは `.env.local` に任意の DB パスワードを、`.local-runtime/jwt.key` にログイン署名と接続認証情報の暗号化用キーを作ります。既存ファイルは維持し、既存のキーが空なら自動では入れ替えず、復元を求めます。JWT キーは、保存した LLM の API キーの暗号化にも使います（[RFC 0006](../rfcs/0006-secrets-at-rest.md)）。JWT キーはその DB と一緒にローカルへ残し、公開リポジトリには含めません。

コンテナは root で動かしません。スクリプトは実行した利用者の UID をコンテナへ渡し（`LIMINWALL_UID`・`LIMINWALL_GID`）、`data/` と JWT キーをそのまま読み書きできるようにします。次の点が変わります。

- エージェントのコマンドも同じ一般ユーザーで動きます。root が要る操作（nmap の SYN スキャン `-sS`、`apt-get install` など）は使えません。nmap の接続スキャン（`-sT`）、`ping`、Playwright のブラウザは使えます。
- 以前の root のコンテナが `data/` に作ったファイルが残っていると、スクリプトは起動せずに、所有者を直すコマンドを表示します。
- コンテナの中では、画面のワンクリックアップデートは使えません（`/app` に書けないため）。コンテナの更新は、イメージを作り直して行います。

詳しい運用コマンドとポート変更は [ローカル実行の案内](local-development.md) を参照してください。ルートの既存 `install.sh` と `docker-compose.yml` は上流の参考経路であり、この拡張の基本インストール手順ではありません。

## 任意の AWS Windows 演習接続

新しいチェックアウトの **Closed-loop → AWS Windows 演習** は、未設定で始まります。公開ソースにはブリッジと予約タスクチェーンの実行器が含まれますが、Windows・Splunk サーバー、個人の接続設定、過去の実行履歴は含まれません。基本の実行だけでは、AWS 資源を作ったりシナリオを実行したりしません。

すでに所有し準備した演習環境をつなぐには、[AWS Windows 演習ガイド](../lab/aws-windows-loop.md) の、既存セッションの確認・ブリッジ設定・監査収集の準備手順に従います。自分の `.local-runtime/attack-range/bridge/compose.env` が用意されているときだけ、`local-start.sh` は `deploy/compose/range-bridge.yml` も読みます。このファイルと、接続キー・トークン・原本の根拠は、公開配布物へコピーしません。公式 Attack Range の 4321 管理画面は、この接続とは別です。

予約タスクチェーンは、固定の攻撃・正常対照と、別の変形標本を実行し、演習 Splunk の制限された検知プロファイルを実際に適用します。一般の Splunk 検索接続の権限とは分けます。確認した標本と限界は [実際のチェーン検証記録](../evidence/windows-task-chain-2026-10-11.md)（韓国語）にあります。公開キャプチャと要約は参考証跡であり、新しいインストールの DB や実行履歴へ自動では載りません。

## テスト

リポジトリのルートで実行します。

```sh
./scripts/dev/local-test.sh
python3 -I scripts/ci/check-doc-links.py
```

最初のコマンドは、別の `liminwall-purple-test` Compose プロジェクトと一時 PostgreSQL を使います。同時に検証するときは、`LIMINWALL_TEST_PROJECT_NAME=liminwall-clean-test ./scripts/dev/local-test.sh` のように、別のテストプロジェクト名を指定できます。実サービスの DB・実際の LLM・実際の Splunk には触れず、拡張機能の統合テストを行ったあと、テストコンテナを片付けます。二つ目のコマンドは、Python 3 のあるホストで、文書内のパスとアンカーを検査します。

`local-start.sh` のソースビルドには、フロントエンドの静的ビルドと Go のコンパイルが含まれます。テストの TLS 模擬 Splunk は、接続・検索範囲・認証情報の扱い・原文の保存を確認しますが、企業環境の実際のログ収集や検知品質を検証したわけではありません。モデル実行のテストも、模擬応答で実行制御を検証するものであり、実際のプロバイダ呼び出しの成功を保証しません。

## 公開ファイルの範囲

| 含める | 除外する |
|---|---|
| アプリケーションのソース、依存のロックファイル、テスト | `.env`、`.env.local`、その他の実際の環境設定ファイル |
| ソースビルド用の Dockerfile・Compose・実行スクリプト | JWT キー、API キー、認証トークン、証明書の秘密鍵 |
| README と、機能・開発・配布の文書 | `data/`、`.local-runtime/`、`evidence-local/`、DB ダンプ・ボリューム |
| 確認した別のローカル演習画面 | 原本のアップロードログ、運用の脆弱性・調査結果の全体エクスポート |
| 原作および韓国語版の著作権表示とライセンス | 開発者専用のワークスペース・検証の成果物 |

テストコードの仮想アカウント・トークンと、説明用の例は、実際のアクセス権のないフィクスチャです。実使用の値をテスト例に変えて保存してはいけません。`.gitignore` は新しいファイルを除外するだけで、すでに追跡されたファイルや過去のコミットから秘密を取り除きません。

ソースの圧縮や公開コミットには、`deploy/docker/Dockerfile.range-bridge`、`deploy/compose/range-bridge.yml`、`lab/attack-range/bridge.py`・`runtime.py`・`chain_runtime.py` と `requirements-bridge.txt`、設定・監査の準備ツール、関連テストを一緒に含めます。特に新しい `chain_runtime.py` を落とすと、任意のブリッジイメージのビルドが失敗します。`git archive HEAD` は最後のコミットだけを含むので、まだコミットしていない変更・新しいファイルは落ちます。圧縮の前に、含める一覧とファイル内容を確認します。既存の `scripts/release/build.sh` のプラットフォーム別バイナリ ZIP は、この Docker ソース配布物とは別の成果物です。

公開するコミットで、次を確認します。

- `git status --short` と `git diff --cached --stat` で、意図したソース・文書・確認済みの画面だけが含まれているか確認します。
- 新しいファイルだけでなく、実際に公開される Git 履歴からも、API キー・パスワード・JWT・原本ログ・DB ダンプを除外します。
- 画面のユーザー情報、接続アドレス、ログ内容に、公開してはいけない値がないか、自分で確認します。
- 初期設定画面が新しい管理者パスワードを求め、他のユーザーのタスク・ログ・接続がないか確認します。
- 基本の実行で、別の演習アプリや Splunk が作られないか確認します。

## 独立したチェックアウトで確認する

既存の開発フォルダの `.env.local`、`.local-runtime`、`data/` をコピーしていない、新しいチェックアウトを使います。同じコンピュータで既存アプリが動いているなら、プロジェクト・イメージ・ホストポートを分けます。

```sh
LIMINWALL_PROJECT_NAME=liminwall-clean-check \
LIMINWALL_LOCAL_IMAGE=liminwall-clean-check:dev \
LIMINWALL_LOCAL_PORT=18887 \
LIMINWALL_LOCAL_PROXY_PORT=18888 \
./scripts/dev/local-start.sh
```

[http://localhost:18887/setup/](http://localhost:18887/setup/) で、新しい初期設定画面を確認します。キーと DB をコピーしていないので、既存の開発者のログイン、LLM 接続、タスクとログが出てはいけません。このコマンドは自分のデータボリュームを作り、実際の点検や AI 調査を自動では実行しません。

確認が終わったら、同じプロジェクト名でテスト用アプリを止めます。下のコマンドはデータを削除しません。

```sh
LIMINWALL_PROJECT_NAME=liminwall-clean-check \
LIMINWALL_LOCAL_IMAGE=liminwall-clean-check:dev \
LIMINWALL_LOCAL_PORT=18887 \
LIMINWALL_LOCAL_PROXY_PORT=18888 \
docker compose --env-file .env.local -f deploy/compose/local.yml stop
```

演習画面と、実際に確認した範囲は [公開証跡の案内](../evidence/README.md)（韓国語）に分けて記録します。実装・テストの通過、ローカル画面の確認、実際の外部システムの検証を、同じ成功としては書きません。

## バイナリーのリリースと署名

画面のワンクリックアップデートが受け取るリリースは、次の 3 段階で出します。

1. main に入ったコミットに `vMAJOR.MINOR.PATCH` のタグを打って push します。main に含まれないコミットのタグは、ワークフローが拒否します（タグ Ruleset `protect-release-tags-create` により、`refs/tags/v*` の作成はリポジトリ管理者のみに制限しています）。
2. `release.yml` の `release` ジョブは GitHub 環境 `production` の承認を待ち（実行画面の Review deployments → Approve and deploy で承認。30 日承認しないと失敗）、承認の後にビルドと検査を行い、5 種の ZIP・2 種の SBOM（`sbom-go.json`・`sbom-web.cdx.json`）・`SHA256SUMS` とビルド来歴証明を付けた**下書き**のリリースを作ります。下書きは利用者の更新確認に出ません。
3. 管理者が手元で `gh attestation verify` によりビルド来歴証明を検証したうえで `scripts/release/sign-release.sh v1.2.3` を実行し、`SHA256SUMS` への Ed25519（`SHA256SUMS.sig`）＋ ML-DSA-87（`SHA256SUMS.mldsa87.sig`）二重署名を付与して公開します。

アプリは、埋め込んだ公開鍵（`selfupdate/signature.go`）で署名を検証できないリリースを受け取りません。zip と `SHA256SUMS` は同じリリースにあるので、チェックサムの照合だけでは、リリースを書き換えられた場合を防げないためです。

秘密鍵の扱い：

- 秘密鍵は管理者の PC にだけ置きます（既定は `~/.config/liminwall-release/release.pem`）。リポジトリにも、GitHub の Secrets にも置きません。
- 公開鍵は 2 本埋め込んであります。2 本目は、1 本目を失ったときの予備です。予備の秘密鍵は、別の媒体に分けて保管してください。
- 鍵を替えるときは、新しい公開鍵を `releaseKeys` に足した版を、古い鍵で署名して先に配ります。両方の秘密鍵を失うと画面のワンクリック更新（手動適用）を配れなくなり、利用者は手動で入れ替えることになります。

署名が示すのは「管理者がこのチェックサム（5 種の ZIP と `sbom-go.json`・`sbom-web.cdx.json`）を承認した」ことです。CI でのビルド来歴は、公開リポジトリ上で付与される GitHub Artifact Attestations（`gh attestation verify`）で確認できます（[RFC 0010](../rfcs/0010-supply-chain.md)）。

`production` 環境の承認ゲート：

- **設定と位置づけ：** `production` 環境は承認者をリポジトリ所有者（1 名運用につき `prevent_self_review` は無効）、`wait_timer` は 0、管理者の迂回（Allow administrators to bypass configured protection rules）を無効、デプロイ可能な ref を `v*` タグのみ、環境 secrets / variables は 0 件とします。これは通常経路での意図確認と予期しないタグへの気づきのための関門であり、セキュリティの境界ではありません（`release.yml` に `environment: production` が入ったコミットへのタグにのみ効き、ワークフロー定義を書き換えられる資格情報自体は止められません。最終防衛線は手元のオフライン二重署名です）。
- **承認前の確認項目：** 実行画面の Review deployments で、今自分が push したタグか・対象コミットが意図した `main` で `environment: production` を含むか・実行中ワークフローが `release.yml` かを確認し、1 つでも異なれば Reject します。
- **設定の読み返しと変更時の注意：** `curl -sS --fail -H 'Accept: application/vnd.github+json' https://api.github.com/repos/Elysia20220909/liminwall/environments/production` および `.../deployment-branch-policies` で設定を認証なしで読み返せます。環境を削除または改名する前に必ず `release.yml` の `environment: production` 参照を外し、また `PUT .../environments/production` を再実行した場合は画面で管理者バイパス無効を再確認してください。

前提と限界：

- ワンクリックアップデートが動くのは、このリポジトリが公開されているときだけです。アプリは認証なしで GitHub を見るので、非公開のあいだは「まだ正式なリリースがありません」と同じ表示になります。更新用のトークンは、すべての導入先に置くことになるため、設けていません。
- 署名を検証するのはダウンロードのときです。次の起動での入れ替えは、実行ファイルと同じフォルダーの `liminwall.new`・`liminwall.old` を信じます。このフォルダーに書ける者は、`liminwall` そのものも差し替えられます。コンテナでは、一般ユーザーで動かして `/app` に書けないようにしています。zip を展開して直接動かす場合は、エージェントとサーバーが同じユーザーなので、この分離はありません。
