# 公式 Splunk Attack Range のローカルインストール


この構成は、公式 [Splunk Attack Range](https://github.com/splunk/attack_range) の **管理ウェブ画面と API** を、別の Docker Compose プロジェクトとしてインストールします。既存の AegisLoop・PostgreSQL と [Juice Shop・WAF・Splunk の演習環境](purple-lab.md) は、それぞれの構成のまま維持します。

**管理サービスのインストールと、実際の演習サーバの構築は別です。** この Compose を実行しても、Windows・Linux の対象サーバや新しい Splunk サーバがローカル Docker に作られることはありません。公式 Attack Range はテンプレートと Terraform・Ansible で AWS・Azure・GCP の対象環境を構築し、対象サーバで Atomic Red Team などにより行為を実行します。クラウドの選択、資源規模、予算、専用のアクセス権限を決めたあと、別に構築する必要があります。このローカルインストールは、利用者の既存のクラウドログインと資格情報を接続しません。

## 実行

Docker Compose、Git、Python 3 が必要です。製品の既定インストールに Attack Range は不要です。

```sh
# 固定した公式ソースの準備 → イメージビルド → 管理サービスの開始 → 照会確認
./scripts/lab/attack-range.sh install
```

段階を分けて実行することもできます。

```sh
./scripts/lab/attack-range.sh init
./scripts/lab/attack-range.sh build
./scripts/lab/attack-range.sh start
./scripts/lab/attack-range.sh doctor
./scripts/lab/attack-range.sh status
```

| 項目 | アドレス・パス |
| --- | --- |
| 管理ウェブ画面 | <http://localhost:4321> |
| 管理 API | <http://localhost:4000> |
| OpenAPI JSON 文書 | <http://localhost:4000/openapi/openapi.json> |
| 公式の固定ソース | `.local-runtime/attack-range/upstream/` |
| 個人設定・SSH 鍵 | `.local-runtime/attack-range/config/`、`ssh_keys/` |
| インストールの証拠 | `.local-runtime/attack-range/installation.json` |
| 照会確認の証拠 | `.local-runtime/attack-range/doctor.json` |

4000・4321 ポートは、公式ソースのブラウザ CORS 許可値に合わせて使います。他のプログラムがポートを使っている場合は、先に衝突を確認してください。管理ポートは `127.0.0.1` にだけ公開し、認証のない公式管理 API を外部ネットワークに公開しないでください。

最初のビルドは、公式 Dockerfile が Python・Node・Terraform・AWS CLI・Azure CLI・Google Cloud CLI およびプロジェクト依存をダウンロードするため、時間がかかりネットワークが必要です。API・アプリのイメージビルドは、メモリ負荷を減らすため順に実行します。イメージビルド時にはそのツールの提供者へ到達しますが、クラウドアカウントの認証やサーバ作成は行いません。API のランタイムメモリは 1 GiB、UI は 512 MiB に制限しています。既存の Splunk 演習環境を一緒に動かす場合は、Docker のメモリ使用量を確認してください。

## 再現性と既存状態の保存

[upstream.json](../../lab/attack-range/upstream.json) に、公式リポジトリとコミット `fc9b9e719d8835da0bbb5c20d46c52a9778d64e2` を記録しています。公式 API・アプリの Dockerfile は変えず、そのソースでビルドします。新しいソースは一時フォルダでダウンロードと検証をしたあとだけ `upstream/` へ移すため、ダウンロード失敗のあとは同じコマンドで再試行できます。ローカルソースが別のコミットである、または変更された状態なら、初期化とビルドは中断し、自動では上書きしません。既存の個人設定と SSH 鍵も置き換えたり削除したりしません。

上流 README は v5 を説明しますが、API の health は `1.0.0`、Python プロジェクトのメタデータは `3.1.2` と表記します。バージョン文字列一つでインストール結果を判定しないでください。`installation.json` には、固定ソースのコミット、Compose の SHA-256、実際にビルドしたイメージ ID を記録します。ベースイメージと一部のダウンロードは上流 Dockerfile 自身が可変バージョンを使うため、同じソースコミットの再ビルドが常に同一のイメージバイトを作る保証はありません。

個人設定と原本チェックアウトは、Git 除外パスの `.local-runtime/` にだけ保存します。公開リポジトリには Compose、ラッパー、固定コミット情報、説明だけを含めます。別の管理ネットワークを使い、AegisLoop や演習対象のネットワークへ自動接続しません。

## `doctor` が確認する範囲

`doctor` は次の GET リクエストだけを行います。

- `/health`: API の準備状態
- `/templates`: テンプレート一覧
- `/configs`: 保存設定の一覧
- `/attack-range/list`: 演習一覧
- `/openapi/openapi.json`: API 文書の形式とパス数
- UI `/`: ウェブ画面の応答

確認結果には一覧の件数と固定コミットなどだけを残します。応答原文、設定本文、接続パスワード、VPN 設定は記録しません。`doctor` は cloud build・simulate・destroy API を呼び出しません。

上流案内の `/openapi/swagger` は、この公式 Dockerfile でビルドしたイメージでは 404 を返します。現在の上流依存には Swagger UI の追加パッケージがないため、インストール検証は正常に提供される OpenAPI JSON 文書を使います。

照会は GET に限定しますが、上流の `/attack-range/list` 実装は古い構築状態をエラー状態へ更新することがあります。上流内部設定の完全な不変性を保証する検査ではなく、保存設定のない初回インストールにはこの状態更新は適用されません。

**テンプレートの `provider_available: true` は認証検証の結果ではありません。** この固定ソースは、その表示に実際の CLI や資格情報の確認を行いません。ウェブ画面が開くことと、クラウド演習環境が構築されることを区別してください。

クラウド認証のパスは、空の専用フォルダ `.local-runtime/attack-range/cloud-disabled/` にだけ接続します。利用者の `~/.aws`、`~/.azure`、`~/.config/gcloud` と、ホストの Docker ソケット・特権モードは使いません。AWS インスタンスメタデータ経由の資格情報照会も無効にしています。この構成では、UI のクラウド作成ボタンを押しても、使えるアカウントは接続されていません。

## 既存の AWS CLI 認証を使う

すでにローカルの AWS CLI プロファイルで認証しているなら、再ログインは不要です。現在の演習では、ローカルの `attack-range` プロファイルの認証を使います。使いたいプロファイルのアカウントとロールは、次の読み取り専用コマンドで確認します。

```sh
aws sts get-caller-identity --profile <your-profile>
```

`<your-profile>` を自分のプロファイル名に置き換えてください。応答のアカウントとロールが演習対象に合うかを確認し、応答原文や一時資格情報を公開リポジトリに入れないでください。認証の成功と、EC2・VPC・IAM などの作成・削除権限は別に確認します。

ローカル認証は、照会・計画・適用・整理のための **一回限りのコンテナ** にだけ渡します。実行後にコンテナを削除し、動き続ける Attack Range 管理 API・UI にはホスト認証を接続しません。既存のホストプロファイル・鍵・セッションを、このプロジェクトの SSO フォルダへコピーしたり変更したりする必要もありません。

## 任意の AWS SSO ログイン準備

[AWS 準備案](attack-range-aws-plan.md) に、アカウント情報の確認場所、Windows 構成、実際の価格表に基づく費用計算、再構築と後続演習の順序をまとめています。現在の手動運用環境での実際のインストールとログ収集の検証は、[AWS 構築記録](../evidence/attack-range-aws-deployment-2026-10-11.md)（韓国語）にあります。

AWS コンソールで **IAM Identity Center → Dashboard → Settings summary** を開き、**AWS access portal URL** を確認します。SSO 開始アドレスは通常 `https://d-xxxxxxxxxx.awsapps.com/start` の形です。同じ IAM Identity Center 画面のリージョンを SSO リージョンとして使います。この場所は [AWS 公式案内](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtochangeURL.html) に説明されています。アドレスを利用者指定したり、設定を変えたりする必要はありません。

ポータルアドレスがなく有効化の案内だけが見える場合は、既存の SSO が準備されていない状態です。組織アカウントは管理者に既存の接続アドレスと演習アカウント権限を確認し、個人アカウントはログイン方式と SSO の準備有無から確認します。アカウント権限の選択はログイン後に行い、実際の構築には、選んだ演習アカウントで EC2・VPC 資源を作成・照会・削除する権限が必要です。公式の S3 backend を使うときは S3 の状態管理権限も必要ですが、現在の手動運用はローカル状態を使います。このインストールが新しい IAM 権限を自動付与することはありません。

ローカル CLI 認証がなく、このプロジェクトの別 SSO プロファイルを使いたい場合にだけ、下のラッパーを実行します。AWS IAM Identity Center の **SSO 開始 URL と SSO リージョン** を用意します。SSO リージョンは、以後対象サーバを置く AWS リージョンと異なることがあります。アカウントと Permission Set を選ぶ権限のある利用者として、ブラウザに直接ログインする必要があります。長期の Access Key をチャットや公開設定ファイルに入力しないでください。

```sh
# 公式 API イメージに含まれる AWS CLI を、別の一時コンテナで実行
./scripts/lab/attack-range.sh sso-configure

# 設定した aegisloop プロファイルのセッションが切れたときに再ログイン
./scripts/lab/attack-range.sh sso-login
```

設定ウィザードで SSO 開始アドレス、SSO リージョン、アカウント、ロールを直接選びます。`CLI profile name` には **`aegisloop`** を入力してください。`--use-device-code --no-browser` を使うため、ターミナルに表示された AWS 認証 URL をブラウザで開き、ログインと承認を完了します。オプションは AWS 公式の [configure sso](https://docs.aws.amazon.com/cli/latest/reference/configure/sso.html) と [sso login](https://docs.aws.amazon.com/cli/latest/reference/sso/login.html) の文書に従っています。

SSO 設定とセッションキャッシュは `.local-runtime/attack-range/aws-sso/` にだけ保存し、Git から除外します。このフォルダ一つだけを一時 CLI コンテナの `/root/.aws` に接続し、ホストの既存 `~/.aws` は読んだり変更したりしません。既存の SSO 設定とキャッシュはラッパーが削除せず、AWS CLI が設定とログインの過程で更新します。一時コンテナは終了後に削除し、メモリ 512 MiB・CPU 1 個に制限します。

**この段階は AWS ログインと一時資格情報の準備までです。** EC2・S3・VPC の作成、Attack Range の構築と攻撃シミュレーション、管理 API への資格情報の接続は含みません。クラウド費用の上限と対象構成を別に確認したあと、次の構築段階へ進みます。

## AegisLoop のテストに使う順序

1. 現在の Docker ウェブ演習で、実際のリクエスト、正常活動、WAF、Splunk 根拠の収集を確認します。
2. Attack Range のテンプレートと、対応 OS・ログ収集の構成を検討します。
3. クラウド提供者、予算、資源規模、終了基準を定め、専用のアクセス権限で対象サーバを構築します。
4. 構築した Splunk に AegisLoop の検索接続を登録するか、原本ログを書き出して調査に使います。この連動は自動登録されません。
5. 実行記録と対象状態で攻撃行為を確認したあと、実際のアラートと調査結果を比較します。管理画面のインストール成功だけでは、攻撃の再現や検知性能を証明しません。

Windows AD・Sysmon など実際の Windows 動作を検証するには、その Windows 対象サーバが必要です。この macOS Docker の管理インストールは、Windows サーバの実行の代わりにはなりません。

## 停止と単体検証

```sh
./scripts/lab/attack-range.sh stop
python3 -m unittest discover -s lab/attack-range/tests -v
```

`stop` は `aegis-attack-range` プロジェクトだけを停止し、ソースと個人状態は残します。単体検証は模擬応答を使い、ソース変更の保護、個人鍵の保存、照会パスの制限、資格情報のない集計記録を検査し、クラウドと Docker は実行しません。
