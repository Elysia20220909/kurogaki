# AWS 演習の準備案


ローカルの [Attack Range 管理サービス](attack-range.md) と [実際のウェブログ演習](../evidence/purple-lab-ready-2026-10-10.md)（韓国語）は実行中です。AWS 提供者と 1 日 10 ドルの予算を定め、既存のローカル AWS CLI `attack-range` プロファイルの認証を使います。利用者の依頼に従い、**1 週間運用したあと自分で整理する** 新しい Seoul `ap-northeast-2` 計画を検討し適用しました。サーバ 3 台、ディスク 150 GiB、NAT 1 個が作られ、自動終了用の IAM・Lambda・Scheduler はインストールしていません。公式ロールのインストールと、実際の Windows ログ 3 種の Splunk 収集まで確認し、結果と限界は [AWS 構築記録](../evidence/attack-range-aws-deployment-2026-10-11.md)（韓国語）にあります。

## 先に確認する情報

1. すでに認証したローカル AWS CLI プロファイルで使う演習アカウントとロールを確認します。[既存の CLI 認証を使う](attack-range.md#既存の-aws-cli-認証を使う) の `aws sts get-caller-identity` コマンドを使い、新しい認証を重ねて要求しません。
2. 演習リージョンを定めます。個人計画の準備ツールは Seoul `ap-northeast-2` と Frankfurt `eu-central-1` をサポートし、省略時は公式テンプレートと同じ Frankfurt を使います。SSO リージョンと対象サーバのリージョンは別です。
3. EC2・VPC 資源の作成・照会・削除権限を、実際の計画に合わせて検証します。手動運用はローカルの Terraform 状態を使い、自動終了用の IAM・Lambda・Scheduler 権限は要求しません。一部サービスの照会が拒否されたことだけで、すべての作成作業が不可能だと判断しないでください。
4. ローカル CLI 認証がないときだけ、[任意の SSO 設定](attack-range.md#任意の-aws-sso-ログイン準備) を進めます。**IAM Identity Center → Dashboard → Settings summary → AWS access portal URL** で開始アドレスと SSO リージョンを確認します。管理コンソールのアドレスそのものは SSO 開始アドレスではありません。[AWS 公式案内](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtochangeURL.html)

有効化画面だけが見える場合は、既存の SSO が準備されていない状態です。組織アカウントでは担当管理者に既存のポータルアドレス、演習アカウント、ロールを確認します。個人アカウントなら、SSO の準備有無とログイン方法を先に定めます。パスワードや長期 Access Key をチャットや Git に入れないでください。

## 最初の対象構成

公式の Windows 単一対象テンプレートを最初の候補として使います。AD ドメイン構成は次の演習に分け、同時に複数の Range は作りません。

| 資源 | 固定ソースの既定構成 |
| --- | --- |
| VPN Router | Ubuntu 22.04、`t3.small`、gp3 30 GiB |
| Splunk・Guacamole | Ubuntu 22.04、`t3.xlarge`、gp3 60 GiB |
| Windows 対象 | Windows Server 2022、`t3.large`、gp3 60 GiB |
| ネットワーク | VPC、公開・非公開サブネット、NAT Gateway 1 個、パブリック IPv4 が 2 個 |
| Terraform 状態 | バージョン管理される S3 バケット |
| 演習リージョン | 準備ツールの既定値は公式テンプレートと同じ Frankfurt `eu-central-1`。現在の Seoul `ap-northeast-2` 計画は検討済み |

このテンプレートは、最初の VPN 構築段階から EC2・EBS・NAT 資源の全体が作られます。Router だけが課金される段階と考えないでください。根拠は固定コミットの [Windows テンプレート](https://github.com/splunk/attack_range/blob/fc9b9e719d8835da0bbb5c20d46c52a9778d64e2/templates/aws/splunk_windows_aws.yml) と [Terraform 資源](https://github.com/splunk/attack_range/blob/fc9b9e719d8835da0bbb5c20d46c52a9778d64e2/terraform/aws/resources.tf) です。

## 1 日 10 ドルの運用範囲

2026-10-10 23:06 KST に AWS の公開価格表を照会しました。On-Demand、Shared tenancy、Linux は無料 OS、Windows はライセンス込み、gp3 の基本性能、30 日の月換算が基準です。下は EC2・NAT 時間・パブリック IPv4・EBS の **基本額の計算であり、費用の上限ではありません。**

| 構成 | Frankfurt 24 時間 | Seoul 24 時間 |
| --- | ---: | ---: |
| Router・Splunk・Linux 対象 1 台 | $9.45 | $10.22 |
| Router・Splunk・Windows 対象 1 台 | $10.11 | $10.89 |
| Router・Splunk・Windows DC・Windows 対象 | $13.27 | $14.23 |

公式 Windows の既定構成は、24 時間動かし続けると基本額から 10 ドルを超えます。現在依頼された 1 週間の手動運用では、Windows だけを `t3.medium`（2 vCPU・4 GiB）に減らし、Router・Splunk・ネットワーク・ディスクは維持します。Seoul の Windows 時間料金 `$0.0704` を適用すると、基本額は **1 日 $9.4176、1 週間 $65.9232** です。[EC2 仕様](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html) と [Windows の要件](https://learn.microsoft.com/en-us/windows-server/get-started/hardware-requirements) を満たす小さな演習構成で、公式ロールのインストール、無害なコマンド、ログ収集は確認しました。大規模な Atomic 実行や長時間負荷の性能を検証したものではありません。

任意の自動終了ツールは、既存の **準備開始から最大 4 時間のセッション** を維持します。既定 Windows 構成の 4 時間の基本額は、Frankfurt 約 $1.69、Seoul 約 $1.81 です。終了コードと単体検証は追加しましたが、AWS へインストールしたり実際の削除を検証した状態ではありません。手動運用には終了予約をインストールせず、期限タグは利用者が整理する目標時刻を記録するだけです。

税、NAT 処理 GB、インターネット／クロス AZ 転送、T3 Unlimited の CPU 超過クレジット、スナップショット、S3/CloudWatch、有料 Splunk ライセンス、LLM 費用は別です。基本額が予算内でも、請求額の上限は保証しません。使用後は該当 Range の Terraform destroy と残存資源の照会で整理します。**EC2 を止めただけでは、NAT・EIP・EBS の費用は終わりません。**

計算根拠: [Frankfurt EC2 公開価格表](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/20261009203134/eu-central-1/index.csv)、[Seoul EC2 公開価格表](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/20261009203134/ap-northeast-2/index.csv)、[VPC 価格](https://aws.amazon.com/vpc/pricing/)。カタログバージョンは `20261009203134` です。たとえば Frankfurt Windows の時間基本額は `(0.024 + 0.192 + 0.1236 + 0.052 + 2×0.005)` に EBS `150×0.0952/30/24` を足し、約 `$0.42143` と計算しました。

## 再構築と後続演習の順序

- 既存のローカル CLI 認証で使うアカウント、ロール、権限、実際のリージョンを確認します。
- 個人テンプレートで、公開 SSH・WireGuard のアクセスを利用者のパブリック IP `/32` に制限します。Splunk と対象サーバは非公開サブネットに維持します。
- 上流の既定パスワードを、general と各 Splunk・Guacamole・Windows role の変数ですべて置き換えます。general の値だけを変えると、個別 role の既定パスワードが残ります。個人 YAML と Terraform 状態は非公開パスに保管します。
- Terraform 提供者、VPC モジュールのバージョン、AMI を確認し、実際の plan の資源と追加課金を検討します。
- 1 週間後の自分での整理、失敗時の整理、EC2・NAT・EIP・EBS の残存確認を用意します。上流の S3 backend を別に使う場合は、過去バージョンと delete marker も確認する必要があります。
- 実際の Windows 行為・ホストログと Splunk アラートを集め、AegisLoop に検索接続またはファイル根拠として登録します。

現在のローカル CLI 認証は用意されているため、別の SSO 認証リンクを再び承認する必要はありません。認証は照会・計画・適用・整理のための一回限りのコンテナにだけ接続し、常時動く管理 API には接続しません。セッションが切れたら、そのプロファイルの既存ログイン方式で更新します。プロジェクトの SSO ラッパーは、別の認証が必要な利用者のための任意の選択です。

## 非公開設定の準備と plan の検討

[aws_plan.py](../../lab/attack-range/aws_plan.py) は公式の固定ソースを確認したあと、新しい `.local-runtime/attack-range/aws-plans/<UUID>/` にだけ個人設定を作ります。既存の上流チェックアウト、鍵、設定は変更しません。既定パスワード 6 か所を乱数パスワードに置き換え、Router の SSH・WireGuard アクセスをパブリック IPv4 一つの `/32` に制限します。対象サーバはパブリック IP を受け取らず、VPC 内だけで受信します。EC2 の終了保護を解除し、インスタンスとルートディスクに所有・期限タグを記録します。

```sh
# 実際の現在のパブリック IPv4 を入力します。予約アドレスや 0.0.0.0/0 は拒否されます。
RANGE_PUBLIC_IP="実際のパブリックIP"
python3 lab/attack-range/aws_plan.py prepare \
  --whitelist "$RANGE_PUBLIC_IP/32" \
  --region ap-northeast-2 \
  --lifecycle-mode manual --session-hours 168 \
  --windows-instance-type t3.medium \
  --aws-provider-version 6.68.0 \
  --vpc-module-version 6.7.3
```

`--region` は `ap-northeast-2` または `eu-central-1` だけを許し、省略すると `eu-central-1` です。`manual` は 1〜168 時間の手動整理の目標を記録します。この任意引数を省略すると、既存の `automatic`・4 時間・`t3.large` の準備を使います。Terraform は `1.14.4` に固定します。提供者とモジュールも正確なバージョンを使い、準備以降のソース・変数ハッシュの変更を拒否します。`prepare` はすでにインストールした公式 API イメージの Python をネットワークなしで使い YAML を読むだけで、Terraform や AWS API は実行しません。

個人フォルダで Terraform の `init`、`validate`、認証後の読み取り専用 `plan -out` と `show -json` を実行します。事前計画は **ローカル backend** を使うため、SSH 鍵の import や S3 状態バケットの作成なしに検討できます。Seoul の手動計画はこれらのコマンドと、AMI・セキュリティグループ・資源・タグ構造の検討を通過し、同じ保存計画を適用したあと実際の 8 vCPU 実行を確認しました。計画・状態・変数・全体ログにはパスワードが入り得るため、すべて Git 除外フォルダに保管し、内容を公開しないでください。

```sh
python3 lab/attack-range/aws_plan.py validate-plan "$PRIVATE_PLAN_JSON" \
  --preparation "$PRIVATE_PREPARATION_JSON"
```

検査はサーバ 3 台、gp3 合計 150 GiB、NAT/EIP 各 1 個、受信の出所、ディスク暗号化、終了時削除、終了保護、所有タグ、AMI ルートディスクを確認します。追加資源、既存資源の変更、必須条件の未確定、期限切れの計画は拒否します。検討記録には確定 AMI ID とハッシュを残しますが、パスワードや変数本文はコピーしません。AMI 照会は上流の最新フィルタを使うため、**検討した同一の saved plan を適用** して、確定した AMI をそのまま使う必要があります。

公式 `build` は SSH 鍵と S3 backend を先に作り、Terraform `init -upgrade` と直接 apply を行います。このツールが検討した plan を、公式 `build` が自動で適用するわけではありません。実際のアカウントの計画を検討し、選んだ運用・整理方式を確認したあと、同じ saved plan を適用します。

## 任意の 4 時間自動終了装置の準備

下の段階は、自動終了を選ぶときだけ使います。現在の 1 週間の手動運用には適用しません。

[aws_ttl.py](../../lab/attack-range/aws_ttl.py) は、一つのセッションの Lambda ZIP、IAM ポリシーと信頼文書、EventBridge Scheduler のリクエスト資料を、非公開の新しいフォルダに生成します。**資料の生成は AWS 呼び出し、権限付与、予約のインストールを行いません。** アカウント、リージョン、UUID、UTC の期限時刻を plan と正確に合わせる必要があります。

[終了 Lambda](../../lab/attack-range/aws_cleanup.py) は、そのアカウント・リージョン・UUID と、所有・期限タグがすべて一致し、期限を過ぎた資源だけを整理します。EC2 終了、NAT 削除、分離された EIP・EBS の削除を順に要求し、非同期削除と部分失敗は次の 5 分周期で再び確認します。削除要求の成功を整理完了とは判断せず、再照会して残存資源がなくなって初めて完了を記録します。有料資源が残る、または照会エラーがあれば、SSH 鍵とリモート状態を残します。

リモートインストールには専用の実行ロール、ログ保管 1 日のロググループ、予約グループが必要です。先に `inspect` モードでアカウント・関数・セッションの一致と、読み取り専用の空照会を検証し、実行ロールの範囲と実際の削除権限を確認します。予約は期限以降に始まり、5 分間隔、サービス実行の遅延、NAT 削除の遅延があるため、ちょうど 4 時間ですべての費用が消える保証はありません。

S3 backend を実際に使うなら、正常な Terraform destroy と非公開状態のバックアップを優先して用意します。非常時の整理は過去のオブジェクトバージョンと delete marker まで削除し得るため、復旧用のローカル状態なしにリモートバケットだけに依存しないでください。Lambda の EC2 系の整理は所有・期限タグで、S3 の整理はセッション専用の正確なバケット名、アカウント、期限条件で制限します。無料の VPC 資源と、終了装置自身のロール・予約・ログは、以後の正常な手順で整理する必要があります。

```sh
python3 -m unittest discover -s lab/attack-range/tests
```

単体検証は模擬 SDK と plan を使います。通過しても、実際の AWS ログイン、IAM 権限、資源削除、費用上限を証明したわけではありません。

## 終了装置の権限がない実行アカウント

[aws_permissions.py](../../lab/attack-range/aws_permissions.py) は、セッションの正確な ARN に限ったコントローラポリシーと、管理者ロールの準備手順を生成します。AWS 呼び出し、ポリシーのアップロード、主体の権限変更は行いません。

```sh
python3 lab/attack-range/aws_permissions.py \
  --session "$PRIVATE_TTL_SESSION_JSON" \
  --output "$PRIVATE_PERMISSIONS_DIR"
```

管理者は先に TTL 資料の信頼・実行ポリシーで、終了 Lambda と Scheduler のロール二つを作ります。実行アカウントには、この二つのロールのポリシー全体の照会とサービス別 `PassRole`、そのセッションの Lambda・ログ・予約のインストール、正確な EC2 vCPU 割り当ての照会だけを追加します。実行アカウントがロールを作ったりポリシーを修正したりする権限は含みません。既存アカウントに `AdministratorAccess` を付与する方式も使いません。

出力の `admin-instructions.txt` と `admin-roles-recipe.json` に、具体的な順序とロール・ファイル名を記録します。生成ポリシーが IAM ユーザーのインライン上限 2,048 文字を超えると、管理者がカスタマー管理ポリシーとして作成し接続する必要があります。既存ロールは上書きせず、信頼ポリシー全体の一致、想定するインラインポリシー一つ、管理ポリシーの接続なし、まで確認します。追加権限も、実際の IAM 評価とリモート終了装置の点検の代わりにはなりません。

開発中に IAM Policy Autopilot `0.3.0` も実行し、静的分析を確認しました。終了コードの動的クライアントと関数参照の受け渡しを見逃し、`s3:ListBucket` 一つの操作だけを返したため、その結果は実行権限として使いません。コントローラ文書は、別に明示した API 操作と AWS Service Authorization Reference の資源・条件サポートを基準に検討しました。Autopilot の再検討コマンドは次のとおりで、ポリシーはアップロードしません。

```sh
uvx iam-policy-autopilot@latest generate-policies \
  "$PWD/lab/attack-range/aws_cleanup.py" \
  --region ap-northeast-2 --account "$RANGE_ACCOUNT_ID" \
  --service-hints ec2 s3 sts \
  --tf-dir "$PWD/.local-runtime/attack-range/upstream/terraform/aws" \
  --pretty
```
