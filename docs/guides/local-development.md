# ローカル Docker 開発

> **日本語** · [English](local-development.en.md)


Liminwall は、派生元（ARTEX / artex-ko、詳細は [`NOTICE`](../../NOTICE)）を土台に防御検証とエージェントによる侵害調査・封じ込めを加えた独立プロジェクトです。既定のデプロイは **Liminwall と PostgreSQL だけ** を起動します。現在のソースの日本語 UI と Go バックエンドを直接ビルドし、上流の ARTEX イメージは不要です。Juice Shop と Splunk はインストールしません。

## 実行

Docker Desktop または Docker Engine と Compose v2 を起動したあと、リポジトリのルートで次を実行します。ホストに Go や Node.js を別に入れる必要はありません。

```sh
./scripts/dev/local-start.sh
```

初回ビルドは依存関係と Chromium を取得するため、時間がかかります。完了後、<http://localhost:8787/setup/> で管理者パスワードを設定します。LLM のキーは UI で設定でき、キーがなくても初期設定画面は開きます。

ポート 8787 と記録プロキシ 8788 は、ローカルコンピュータの `127.0.0.1` にだけ公開します。他のコンテナは別の Compose プロジェクトなので、この構成では止めたり変更したりしません。

## UI の言語

UI の言語は **ビルド時** に決まり、ユーザーに見える文言は日本語（`ja`）です。`LIMINWALL_LOCALE` や `NEXT_PUBLIC_LOCALE` に、廃止した `zh`・`ko` や未知の値を渡しても日本語になります。

| 値 | 言語 |
| --- | --- |
| `ja`（既定） | 日本語（[README.md](../../README.md) · [利用ガイド](USER_GUIDE_JA.md)） |

```sh
./scripts/dev/local-start.sh   # 日本語
```

`deploy/compose/local.yml` は、同じ値をフロントエンドのビルド引数（`NEXT_PUBLIC_LOCALE`）とバックエンドの環境変数（`LIMINWALL_LOCALE`）へ渡します。言語を変えると UI を再ビルドします。メッセージカタログは `web/messages/ja.json` です。日本語ビルドに韓国語が残っていないかは `python3 -I scripts/ci/check-web-cjk.py web/out`（既定がハングル検査）で確認します。

Go のテストは `go test $(./scripts/ci/go-packages.sh)` で通ります（`./...` は `web/node_modules` まで歩いて遅いので、パッケージをこのスクリプトで明示します）。文言を断言するテストは `locale.T` の日本語で期待値を書き、「日本語になっているか」の検査は共通ヘルパー `locale/localetest`（`Assert`・`ChineseLeak`）を使います。PostgreSQL の統合テスト（`LIMINWALL_PG_DSN`）は、パッケージ同士が DB を共有すると干渉するので、パッケージごとに新しい DB へ分けて実行してください。

## 運用コマンド

```sh
# 状態
docker compose --env-file .env.local -f deploy/compose/local.yml ps

# ログ
docker compose --env-file .env.local -f deploy/compose/local.yml logs --tail=100 liminwall

# 停止: データとボリュームは残す
docker compose --env-file .env.local -f deploy/compose/local.yml stop

# ソース変更後の再ビルド・起動
./scripts/dev/local-start.sh

# 防御検証・再検証・保管機能のテスト: 別の一時 DB を使う
./scripts/dev/local-test.sh
```

## データと設定

- `.env.local`: 初回実行時に作られる DB パスワード。必要なら、ここに `ANTHROPIC_API_KEY` や `OPENAI_API_KEY` などの環境設定を追加します。
- `.local-runtime/jwt.key`: ログイン署名と、保存した LLM の API キー・Splunk 認証情報の暗号化に使うキーです（[RFC 0006](../rfcs/0006-secrets-at-rest.md)）。DB と対にして残してください。失うか入れ替えると、LLM の API キーと Splunk の認証情報を入れ直す必要があります。バックアップを取るときは、DB のバックアップと同じ場所に、保護なしで一緒に置かないでください。一緒に漏れると、暗号化の意味がなくなります。
- `data/`: 作業ファイルと実行記録を残します。
- `liminwall-local_pgdata`: PostgreSQL のデータを残す Docker ボリュームです。
- `skills/`: 現在のリポジトリのスキルをコンテナへ接続します。

秘密とランタイムデータは、Git とソースのビルドコンテキストから除外します。`docker compose config` を `--quiet` なしで出すと、パスワードが表示されることがあります。

他のローカルアプリが既定ポートを使っているときは、実行前にポートを指定できます。

```sh
LIMINWALL_LOCAL_PORT=18887 LIMINWALL_LOCAL_PROXY_PORT=18888 ./scripts/dev/local-start.sh
```

この場合の接続先は `http://localhost:18887` です。次の実行でも同じ値を指定するか、`.env.local` に残します。別のソースチェックアウトを同時に検証するなら、`LIMINWALL_PROJECT_NAME` と `LIMINWALL_LOCAL_IMAGE` も別に指定し、コンテナ・DB ボリューム・イメージが混ざらないようにします。

この構成は開発用です。UI の上流自動更新の代わりに、`local-start.sh` で現在のソースを再ビルドします。管理者パスワードと LLM キーはユーザーが設定し、タスクを作るまでは実際の対象への診断を実行しません。

## まずファイルアップロードで使う

脆弱性詳細の防御検証では、既定の接続方法である **ファイルアップロード** を使います。ログの出所と、時刻・UUID・措置・イベント ID のフィールドを設定し、Liminwall の再検証を実行します。終了後に監査・アラートの JSON・JSONL・CSV ファイルを登録すると、判定と、確認できた問題・推定原因を見られます。ファイル方式に Splunk アカウントは不要です。Liminwall の診断には、これまでどおり LLM 設定と許可された対象が必要です。

全期間のエクスポートを確認していない、またはアラートファイルも「アラートなし」の確認もない場合は、見逃しと断定しません。ファイルの原文はローカル DB に残し、一覧・比較の応答からは外し、JSON 全体のエクスポートに含めます。詳しい手順と対応形式は [防御検証ガイド](../lab/purple-validation.md) を参照してください。

### 既存のローカル Juice Shop で実際のファイルを作る

この節は、公開画面の証跡を作った **別の演習環境** を再現するための補助です。製品の標準インストールに Juice Shop は含まれず、新しいチェックアウトの実行・テストにこの手順は不要です。下のスクリプトは Juice Shop 自体をインストールしません。

すでに `liminwall-local-liminwall-1` とは別に用意した `liminwall-practice-juice-shop-1` が動いているローカル構成でのみ使います。

```sh
sh scripts/lab/practice-logs-start.sh
```

既存の Juice Shop コンテナとデータを残したまま、Liminwall の `http://juice-shop:3000` へのリクエストを記録プロキシへつなぎます。Docker Desktop のポート接続を直す必要があるときは、Liminwall コンテナだけを再起動します。ブラウザでプロキシを通すには `http://localhost:8791` を使います。既存の `8790` への直接アクセスは、この収集器には記録されません。

1. 収集器の開始後、少なくとも 30 秒待ちます。脆弱性の防御計画には、実際に適用した `ftp-access-v1` のパス検知を書きます。
2. **ファイルアップロード** を選び、出所の名前を入力します。既定のフィールドマッピングを維持し、**Liminwall 診断 + 防御検証を開始** を押します。
3. 正常完了後に 70 秒待ち、脆弱性番号を指定してエクスポートします。

```sh
python3 scripts/lab/practice-export-latest.py 3
```

出力フォルダの `audit.jsonl` を監査ログファイルに、`alerts.jsonl` をアラートファイルに入れます。コマンドに表示された収集範囲を入力し、全体収集を確認したあと **ファイルを登録して判定** を押します。エクスポートが拒否されたら、全体収集の確認は付けず、表示された原因を解消します。ファイルは Git から除外された `evidence-local/juice-shop-defense/` に保存されます。

この収集器は、実際の `/ftp` とその下位パスへのリクエストにだけ、単純なパス規則を実行します。リクエストの遮断、認証の有無の判断、企業 SIEM の検証は行いません。`allowed` はプロキシが応答を渡したという意味であり、元のサービスの権限通過を証明しません。不完全な応答は `unknown` と記録します。UUID のない設定確認リクエストは実際の再検証の証拠に含めず、別 UUID の確認リクエストもエクスポートから外します。エクスポートは実際の実行 UUID と時刻だけを使い、5 秒の heartbeat で連続収集を確認します。収集器の停止・再起動・空白がその区間にかかったら、新しい検証が必要です。

## 任意で既存の Splunk につなぐ

1. **防御検証 → Splunk ログ接続** で、既存の管理 API の HTTPS アドレスと、検索アカウントまたはトークンを入力します。Liminwall は新しい Splunk アカウントやインデックスを作りません。
2. 既存のインデックス 1 つに集まる、互いに異なる監査・アラートの sourcetype と、UUID フィールド `liminwall_verification_id`、実際の措置フィールドを指定します。対象の監査ログと実際の検知アラートの両方に、実行 UUID が残っている必要があります。
3. 接続を保存・有効化し、通信と認証を確認します。Docker で動かすときは、Liminwall コンテナから管理 API に届く必要があります。コンテナ内の `localhost` は、ホストコンピュータや別の Splunk コンテナを指しません。
4. LLM を設定し、許可された対象で見つかった脆弱性を開きます。防御計画を保存したあと、**Liminwall 診断 + 防御検証を開始** を押します。UUID は元の脆弱性の再現リクエストにだけ付け、ログインや正常対照のリクエストには付けません。
5. 診断終了の 60 秒後に証拠を集めます。根拠が足りなければ判定不能のまま残り、改善前後の比較は、同じ対象・制約・ソース設定で新しい実行をつないで進めます。

接続テストだけでは、診断や防御検証は完了しません。詳しいフィールド設定、判定基準、原文のエクスポートは [防御検証ガイド](../lab/purple-validation.md) を参照してください。

## 過去ログの侵害調査

脆弱性詳細の **侵害調査** は、**1. ログ根拠の準備 → 2. AI 調査** の順で使います。まずファイル、または既存の Splunk 接続で、対象・期間・パスを指定し、原本の根拠を保存します。この段階のパースと基礎分析に、Liminwall の検証 UUID や LLM 接続は不要です。

保存した根拠を選んで **AI 調査を開始** を押すと、現在有効な LLM を使う Liminwall エージェントが、仮説・作業計画、読み取り専用の照会、原文確認、観測・推論、後続計画を繰り返します。選んだ脆弱性の根拠とログの抜粋が、設定した LLM に送られます。ページを開くだけ、または根拠を保存するだけでは、モデルを呼びません。

ファイルモードは保存されたイベントだけを検索し、Splunk モードは最初に指定した接続・対象・時間・パスの中で後続照会できます。新しい侵入点検や運用ポリシーの変更は実行しません。ないログは追加資料として提案し、観測・推定・資料不足を区別します。照会の上限、停止・履歴・原文エクスポートと結果の読み方は [侵害調査ガイド](../security/cert-investigation.md) を参照してください。

## 開発テストの範囲

`local-test.sh` は、実アプリとは別の `liminwall-purple-test` プロジェクトで動き、テスト終了時にテスト用コンテナと一時 DB を片付けます。再検証のライフサイクル、ファイルのパース・範囲確認・行の根拠・原因診断、SIEM 応答の処理、証拠の判定と比較、保管・復元、ログ再生を検査します。エージェント調査では、模擬モデルで計画・照会・原文確認・観測・後続計画、予算・停止・再起動、Splunk 後続照会の範囲と接続変更の検査、根拠の保存を確認します。SIEM 通信テストはテスト用 HTTPS サーバーを使い、実際の対象や保存済み Splunk アカウントでは診断しません。ビルドやテストの成功を、実際の検知・遮断の成功とはみなしません。

## ソースの基準

- 初期の派生元アーカイブ基準: `artex-ko-main.zip`（コミット `867ea55c2690cdbc4cff8230325613d97b398bf7`）／Git 基準 `ee978f84f7a82ba87bbd04b33b766395559bf6cd`（`jiwoochris/artex-ko`）。
- 派生元 ARTEX（`Autumn-27/artex`）および `jiwoochris/artex-ko` の帰属と GNU AGPL-3.0 ライセンスを維持します（詳細は [`NOTICE`](../../NOTICE) と [`LICENSE`](../../LICENSE)）。
