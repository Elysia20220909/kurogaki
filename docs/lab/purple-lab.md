# WAF・Splunk 防御検証の演習


Liminwall でローカルの脆弱性診断を実行し、同じリクエストが WAF で遮断されるか、Splunk で検知されるかを確認する、任意の演習環境です。Juice Shop、ModSecurity・OWASP CRS、ログ収集器、Splunk を別の Docker Compose プロジェクトで実行します。製品の既定の起動は、これまでどおり Liminwall と PostgreSQL です。UI の既定言語は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は日本語にフォールバックします。

## 接続の構造

```text
Liminwall → purple-lab-target:8080 → WAF → Juice Shop
                                  ↓ 実際の検査・措置ログ
                              ログ収集器 → Splunk
                                              ↓ 実際の検知ルール結果
                                      Liminwall 防御検証
```

ブラウザから対象へ接続するときも WAF のアドレスを使います。Juice Shop の直接アドレスへリクエストすると、WAF 遮断の検証には使えません。WAF の検査結果と実際のリクエスト処理の記録は監査ログとして収集し、Splunk 検知ルールの結果は別のアラートログとして収集します。初期の WAF モードは `DetectionOnly` であり、`blocking` に変えて初めて実際の遮断を検証できます。HTTP ステータスコードや検証 UUID そのものを、検知・遮断の根拠にはしません。

| 接続先 | 既定のアドレス | 用途 |
| --- | --- | --- |
| Liminwall | <http://localhost:8787> | 診断・防御検証・侵害調査 |
| WAF 手前の Juice Shop | <http://localhost:18790> | ブラウザで演習対象を確認 |
| Splunk Web | <http://localhost:18000> | 収集ログと検知ルール結果の確認 |
| Liminwall コンテナからの診断対象 | `http://purple-lab-target:8080` | WAF を通る診断・再検証 |
| Liminwall コンテナからの Splunk 管理 API | `https://purple-lab-splunk:8089` | 読み取り専用のログ照会 |

外部に公開するウェブポートは、ローカルコンピュータの `127.0.0.1` に結びます。Liminwall は演習用 Docker ネットワーク `liminwall-purple-lab-front` に接続し、上の別名へ到達します。Liminwall コンテナから `localhost:18790` や `localhost:18000` を、診断・検索のアドレスに使わないでください。

## 演習環境の開始

Docker Desktop または Docker Engine と Compose v2、ホストの Python 3 が必要です。Splunk コンテナのメモリ上限は 4 GiB であり、Juice Shop・WAF・Liminwall も一緒に動くため、Docker に十分なメモリを割り当てます。Liminwall を先に起動したあと、リポジトリルートで次のコマンドを実行します。

```sh
./scripts/dev/local-start.sh
./scripts/lab/purple-lab.sh init
./scripts/lab/purple-lab.sh start --accept-splunk-terms
./scripts/lab/purple-lab.sh status
```

コマンドの `--accept-splunk-terms` は、[Splunk 一般約款](https://www.splunk.com/en_us/legal/splunk-general-terms.html) とイメージのライセンス条件に同意するという明示的な選択です。約款を確認し、同意する場合にだけ使います。`init` はローカルフォルダと認証情報だけを用意し、約款への同意やコンテナの起動はしません。一度同意を記録したあとは、`start` だけで再起動できます。

初回実行は、イメージのダウンロードと Splunk の初期構成のため時間がかかることがあります。Apple Silicon では Splunk の `linux/amd64` イメージがエミュレーションで動きます。準備状態を確認してから次の段階へ進みます。

Splunk Enterprise の既定の Trial は 60 日です。Splunk Free にはアラート機能とユーザー・ロール機能がないため、この演習の実際のアラートおよび検索専用アカウントの構成には、有効な Enterprise Trial、またはその機能をサポートするライセンスが必要です。[Splunk 公式のライセンス案内](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free) を参照してください。

演習の認証情報と設定は Git から除外した `.local-runtime/purple-lab/` に、書き出した根拠は `evidence-local/purple-lab/` に保管します。パスワードやトークンを GitHub に上げないでください。演習環境で作ったインデックスと検索アカウントは、この演習用 Splunk にだけ使います。

## 先に環境自体を確認する

2026-10-10 のローカル環境で、実際の WAF と Splunk を動かし、三つの事例を確認しました。各事例の監査ログは 3 件、実際の Splunk アラートはそれぞれ 2 件・2 件・0 件で、合計 13 件です。Liminwall の Splunk 収集関数でも同じ 5 件・5 件・3 件を読み、すべて照会完了、警告 0 件を確認しました。収集器・TLS・Splunk 構成の Python 単体テスト 42 件も通過しました。画面と検証範囲は [実際の演習検証記録](../evidence/purple-lab-2026-10-10.md)（韓国語）にまとめています。

```sh
./scripts/lab/purple-lab.sh check

# Splunk を除き、起動中の WAF と監査ログだけを確認
./scripts/lab/purple-lab.sh check --waf-only
```

既定の `check` は、検知・未遮断、検知・遮断、アラートオフの三つの事例を、実際のリクエストと Splunk 検索で確認します。検査が終わると WAF を `DetectionOnly`、Splunk アラートを `on` に戻します。`--waf-only` はすでに起動している WAF の処理と監査ログだけを確認し、WAF を `DetectionOnly` に戻します。Splunk は起動せず、約款にも同意しません。

各検査は、固定の Juice Shop 練習ファイル `acquisitions.md` のバイト数と SHA-256 を対象コンテナから読み、実際の HTTP 応答と照合します。検知専用の区間は全体 909 バイトのファイルが届くか、遮断区間は同じファイルが届かず WAF 監査ログに明示的な遮断が残るかを確認します。原本ファイルの本文・アカウント・トークンは出力しません。この確認は、意図的に脆弱なローカル練習ファイルへのアクセス成功だけを示すものであり、企業データの漏えいや SQLi 悪用の成功を意味しません。現在の準備状態と実際の確認結果は [環境準備の記録](../evidence/purple-lab-ready-2026-10-10.md)（韓国語）にまとめています。

アラートを切る事例は、収集・判定の経路が正常に動くかを確認する陰性対照です。実際の検知性能やルール改善効果の評価資料には使いません。性能検証は、アラートをオンにした状態で実際に見逃した行為と正常活動を一緒に集め、ルールを変えたあと新しい実行で確認する必要があります。

全体検査の記録は `evidence-local/purple-lab/environment-check.json`、WAF だけを検査した記録は `evidence-local/purple-lab/waf-check.json` に保存されます。この記録は独立した環境確認であり、Liminwall の脆弱性・防御検証の実行は作りません。**確認コマンドが作った UUID とログを、別の Liminwall 再検証の根拠として代わりにアップロードしないでください。** 実際の Liminwall 実行は、その画面で作った UUID で別に検証します。

環境確認は、WAF を通る実際のローカルリクエスト、監査ログの収集、Splunk ルールの実行結果を検査します。Liminwall の LLM 診断の代わりに完了したり、脆弱性の結果を生成したりはしません。Liminwall の診断・再検証には、**システム → LLM 設定** で有効にした接続が必要です。

演習には二種類の検知条件があります。

- **情報露出パスの保護:** Juice Shop の `/ftp` と下位パスに対する、明示的な演習ポリシーです。このパスへのアクセスを許可・検知するか遮断するかの、改善前後の比較に使います。
- **OWASP CRS の攻撃検査:** CRS が識別する SQL インジェクションなどのリクエストパターンを検査します。今回の検知専用の確認で、SQLi リクエストのバックエンド応答は HTTP 500 であり、ルール一致は SQLi 悪用の成功を証明しません。CRS リクエストの遮断結果を、`/ftp` 情報露出の脆弱性の改善根拠に使わないでください。

## Liminwall に接続して新しい診断を実行する

```sh
./scripts/lab/purple-lab.sh connect
```

`connect` は、既定のローカル Liminwall である `liminwall-local-liminwall-1` が `http://127.0.0.1:8787` で動いており、同じチェックアウトに `.local-runtime/jwt.key` が残っている構成を対象にします。既存のキーをメモリで使い短い API 認証を作り、パスワードの再設定や認証情報の出力はしません。演習用 Splunk 接続と新しい WAF 資産を追加し、Liminwall コンテナの演習ネットワークへの到達を用意します。既存の Splunk 接続と、既存脆弱性のもとの対象アドレスは変えません。接続画面は **防御検証 → Splunk ログ接続** で確認でき、追加される接続名は **ローカル Purple 演習 Splunk** です。

1. 新しい診断作業を作り、対象に **`http://purple-lab-target:8080`** を指定します。以前の `http://juice-shop:3000` 対象は WAF を迂回し得るため、新しい演習作業を使います。
2. 目標を `/ftp` の公開ファイル・一覧へのアクセス可否の確認のように狭く指定し、このローカル対象だけを点検するよう範囲を定めます。
3. 実際の診断が見つけた脆弱性の詳細を開きます。既存の脆弱性 3 番を新しい WAF アドレスに書き換えて使わないでください。
4. **防御検証** で検知仮説と防御計画を保存したあと、**ローカル Purple 演習 Splunk** 接続を選びます。
5. **Liminwall 診断 + 防御検証の開始** を押します。実際の再現リクエストにはサーバが作った `X-Liminwall-Verification-ID` が渡り、監査ログとアラートに同じ UUID が残る必要があります。
6. 診断が正常終了したあと最低 60 秒待ち、ログ配送とアラート処理が終わったかを確認してから **ログ・アラートの収集** を押します。

接続テストの成功は、Splunk 管理 API の通信と認証の確認です。実際の監査ログや検知アラートがあるという意味ではないため、各実行の根拠を集めて確認します。

演習接続の設定は次のとおりです。証明書の SHA-256 フィンガープリントは、起動中の演習 Splunk で確認した正確な値であり、秘密値のない `.local-runtime/purple-lab/connector-template.json` にも保存されます。

| 設定 | 値 |
| --- | --- |
| インデックス | `liminwall_lab` |
| 監査 sourcetype | `liminwall:lab:audit` |
| アラート sourcetype | `liminwall:lab:alert` |
| UUID フィールド | `liminwall_verification_id` |
| 実際の措置フィールド | `action` |
| 読み取り専用アカウント | `liminwall_lab_search` |

検索アカウントは、このインデックスの照会とサーバ情報の確認に必要な権限だけを使います。管理者認証は演習 Splunk の初期構成に使い、Liminwall 接続には保存しません。インデックスの保存上限は 256 MiB・7 日なので、長期の演習では古い記録が消えることがあります。

Splunk のアラートルールは 1 分ごとに、直近 3 分の実際の WAF 監査イベントから、`/ftp` 保護ルール `1001001` または CRS SQL インジェクションルール `942xxx` が一致したリクエストを検査します。すべての CRS 一致をアラートとして複製せず、元の `rule_ids` は監査ログに残します。アラートの検索時刻 `_time` は検知対象リクエストのもとの時刻であり、アラートが作られた時刻は `alert_created_at` として別に残します。ルール実行とインデックス化が遅れることがあるため、Liminwall 終了後の 60 秒待機だけで配送完了を仮定せず、アラートと処理状態を確認してから収集してください。遅くインデックス化されたアラートは、同じ実行で再収集できます。

## 三つの比較演習

ポリシーは新しい再検証を始める前に設定し、その実行のログ収集まで維持します。アラートを off から on に変えるときは新しい有効化時刻を記録し、切れていた区間のリクエストが以後の照会で遡及検知されないようにします。切る前にすでに始まった検索は完了し得るため、状態を確認してから新しい演習リクエストを送ります。同じ脆弱性と同じ Splunk 接続を使い、新しい UUID の実行を作ります。

| 設定 | コマンド | 期待する観測 |
| --- | --- | --- |
| 検査だけしてアラートを発生 | `mode detection`, `alerts on` | 監査ログの許可措置と、同じ UUID の実際のアラート |
| 攻撃の遮断とアラートの発生 | `mode blocking`, `alerts on` | 監査ログの明示的な遮断措置と、同じ UUID の実際のアラート |
| 検査だけしてアラートを切る | `mode detection`, `alerts off` | 監査ログはあるが、その UUID のアラートはない |

```sh
# 検知されるがリクエストは通過する基準実行
./scripts/lab/purple-lab.sh mode detection
./scripts/lab/purple-lab.sh alerts on

# 基準実行と根拠収集が終わったあと遮断ポリシーを適用
./scripts/lab/purple-lab.sh mode blocking
./scripts/lab/purple-lab.sh alerts on

# 見逃しを確認する別実行
./scripts/lab/purple-lab.sh mode detection
./scripts/lab/purple-lab.sh alerts off
```

`mode` は WAF コンテナを再作成するため、モードを変えたあと準備状態を確認し、新しい Liminwall 再検証を開始します。次の HTTP 確認が成功するまで待ちます。この準備リクエストには実行 UUID を入れません。

```sh
./scripts/lab/purple-lab.sh status
curl --fail --silent --show-error \
  -H 'Host: purple-lab-target:8080' \
  http://localhost:18790/healthz
```

表の結果は期待値です。実際のリクエストがルールに一致し診断が正常完了したか、同一 UUID の監査・アラートが収集されたかを確認したうえで、Liminwall が判定します。正常リクエストは攻撃遮断の期待値に含めません。再検証が失敗・中断した、または監査ログがなければ、見逃しとは確定しません。WAF 遮断は手前の防御ポリシーの効果であり、Juice Shop 内部の脆弱なコードが除去された証拠ではありません。

防御検証画面で **改善前の基準実行** を選び、適用したポリシー変更を書いたあと改善実行を開始します。WAF モードとアラートルールの変更は演習用ポリシーであり、Liminwall に保存された Splunk 接続設定や脆弱性対象は維持したまま比較できます。

## ファイルでも同じ根拠を確認する

```sh
./scripts/lab/purple-lab.sh export \
  --uuid '画面に表示された実際の実行 UUID' \
  --start '2026-10-10T12:00:00+09:00' \
  --end '2026-10-10T12:05:00+09:00'
```

UUID と上の例の時刻を、実際の実行の値に置き換えます。開始・終了時刻には `+09:00` や `Z` のようにタイムゾーンのある ISO 8601 値を入力し、実行開始の 30 秒前から終了の 60 秒後までを含めます。実際の実行 UUID と、その時間範囲の Splunk 監査・アラート `_raw` を JSONL で書き出し、ファイル方式で検証できます。出力フォルダの `audit.jsonl`、`alert.jsonl`、`manifest.json` を保管します。エクスポートは収集の完全性を自動では確認せず、manifest の `completeness_confirmed` は既定で `false` です。アラートを切った演習なら、アラートファイルが空かを確認し、**照会範囲にアラートなし** を選びます。ログがない、またはエクスポートが失敗した状態を、アラートなしとして確認しないでください。

ファイルアップロードのフィールド対応は、エクスポートが案内した値で指定します。ログの `target` は演習資産 `purple-lab-target:8080` であり、実際のリクエストの Host 値は `request_host` として別に残します。原本の ModSecurity 監査ログは `evidence-local/purple-lab/logs/modsec_audit.log`、正規化した監査ログは同じフォルダの `audit.jsonl` に残します。`allowed` は WAF ポリシーがリクエストを許可したという意味であり、脆弱性悪用の成功や応答本文の送達完了を証明しません。全体収集の確認は、実行開始の 30 秒前から終了の 60 秒後までの監査・アラートが含まれ、収集の欠落や上限超過がないときだけ選びます。ファイルアップロードと Splunk 照会の意味・上限は [防御検証ガイド](purple-validation.md) を参照してください。

## 結果が判断不能のとき

- **診断がまだ進行中、または失敗・中断した:** 診断の会話で LLM・対象への到達と再現の有無を確認します。正常完了した新しい実行で検証します。
- **同じ UUID の監査ログがない:** 実際のリクエストが WAF 手前のアドレスへ行ったか、検証ヘッダが記録されたかを確認します。
- **監査ログの措置が欠ける:** 実際の WAF 措置を載せた `action` フィールドを接続に対応付けます。HTTP 403 を遮断フィールドの代わりに使わないでください。
- **アラートがない:** アラートルールの有効状態、ルール条件の一致、ログ配送をそれぞれ確認します。単なるログ検索結果をアラートの代わりに使わないでください。
- **収集が遅い:** 配送と検索処理が完了したあと、同じ実行で再収集します。Liminwall の照会区間は終了後 60 秒に固定されているため、この区間より遅いイベント時刻のアラートは別調査が必要です。
- **検索の警告・行数上限の超過:** 監査・アラートそれぞれ 200 件以内の再現リクエストで再び検証します。部分結果で見逃しを確定しないでください。

過去の攻撃の流れを調べるには、**侵害調査 → ログ根拠の準備** で、UUID で狭めたファイルの代わりに、その対象の期間全体の記録を選びます。Splunk の直接照会とファイルアップロードの両方を使え、詳しい順序は [侵害調査ガイド](../security/cert-investigation.md) にあります。

## 演習環境の停止

```sh
./scripts/lab/purple-lab.sh stop
```

演習環境だけを停止し、データは残します。Liminwall と PostgreSQL は既存の実行構成で管理します。次の演習では再び `start` を実行し、状態・ポリシー・アラート設定を確認してください。
