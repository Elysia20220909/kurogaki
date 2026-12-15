日本語 · [English](README.en.md)

# Liminwall 検知ルール

> このリポジトリの正本は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

> このディレクトリは、[防御・検知ガイド（../docs/defense.md）](../docs/security/defense.md)（[日本語](../docs/security/defense.md)・[English](../docs/security/defense-en.md)）第4節「検知ルール」の
> 疑似ルールを、各自の SIEM・EDR のクエリ言語へ変換してすぐ配備できる、ベンダー中立の
> [Sigma](https://sigmahq.io) 形式へ移したものです。ここに載る指標はすべて、**推定ではなく**この
> リポジトリのソースで実際に確認した文字列または行動に根拠を置きます。すべてのルールは、自分が所有するか書面で
> 許可を受けたシステムを守る**防御・検知の目的にだけ**使ってください。

## アトミック（atomic）ルール

- **`sigma/liminwall_enrich_user_agent.yml`**: Liminwall の資産エンリッチメント（`enrich/enrich.go`）が送るインバウンドの
  `liminwall-enrich/1.0` User-Agent です。対象側で観測する補助指標です。`level: high`。
- **`sigma/liminwall_selfupdate_egress.yml`**: 自己更新ルーチン（`selfupdate/github.go`）が外へ出す
  アウトバウンドの `liminwall-selfupdate` User-Agent です。ホスト・フォレンジックの観点での送信（egress）指標です。
  `level: medium`。
- **`sigma/liminwall_guard_audit_framing.yml`**: ツール呼び出しが遮断されたとき監査ログに記録される、プラットフォーム
  ガードの統制マーカー（`guard/guard.go`）です。ホスト・フォレンジック指標です。`level: high`。
- **`sigma/destructive_command_hunting.yml`**: Liminwall ガードの既定の拒否一覧（`db/db.go` のシード）を
  そのまま反映した、破壊的なシェル・DB コマンドです。Liminwall 固有のシグネチャではなく、一般的なハンティングの手がかりです。
  `level: medium`。
- **`sigma/liminwall_recording_proxy_ca.yml`**: 記録プロキシが `_ca/mitmproxy-ca-cert.pem` の配置で
  生成する MITM CA 証明書ファイル（`traffic/traffic.go`）です。ホスト・フォレンジックのアーティファクトであり、ファイル名
  自体は単独で動かした mitmproxy と共有されるため、ハンティングの手がかりとして扱います。`level: medium`。

## 相関（correlation）ルール: 行動ベース

静的な文字列は変えられますが、行動は隠しにくいものです。[`sigma/correlation/`](sigma/correlation/)
の Sigma **相関**ルールは、防御ガイド（第4.1〜4.2節、第4.4節）の行動ベースの層を載せます。各相関ルールは
上のアトミックルールを `id` で参照するため、参照を解くには相関ファイル単体ではなく `sigma/` ツリー全体を
変換します（下記を参照）。

- **`sigma/correlation/liminwall_enrich_scan_velocity.yml`**: 一つの送信元が短い時間窓の中で浴びせる
  `liminwall-enrich/1.0` プローブの束です（エンリッチメントは同時実行数 4 で、レート制限なしに動きます）。単発ルールが
  見逃す速度を捉えます。`event_count`、`level: high`。
- **`sigma/correlation/liminwall_enrich_fanout.yml`**: 一つの送信元がエンリッチメント User-Agent を、互いに**異なる**
  複数のホストへ運ぶ場合です。資産一覧の全体へ機械的な速度で広がる様子で、量（volume）だけではなく
  幅（breadth）が手がかりです。`value_count`、`level: high`。
- **`sigma/correlation/liminwall_guard_block_burst.yml`**: 一つのホストでプラットフォームガードの統制マーカーが繰り返し
  残る場合です。マーカーを引用した文書ではなく、動いている Liminwall の実行が自分のガードに触れている
  という信号です。`event_count`、`level: high`。
- **`sigma/correlation/liminwall_guard_marker_then_destructive.yml`**: 一つのホストで、時間窓の中にガード
  マーカーと破壊的コマンドが一緒に現れる場合です（防御ガイド §4.2、多段階）。Liminwall 固有のマーカーを、それ
  だけでは一般的な破壊コマンドの信号と組み合わせて特異度を上げます。`temporal`、`level: high`。

閾値と時間窓は保守的な既定値です。各自のベースラインに合わせて調整してください。§4.2 の純粋な
ウェブ多段階の事例（列挙 → プローブ → 認証）は、そのパターンが単一の Liminwall 固有 User-Agent に還元されないため、
環境ごとの基本ルールが別に必要です。出発点にできる一般的な行動ベースの Sigma ベース
テンプレートは [防御ガイド §4.2](../docs/security/defense.md)（[日本語](../docs/security/defense.md#42-siem-相関ルール)・[English](../docs/security/defense-en.md#42-siem-correlation-rules)）に置いてあります。Liminwall のソースで根拠を
固定できないため、ここでテストするルールツリーには入れていません。

## ネットワークルール（Suricata）

Sigma はホストとログのテレメトリを扱います。ネットワーク上で観測される Liminwall の User-Agent は二つで、
どちらも [`suricata/`](suricata/) に [Suricata](https://suricata.io) ルールとして入っています。エンリッチメント
プローバの `liminwall-enrich/1.0`（`enrich/enrich.go`）には存在シグネチャ一つと高速列挙の変形一つ（sid
1000001・1000002）が、norma SDK の WebFetch ツールが攻撃段階で送る `norma/0.4`（`github.com/Autumn-27/norma/tool/webfetch.go`）には
存在シグネチャ一つ（sid 1000003）が対応します。それ以外の worker ツール（Bash で実行する `curl`・`nmap` など）は
独自の User-Agent を使うため Liminwall 固有の指紋がなく、ネットワーク層は意図的にこの二つの UA だけに狭く
絞っています。範囲と TLS の注意、`suricata -T` と参照 pcap で検証する方法は
[`suricata/README.md`](suricata/README.md) を参照してください。

## ATT&CK カバレッジ

これらのルールがタグするテクニックは、[MITRE ATT&CK](https://attack.mitre.org/) Navigator レイヤー
[`attack/liminwall_navigator_layer.json`](attack/) にまとめてあります。六つのタクティク（偵察、コマンド＆コントロール、実行、インパクト、
資格情報アクセス、収集）にまたがる八つのテクニックで、各テクニックはルールの `attack.*` タグに根拠を置き、検知の強さ（Liminwall 固有のシグネチャか、
一般的なハンティングの手がかりか）で点数を付けています。[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
で開くと、どの Liminwall の行動をどのルールが覆うかが見えます。点数の付け方とテクニック↔ルールの対応、そして
正直な範囲（カバレッジは完全性ではありません）は [`attack/README.md`](attack/README.md) を参照してください。
[一貫性テスト](tests/attack/run.sh) が、レイヤーとルール集合が互いにずれないように保ちます。

## 侵害指標の一覧（機械可読）

検知ロジックではなく原子指標そのものが欲しい防御者のために、
[`indicators/liminwall_indicators.csv`](indicators/) は Liminwall が外へ出す固有の指紋を CSV 一ファイルに
集めました。脅威インテリジェンスのプラットフォームや SIEM のルックアップテーブル、ホストのトリアージ用チェックリストへすぐ
入れられるよう、エンリッチメントと自己更新の User-Agent、ガードの監査マーカー、サーバーとプロキシの既定エンドポイント、記録
プロキシの CA 証明書、そして PostgreSQL の探索グラフのスキーマ指紋を載せ、各行には根拠となったソース
ファイルと（あれば）その上に立てたルールを併記しています。同じ指標をそのまま
取り込める [MISP](https://www.misp-project.org/) イベント
（[`indicators/liminwall_indicators.misp.json`](indicators/)）でも提供するので、MISP を使うか、そこから
STIX へ書き出す防御者は CSV の列を手で対応付ける必要がありません。ルールに根拠のある指紋は `to_ids`
で示し、ホストのフォレンジック用ポートとスキーマ指紋は示していません。一般的なハンティングの手がかり（破壊コマンド）と、
norma SDK が共有する `norma/0.4` WebFetch User-Agent（Suricata sid 1000003 が捉えるネットワーク署名であり、
Liminwall 固有の文字列ではありません）は、誤検知を避けるため取り込み用の一覧から意図的に外しました。列の構成、MISP の型の対応、正直な注意、そして CSV と
MISP イベントがずれないように保つ一貫性テストは [`indicators/README.md`](indicators/README.md) を
参照してください。

## ホストのトリアージ

上のルールは、SIEM・ネットワークセンサー・脅威インテリジェンスのプラットフォームを使う防御者のためのものです。それとは別の対応者、つまり
SIEM なしに不審なホスト一台のシェルの前に立つ人のために [`triage/liminwall_host_triage.py`](triage/) を置きます。ローカルの
状態だけで「ここで Liminwall が動いたか」に答える、読み取り専用のスクリプトです。同じ指紋を点検し、それに加えて
**CSV が意図的に Sigma ルールなしで置いた三つのホスト・DB 指標**（サーバーのリッスンポート、記録プロキシのエンドポイント、
PostgreSQL の探索スキーマ）まで点検します。この三つはログやネットワークでは観測されず、ホストで直接確認する
ほかありません。また、記録器が子プロセスへ注入する環境変数の痕跡、つまり実行中のプロセスがプロキシ変数と
mitmproxy CA の信頼変数を一緒に持つか（`agent/worker.go`）を、`/proc` または `--proc-from` のダンプで確認します。
各発見は、対応する侵害指標の行と同じ限界を持つトリアージの手がかりです。詳しくは
[`triage/README.md`](triage/README.md) にあり、組み込みの `--self-test` が下のマージゲートとして動きます。

## テスト

ルールには、Docker さえあれば動かせる再現テストが [`tests/`](tests/) に同梱されています。

- **Suricata**（[`tests/suricata/run.sh`](tests/suricata/run.sh)）: まずルールファイル全体が
  `suricata -T --init-errors-fatal` で読み込まれるかを検証し（どのキャプチャも触れないルールでも
  パース失敗は捉えます）、scapy で決定的なキャプチャを合成したあと `suricata -r` でその上を回し、存在ルールが
  プローブごとに一度発火し、速度ルールが閾値を超えると掛かり、良性（benign）User-Agent のキャプチャでは
  アラートが 0 であることをアサートします。バイナリのキャプチャはコミットせず、実行のたびに作り直します。
- **Sigma**（[`tests/sigma/run.sh`](tests/sigma/run.sh)）: 下の「検証と変換」の `sigma check` と
  `sigma convert` の検証を、実行できるテストとして回します。エラー 0 と、ツリー全体がバックエンドのクエリへ
  コンパイルされることと、各アトミック指標の文字列がそのクエリまで残ることと、相関ルールが単体では変換に失敗することを
  アサートします。最後のアサートは、相関ルールが参照するアトミックルールに実際に依存することを証明します。
- **Sigma のライブなイベントマッチ**（[`tests/sigma_match/run.sh`](tests/sigma_match/run.sh)）: 上の Sigma テストが
  ルールの妥当性とコンパイルを証明するなら、このテストはアトミックルールと相関ルールが実際に発火するかを証明します。
  各アトミックルールについて、代表的な悪意のあるサンプルイベントがルールを発火させ、正常なサンプルイベントは発火させないことを
  アサートします（例: `.mitmproxy/` の下にある単独の CA ファイルは、`_ca/` ディレクトリまで一緒に要求する記録プロキシのルールを
  発火させません）。各相関ルールについては、閾値を時間窓の中で一つのグループが満たす陽性のタイムラインで
  発火し、閾値未満・窓の超過・グループの分割・レグ欠落のタイムラインでは沈黙することをアサートします。パースはすべて pySigma に
  任せ、テストはコンパイルされた条件ツリーと集約仕様だけを歩き、相関ルールがどのイベントを食うかはアトミックルールと
  同じマッチャで判定します。「回して確かめられない検知ルールは主張にすぎない」という原則を、Suricata と同じように Sigma 側にも
  適用します。
- **ATT&CK レイヤー**（[`tests/attack/run.sh`](tests/attack/run.sh)）: ATT&CK カバレッジレイヤーが
  ルールと一貫して保たれるかを確認します。点数を付けたテクニックとタクティクが、ルール集合の `attack.*`
  タグと正確に一致し、各テクニックは実在するルールファイルを指さなければなりません。レイヤーを更新せずにルールを
  足すと（またはその逆だと）テストが失敗します。
- **指標の根拠（source-of-truth）**（[`tests/indicators/run.sh`](tests/indicators/run.sh)）: 各ルールが
  固定した指標が、上流のソースが今も出しているその文字列であるかを確認します。`enrich/enrich.go` の
  `liminwall-enrich/1.0`、`selfupdate/` の `liminwall-selfupdate`、`guard/guard.go` のガードマーカー、`db/db.go`
  の破壊トークンが、ルールにもまだ固定されているかを見ます。ほかの三つのテストが見逃すドリフト、つまりすべての
  ルールがコンパイルされ発火しているあいだに、上流の再同期が User-Agent やマーカーを変えてしまう場合を
  捉えます。同じテストが機械可読の [`indicators/liminwall_indicators.csv`](indicators/liminwall_indicators.csv)
  を読み直し、公開されたすべての行がソースとルールに根拠を持ち続けることをアサートするので、防御者が取り込む成果物も
  古くなりません。最後に、読むすべての上流ソースが CI ワークフローの `push`・`pull_request` のパスフィルタに
  入っていることをアサートし、新しく固定したソースだけを触る PR がテストを飛ばして、そのドリフトがマージ
  ゲートを通り抜けないようにします。これで「推定ではなく、このリポジトリのソースで確認した文字列に
  根拠を置く」（上記）という約束が、言葉ではなくガードになります。
- **MISP エクスポートの一貫性**（[`tests/misp/run.sh`](tests/misp/run.sh)）: MISP イベント
  （[`indicators/liminwall_indicators.misp.json`](indicators/liminwall_indicators.misp.json)）が妥当な MISP
  文書であることを証明します。[pymisp](https://github.com/MISP/PyMISP) で読み込まれ、pymisp のオブジェクトモデルは
  実在しない属性型を拒否するため、この成果物は MISP のように見えるだけではなく、実際に
  取り込めます。また上の CSV と行単位で同期していることをアサートします。同じ値、指標ごとに意図した MISP
  の型・カテゴリ、そして CSV の正直さをそのまま反映する `to_ids`・`disable_correlation` フラグが
  一致しなければなりません（ルールに根拠がある = 対処できるので `to_ids` on、ホストのフォレンジック用ポート = トリアージのヒントなので
  `to_ids` off で相関を無効化）。このイベントは CSV と並べて手で管理します。CSV にない説明
  コメント・UUID・タグを持つため、CSV の行を足したり外したり型を変えたりするときは、同じコミットで MISP イベントも
  直し、両者が一致するまでこのテストが失敗します。
- **Sigma バックエンドの移植性**（[`tests/sigma_backends/run.sh`](tests/sigma_backends/run.sh)）: ルールが
  Splunk の例一つを超えて変換されることを証明します。ツリー全体（アトミック + 相関）が Splunk、Elasticsearch の `eql`
  ターゲット、Grafana Loki へコンパイルされ、五つのアトミックルールは Sigma 相関に未対応のバックエンド（Elasticsearch
  `lucene`、Microsoft の `kusto` バックエンド）でもコンパイルされます。下の「検証と変換」のバックエンドごとの対応
  表を、再実行できる点検で支えます。
- **SigmaHQ の慣例リント**（[`tests/sigma_lint/run.sh`](tests/sigma_lint/run.sh)）: SigmaHQ 検証器
  全体（`pySigma-validators-sigmahq` プラグイン。素の `sigma check` はこれを読み込みません）を
  [`tests/sigma_lint/validators.yml`](tests/sigma_lint/validators.yml) に文書化した基準に合わせて
  回し、issue 0 をアサートします。また検証器全体が実際に動き、意図的に除外した文書化済みの四つの
  検査だけが残ることを確認するので、ルールが新しい慣例の問題（大文字小文字を誤ったタイトル、分類体系から外れた
  フィールド）を一つでも持ち込むとビルドが失敗します。

八つのルールテストとは別に、ルールではない三つのゲートが同じ CI ワークフローと [`tests/run-all.sh`](tests/run-all.sh)
で一緒に動きます。一つ目はハーネス同期検査（run-all.sh・CI・スイートのディレクトリが同じスイートを同じ順で呼ぶかの
確認）です。二つ目は [ホストのトリアージツール](triage/) の `--self-test`（[`tests/triage-selftest.sh`](tests/triage-selftest.sh)）
で、合成ホストを作り、すべてのトリアージ点検が発火することと、きれいなホストでは発見が 0 件であることをアサートします。三つ目は
防御ガイドのインライン Sigma 相関テンプレートの整合検査（[`tests/check-defense-template.sh`](tests/check-defense-template.sh)）
で、防御ガイドがそのテンプレートについてアサートした事実を再現します。`sigma check` が通り、splunk・eql・loki へ
変換され、lucene・kusto は相関ルールを拒否し、日本語版と英語版のルール本文がバイト単位で同じかを
確認します。このテンプレートはルールツリーの外の散文として入っているため、上流の `sigma-cli` が上がってその主張が古くなっても、ほかの
どのスイートも捉えられないからです。

各スクリプトは、アサートが一つでも失敗すると 0 以外のコードで終了します。[`tests/README.md`](tests/README.md)
を参照してください。

## これらのルールを正直に読む

- **静的な指標は変えられます。** 運用者が User-Agent を別の値に設定できるため、
  `liminwall-enrich/1.0` や `liminwall-selfupdate` が**ないからといって安全だという意味ではありません。** 長く残る
  信号は*行動*です。一つの送信元が偵察 → 列挙 → プローブ → 認証・注入の試みへと続き、応答に適応し、
  休まず動く様子です。その層は防御ガイド（第1節・第2節・第4.1〜4.2節）で説明し、上の
  `sigma/correlation/` ルールが配備できる相関（速度、ファンアウト、ガード遮断の束、そしてガード
  マーカーと破壊コマンドの多段階）として載せました。純粋なウェブ多段階の事例は、今も環境ごとの基本ルールが必要です。
- **破壊コマンドのルールは一般的なハンティングです。** Liminwall ガードの拒否一覧を反映しますが、同じコマンドは正当な
  管理者も実行します。ヒットは手がかりとして扱い、環境に合わせて許可リストを置き、それだけで Liminwall だと
  断定しないでください。
- **ポート指標は Sigma ではなくホストのフォレンジック用です。** Liminwall サーバーの既定 `:8787` と記録プロキシ
  `127.0.0.1:8788`（`cmd/liminwall/main.go`）は、疑わしいホストで `ss`・`netstat` を使って確認するほうが
  よいです。そのため騒がしいネットワークルールとしては載せず、防御ガイドに文書化し、トリアージ用に
  [指標 CSV](indicators/) へ上げました。[ホストのトリアージスクリプト](triage/) は、まさにこうしたホストローカルの点検（ポート、
  記録プロキシのアーティファクト、ログマーカー、PostgreSQL スキーマ）を、シェルには届くが SIEM がない対応者のために
  代わりに回します。

## 検証と変換

これらのルールは [sigma-cli](https://github.com/SigmaHQ/sigma-cli)（pySigma）で検証しました。再現するには:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install sigma-cli

# 構造とベストプラクティスの検証（期待: エラー 0、issue 0）
sigma check detections/sigma/

# この独立したルール集合のための、文書化された基準で SigmaHQ の慣例をすべて検査する（期待: issue 0）。
# 上の素の `sigma check` は、これらの検証器を読み込みません。
pip install pySigma-validators-sigmahq
sigma check --validation-config detections/tests/sigma_lint/validators.yml detections/sigma/

# 対象のクエリ言語へコンパイルする。例: Splunk
sigma plugin install splunk
sigma convert -t splunk --without-pipeline detections/sigma/liminwall_enrich_user_agent.yml

# 相関ルールが id で参照するアトミックルールを解けるよう、ツリー全体を変換する
sigma convert -t splunk --without-pipeline detections/sigma/
```

基準は SigmaHQ の慣例をすべて強制しますが、SigmaHQ モノレポのファイル整理体系と分類体系を含む四つの
検査だけは、この独立したルール集合には当てはまらないため除外します。各除外とその根拠は
[`tests/sigma_lint/validators.yml`](tests/sigma_lint/validators.yml) に文書化してあり、上のリントテストが
強制します。

### Sigma バックエンドの移植性

`sigma/correlation/` ルールはアトミックな基本ルールを `id` で参照するため、Sigma 相関の変換に対応する
バックエンドでだけ変換されます。その対応はバックエンドごとに違うので、`-t` の選択が重要です。下の表は固定した
基準（`sigma-cli` 3.1.0、互換のある最新バックエンド）に合わせて測り、
[`tests/sigma_backends/run.sh`](tests/sigma_backends/run.sh) が再現します。

- **ツリー全体（アトミック + 相関）の変換:** Splunk（`-t splunk`）、Elasticsearch EQL（`-t eql`）、
  Grafana Loki（`-t loki`）。`detections/sigma/` をそのまま変換すると、相関クエリまで一緒に得られます。
- **アトミックルールのみ（相関はまだ未対応）:** Elasticsearch Lucene（`-t lucene`）、
  OpenSearch（`-t opensearch_lucene`）、そして Sentinel・Defender XDR を狙う Microsoft の `kusto`
  バックエンド（`-t kusto`）。これらでは五つのアトミックルールを変換し、相関の時間窓は製品の中でネイティブに
  表現します（例: Sentinel の予約分析の `summarize ... by bin(TimeGenerated, 30m)`）。ディレクトリ全体を
  渡すと "Backend does not support correlation rules" で変換が止まります。

```sh
# アトミックルールのみ。例: Microsoft Sentinel / Defender（kusto バックエンド）
sigma plugin install kusto
sigma convert -t kusto --without-pipeline \
  detections/sigma/liminwall_enrich_user_agent.yml \
  detections/sigma/liminwall_selfupdate_egress.yml \
  detections/sigma/liminwall_guard_audit_framing.yml \
  detections/sigma/liminwall_recording_proxy_ca.yml \
  detections/sigma/destructive_command_hunting.yml
```

固定したバージョンで分かっている境界: Elasticsearch の ES|QL ターゲット（`-t esql`）はガードマーカーのルールを拒否するため
（`String value expressions are not supported`）、そこでは残りの三つのアトミックルールを変換してください。そして
IBM QRadar プラグイン（`ibm-qradar-aql`）は固定した pySigma と互換がないため `--force-install` が
必要で、テストでは扱いません。環境に入っているバックエンドは `sigma list targets` で確認してください。

上の例は `--without-pipeline` を使い、ルール本文の一般的なフィールド名（`cs-user-agent`・`cs-host`・
`CommandLine`）をそのまま出します。製品のスキーマに合わせるにはそのフラグを外し、`-p` で処理
パイプラインを適用してください（`sigma list pipelines` を参照）。ただし製品パイプラインはフィールド名を対応付けますが、
ルールの一般的な `logsource` が指定しない対象テーブルを追加で要求することがあります。たとえば
`-p sentinel_asim` は、データに合う `query_table` を設定するまで "Unable to determine table name"
で止まるので、配備の前にフィールドと宛先テーブルを環境に合わせて対応付けてください。

## 貢献

検知とハードニングの貢献を歓迎します。新しいルールは、すべての指標を観測できる事実に根拠を置き、限界を
`description` に明らかにし、SigmaHQ 検証器の基準をきれいに通過し
（`sigma check --validation-config tests/sigma_lint/validators.yml`）、攻撃の案内として読める内容を
含まないようにしてください。[`../CONTRIBUTING.md`](../CONTRIBUTING.md) を参照してください。
