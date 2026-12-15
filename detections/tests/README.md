日本語 · [English](README.en.md)

# Liminwall 検知ルールのテスト

> このリポジトリの正本は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

[`../`](../) の下にある検知ルールが実際に発火するか、そしてそれに劣らず重要な、良性（benign）の
トラフィックでは沈黙するかを、再現可能に証明する回帰テストです。回して確かめられない検知ルールは
主張にすぎません。これらのテストは、ルールファイルと防御ガイドに書いた主張を、レビュアーがソースから
もう一度回せるものに変えます。

バイナリのパケットキャプチャはリポジトリに入れません。キャプチャは**実行のたびに決定論的に生成**し、終わったあと
消すので、テストは不透明な固定ファイルではなく読めるソースとして配布され、リポジトリを膨らませ
ません。

## すべてのスイートを一度に実行する: [`run-all.sh`](run-all.sh)

[`run-all.sh`](run-all.sh) は下の八つのスイートを CI と同じ順で一つのコマンドにすべて回すので、八つの
`run.sh` スクリプトを手で一つずつ呼ばなくても済みます。前のスイートが失敗しても各スイートは最後まで
回り、スクリプトは最後にスイートごとの PASS/FAIL を一行で要約して出し、一つでも失敗すると 0 以外の
コードで終了します。

スイートを回す前に、ハーネスの自己点検（[`check-harness-sync.sh`](check-harness-sync.sh)）を先に実行します。
この点検は、上のスイート一覧、[CI](../../.github/workflows/detections.yml) のスイートごとのステップ、ディスク上のスイート
ディレクトリの三つが、互いに違うスイートや違う順を指すと実行を失敗で終わらせます。これは八つのスイートが
自分では見られない唯一の隙間です。三か所のうち一か所にだけ配線されたスイート（例: `run-all.sh` の項目なしに CI
ステップだけ足す、またはどちらにも入れないディレクトリ）は、スイートごとのテストをすべて通りながらも、ローカルで
緑だった `run-all.sh` がもはや緑の CI を意味しなくなります。この点検は九つ目のスイートではなくゲートなので
下の要約には現れず、検知スイートは八つのままです。

ゲートはあと二つ、同じ方式で動きます。スイートのループの前に回り、要約には現れず、スイートとしては数え
ません。一つは [ホストのトリアージツール](../triage/) の `--self-test`（[`triage-selftest.sh`](triage-selftest.sh)）で、
もう一つは防御テンプレートの整合検査（[`check-defense-template.sh`](check-defense-template.sh)）です。後者は
防御ガイドがインラインの Sigma 相関テンプレートについてアサートした事実（`sigma check` の通過、splunk・eql・loki への変換、
lucene・kusto の相関拒否、日本語版と英語版のルール本文のバイト単位の同一）を再び回します。そのテンプレートは
[`../sigma/`](../sigma/) のルールツリーの外の散文として入っているため、上流の `sigma-cli` が上がって主張が古くなっても、ほかの
どのスイートも捉えられないからです。

```sh
detections/tests/run-all.sh
```

期待する出力（省略）:

```
===== detection suites summary =====
  PASS  sigma
  PASS  sigma_match
  PASS  sigma_lint
  PASS  sigma_backends
  PASS  suricata
  PASS  attack
  PASS  indicators
  PASS  misp
RESULT: PASS
```

失敗が一つでもあると 0 以外のコードで終了するので、pre-commit フックへそのまま入れられます。すぐ使える
例がリポジトリ最上位の [`.pre-commit-config.yaml`](../../.pre-commit-config.yaml) にあります。
`pip install pre-commit && pre-commit install` で入れると、検知ルールか、そのルールが固定した上流のソース
ファイルを触るコミットでランナーが発火します。CI と同じ範囲です。個別のスイートが認識するイメージ・バージョンの
上書き（`PYTHON_IMAGE`、`SIGMA_CLI_VERSION`、`SIGMAHQ_VALIDATORS_VERSION`、`SURICATA_IMAGE`）はランナーが
そのまま引き継ぐので、そのどれを export してもすべてのスイートへ一度に適用されます。

## Suricata: [`suricata/`](suricata/)

[`suricata/run.sh`](suricata/run.sh) は [`../suricata/liminwall.rules`](../suricata/liminwall.rules) の
ネットワークルールを端から端まで回し、五つの性質をアサートします。

- **妥当性**: ルールファイル全体が `suricata -T --init-errors-fatal` で読み込まれるので、下のどのキャプチャも
  触れないルールでも、パースや初期化に失敗すると捉えます。ただの `suricata -r` はそのようなルールを
  飛ばしても 0 で終了するため、この読み込み検査は Sigma スイートの `sigma check` 妥当性アサートに当たる
  Suricata 側の装置です。
- **存在（エンリッチメントプローバ）**: sid `1000001` がエンリッチメントプローブごとに正確に一度発火します。
- **速度**: ソースあたり 300 秒に 30 リクエストという `detection_filter` の閾値を超えると sid `1000002` が
  発火します。
- **存在（WebFetch）**: sid `1000003` が norma WebFetch リクエストごとに正確に一度発火し、同じキャプチャでは
  エンリッチメントプローバの sid は沈黙します。二つのネットワークシグネチャがそれぞれ発火するだけでなく、互いに特異であることを
  確認します。
- **特異性**: ほかは同じで User-Agent だけを良性（benign）のブラウザに変えたキャプチャは、Liminwall のアラートを
  **一つも**出しません。

[`suricata/gen_pcap.py`](suricata/gen_pcap.py) は [scapy](https://scapy.net) でキャプチャを作ります。
固定した一つのソースから出る N 個の独立した平文 HTTP リクエスト/レスポンスのフローを、それぞれ指定した User-Agent を
載せて、固定した基準タイムスタンプから 1 秒間隔で配置します。ファイルを書くだけで、パケットを送ったり
ネットワークに触れたりはしません。

### 実行

Docker さえあれば足ります。scapy と Suricata はどちらもコンテナで動きます。

```sh
detections/tests/suricata/run.sh
```

期待する出力（省略）:

```
  PASS  ruleset loads with zero parse/init errors (suricata -T)
  PASS  sid 1000001 presence: one alert per probe  (got 35, want eq 35)
  PASS  sid 1000002 velocity: fires past 30-in-300s  (got 5, want ge 1)
  PASS  sid 1000003 presence: one alert per WebFetch request  (got 8, want eq 8)
  PASS  enrich sids stay silent on norma traffic (specificity)  (got 0, want eq 0)
  PASS  benign browser UA produces no Liminwall alerts  (got 0, want eq 0)
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了するので、CI や pre-commit フックへそのまま入れられ
ます。内部にミラーがあるなら `SURICATA_IMAGE` / `PYTHON_IMAGE` でイメージを上書きしてください。

### 速度のアラート数を正確な値ではなく下限でアサートする理由

`run.sh` は存在のアラート数（`1000001 == 35`・`1000003 == 8`）と良性のアラート数（`== 0`）を正確にアサートします。
これらはエンジンのバージョンに依らないからです。一致するリクエストごとにアラート一つ、別の User-Agent には不一致です。速度
ルールのアラート数は、特定の Suricata リリースが境界で `detection_filter` の閾値をどう扱うかに依存する
ため、テストは `>= 1` でアサートし、基準値は別に記録します。**Suricata 8.0.7** では基準
実行が sid `1000002` にアラート **5** 個を出します（300 秒に 30 の閾値を超えたあとの 31–35 番目のフロー）。

## Sigma: [`sigma/`](sigma/)

[`sigma/run.sh`](sigma/run.sh) は [`../sigma/`](../sigma/) の下の Sigma ルールを構造的に、そして
[sigma-cli](https://github.com/SigmaHQ/sigma-cli)（pySigma）でコンパイルして検証し、五つの性質を
アサートします。

- **妥当性**: `sigma check` がツリー全体でエラー 0、条件エラー 0、issue 0 を報告します。
- **コンパイル**: `sigma convert -t splunk` がツリー全体をエラーなしでバックエンドのクエリ言語へ変換します。
- **指標の保存**: 各アトミック指標の文字列（`liminwall-enrich/1.0`、`liminwall-selfupdate`、ガードマーカー、そして記録
  プロキシの CA ファイル名 `mitmproxy-ca-cert.pem`）がコンパイルされたクエリにそのまま残るので、ルールが自分が
  根拠にした文字列を静かに失うことはできません。
- **相関ルールのコンパイル**: [`../sigma/correlation/`](../sigma/correlation/) の行動ルールが捨てられず
  `event_count` / `value_count` の集約を出します。
- **相関ルールが実際に働くこと**: 相関ルール一つだけを*単独で*変換すると失敗します。そのルールがアトミックな
  基本ルールを `id` で参照するからであり、この参照は飾りではなく強制されます。これは上の Suricata
  特異性アサートに当たる Sigma 側の装置です。

これは [`../README.md`](../README.md) で説明した構造とコンパイルの検証を、実行できアサートする形にしたもの
です。下の対になるスイート [`sigma_match/`](sigma_match/) が、アトミックルールと相関ルールの両方へ*マッチ*の半分を
足します。代表的な悪意のあるイベント（またはタイムライン）が各ルールを発火させ、正常なイベントは発火させないことを
確認するので、今や Sigma ルールも Suricata ルールのように、再現可能な検証テストと再現可能なマッチテストを一緒に
持ちます。（雑に手で組んだマッチャがルールを
削り得るという既存の懸念は、パースをすべて pySigma へ委譲して解消しました。信頼モデルは次の節で説明します。）

### 実行

Docker さえあれば足ります。sigma-cli と splunk バックエンドがコンテナで動き、リポジトリには何も書き
ません。

```sh
detections/tests/sigma/run.sh
```

期待する出力（省略）:

```
  PASS  sigma check: 0 errors, 0 condition errors, 0 issues
  PASS  whole tree converts to splunk (exit 0)
  PASS  indicator present: liminwall-enrich/1.0
  PASS  correlation rule fails to convert alone — it requires its atomic base rule
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了するので、CI や pre-commit フックへそのまま入れられ
ます。sigma-cli は基準バージョン（`3.1.0`）で固定されています。内部にミラーがあるなら
`SIGMA_CLI_VERSION` でバージョンを、`PYTHON_IMAGE` でイメージを上書きしてください。

## Sigma のリアルタイムイベントマッチ: [`sigma_match/`](sigma_match/)

[`sigma_match/run.sh`](sigma_match/run.sh) は [`../sigma/`](../sigma/) の下の Sigma ルールが、アトミックルールと
[`../sigma/correlation/`](../sigma/correlation/) の相関ルールをすべて含めて、一致するイベントに実際に*発火*し
正常なイベントには沈黙することを証明します。Suricata スイートがネットワークルールに与える「回して確かめられない検知ルールは
主張にすぎない」という保証を、ホスト・ログ層のルールへ広げたものです。アトミックルールの組と相関ルールの組、あわせて六つの
性質をアサートします。

- **ルールとサンプルの対**: すべてのアトミックルールには [`events/<名前>.json`](sigma_match/events/) のサンプルファイルがあり、
  すべてのサンプルファイルはルールへ辿れます。サンプルなしで足したルールは、検証を受けずに通り抜ける代わりにここで
  失敗します。
- **真陽性（true positive）**: 各ルールが自分の悪意のあるサンプルイベントをすべてマッチします。
- **真陰性（true negative）**: 各ルールが自分の正常なサンプルイベントを一つもマッチしません。たとえば
  `.mitmproxy/` の下にある単独の `mitmproxy-ca-cert.pem` は、記録プロキシのルールを発火させ**ません**。その
  ルールの `|all` 修飾子が、Liminwall が使う `_ca/` ディレクトリまで一緒に要求するからであり、この判別を証明するのが
  まさにマッチテストです。
- **相関ルールとタイムラインの対**: すべての相関ルールには [`events/correlation/<名前>.json`](sigma_match/events/correlation/)
  のタイムラインファイルがあり、すべてのタイムラインはルールへ辿れます。タイムラインの各イベントは相対秒を入れた `ts`
  フィールドを持ちます。
- **相関ルールの真陽性**: 閾値を時間窓の中で一つのグループが満たす陽性のタイムラインで、各ルールが発火します。
  たとえば一つの送信元（`c-ip`）から 10 分以内に互いに異なる 20 個のホストへ広がるリクエストが、収集ファンアウトのルールを
  発火させます。
- **相関ルールの真陰性**: 閾値未満、閾値は満たしたが時間窓を外れた場合、グループが分かれた場合、
  時間相関で片方のレグが欠けた場合には沈黙します。特にリクエスト量は多くても幅（互いに異なるホスト数）が小さい
  バーストは、ファンアウトのルールを発火させ**ません**。幅が信号であり量は信号ではなく、この判別を証明するのが
  まさにマッチテストです。

信頼モデルはこうです。手で組んだコードではなく pySigma が各ルールをパースします。アトミックルールは修飾子と
条件をツリーへコンパイルし（`|contains` → ワイルドカード値、`|all` → AND、`1 of selection_*` → OR）、相関ルールは
集約仕様（種類・group-by・時間窓・閾値条件・参照するアトミックルール）へコンパイルします。[`check.py`](sigma_match/check.py)
はそのツリーと仕様を歩くだけで、相関ルールがどのイベントを食うかはアトミックルールと同じマッチャで
判定するので、権威ある Sigma のロジックは pySigma の中に残ります。明示的に対応しない構文に出会うと、静かに
通さず例外を投げます（fail-closed）。範囲と限界はスクリプトの頭書きに書いてあります。相関ルールの
時間窓は標準のスライディングウィンドウ（マッチするイベントごとに `timespan` の長さの窓を取る）解釈であり、実際の SIEM のウィンドウ
方式は異なり得ます。マッチは**大文字小文字を区別せず**（`sigma/` スイートが狙う splunk バックエンドの
既定であり、破壊コマンドルールの誤検知コメント自体がこれを前提にします）、キーワードマッチは全文の部分文字列検索です。
これはルールのフィールド・値・条件・集約ロジックに対する回帰テストであり、フィールド正規化が異なり得る各自の SIEM で
検証する仕事の代わりにはなりません。

### 実行

Docker さえあれば足ります。pySigma がコンテナで動き、リポジトリには何も書きません。

```sh
detections/tests/sigma_match/run.sh
```

期待する出力（省略）:

```
  PASS  rule/sample pairing: 5 atomic rules, 5 event files, no orphans
  PASS  liminwall_enrich_user_agent: 1/1 positive events matched
  PASS  liminwall_recording_proxy_ca: 2/2 benign events correctly not matched
  PASS  rule/timeline pairing: 4 correlation rules, 4 timeline files, no orphans
  PASS  liminwall_enrich_fanout: fired — 20 distinct hosts from one source within the 10-minute window
  PASS  liminwall_enrich_fanout: quiet — high volume, low breadth: 25 requests from one source but only 4 distinct hosts
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了するので、CI や pre-commit フックへそのまま入れられ
ます。pySigma は基準バージョン（`2.0.0`）で固定されています。内部にミラーがあるなら `PYSIGMA_VERSION`
でバージョンを、`PYTHON_IMAGE` でイメージを上書きしてください。

## Sigma バックエンドの移植性: [`sigma_backends/`](sigma_backends/)

[`sigma_backends/run.sh`](sigma_backends/run.sh) は、ルールが Sigma テストの回す単一の Splunk
例を超えても変換されることを証明し、[`../README.md`](../README.md) のバックエンドごとの対応表を正直に
保ちます。Sigma 相関ルールの変換はバックエンドによって違うので、README はどの `-t` 対象がツリー全体を
受け、どの対象がアトミックルールだけを受けるかを防御者に知らせます。もう一度回して初めて信じられる
主張です。二つの性質をアサートし、どちらも肯定形なので実際の回帰があるときだけ失敗します。

- **相関ルールの移植性**: ツリー全体（アトミック + 相関）が Splunk、Elasticsearch の `eql` 対象、Grafana
  `loki` で変換され、エンリッチメント指標が各クエリにそのまま残ります。相関ルールが Splunk 専用ではないことを
  示します。
- **アトミック専用のフォールバック動作**: 五つのアトミックルールは `lucene` と Microsoft の `kusto` バックエンドでも
  変換されます。これらのバックエンドは固定したバージョンで Sigma 相関ルールの変換に未対応なので、そのバックエンドを
  使う防御者はアトミックルールを配備し、相関ウィンドウはそのバックエンド固有の機能で表現できます。

「バックエンド X は相関ルールを処理できない」という否定形は、あえてアサートしません。そうするとバックエンドが
*改善される*ことが赤いビルドになるからです。正直な限界は README に書いてあり、このテストのコマンドが
それを再現します。[`sigma_backends/check.sh`](sigma_backends/check.sh) はコンテナの内側の半分です。
固定した sigma-cli と四つのバックエンドを入れ、読み取り専用でマウントしたルールツリーを読みます。

### 実行

Docker さえあれば足ります。sigma-cli とバックエンドがコンテナで動き、リポジトリには何も書き
ません。

```sh
detections/tests/sigma_backends/run.sh
```

期待する出力（省略）:

```
  PASS  whole tree (atomic + correlation) converts on 'eql', enrich indicator survives
  PASS  five atomic rules convert on 'kusto', enrich indicator survives
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了します。sigma-cli は固定されており（`3.1.0`、
`SIGMA_CLI_VERSION` で上書き）、バックエンドプラグインは互換のある最新バージョンで入ります。そのためこの
スイートは上流のバックエンドリリースに最も敏感です。対応を落としたプラグインはビルドを赤くし、それは
固定バージョンと README の表を一緒に更新せよという信号です。

## SigmaHQ の慣例リント: [`sigma_lint/`](sigma_lint/)

[`sigma_lint/run.sh`](sigma_lint/run.sh) は、README と `CONTRIBUTING.md` の「`sigma check` をきれいに
通過する」という約束が、pySigma の中核検査だけではなく SigmaHQ の慣例まで含むようにします。ただの
`sigma check` は `pySigma-validators-sigmahq` プラグインを読み込まないので、タイトルの大文字小文字・フィールド名の分類
体系・ログソースの分類体系・参照リンクの慣例は検査されずに通ります。このスイートはそのプラグインを入れ、
[`sigma_lint/validators.yml`](sigma_lint/validators.yml) に文書化した基準に合わせて検査集合全体を
回します。二つの性質をアサートします。

- **文書化した基準がきれいであること**: `validators.yml` と一緒に `sigma check` を回すとエラー 0、issue 0 を
  報告します。
- **集合全体が生きており、文書化した除外だけが残ること**: 除外なしですべての SigmaHQ 検証器を回しても issue が
  報告され、そのそれぞれは `validators.yml` がわざと切る四つの検査のうちの一つです（それ以外はありません）。これは
  空虚を防ぐガードです。プラグインの読み込みに失敗していたら全体の実行は何も報告せず、一つ目の性質が
  誤った理由で通るので、既知の除外項目が必ず現れることを要求します。

四つの除外項目は、SigmaHQ のモノレポのファイル整理方式（ログソース接頭辞の付いたファイル名と `correlation_`
ファイル名）と分類体系（一般的な `application` ログソース、製品名のない `process_creation`）、そしてブランチ対
パーマリンク（permalink）の参照慣例を含みます。どれも、自分のリポジトリの生きた文書を参照する小さく
独立したルール集合には合いません。各除外項目はその根拠を `validators.yml` の中に一緒に書いて
あります。*残りの*すべての SigmaHQ 検査は強制されるので、新しい慣例の問題を持ち込んだルール（大文字小文字が誤ったタイトル、
分類体系から外れたフィールド名）はビルドを赤くします。`pySigma-validators-sigmahq` は固定されており
（`0.21.0`、`SIGMAHQ_VALIDATORS_VERSION` で上書き）、バージョンを上げると新しい慣例が現れることがあり、それは
ルールか文書化した基準を更新せよという信号です。

### 実行

Docker さえあれば足ります。sigma-cli と検証器プラグインがコンテナで動き、リポジトリには何も書き
ません。

```sh
detections/tests/sigma_lint/run.sh
```

期待する出力（省略）:

```
  PASS  sigma check with the documented baseline: 0 errors, 0 issues
  PASS  every reported issue is one of the four documented exclusions
RESULT: PASS
```

## ATT&CK レイヤー: [`attack/`](attack/)

[`attack/run.sh`](attack/run.sh) は [`../attack/liminwall_navigator_layer.json`](../attack/liminwall_navigator_layer.json)
の [ATT&CK カバレッジレイヤー](../attack/) が、カバーすると主張するルールとずれていないかを確認します。ルール
集合からずれたカバレッジレイヤーはない方がましなので、このテストは「これらのルールがこれらの ATT&CK テクニックを
カバーする」を、レビュアーがソースからもう一度回せるものに変えます。アサートすること:

- **妥当なレイヤー**: ファイルが JSON としてパースされ、必須の ATT&CK Navigator v4.x フィールドを持ち、すべての
  項目に正しい形式のテクニック ID と妥当な ATT&CK タクティクがあります。
- **双方向の一致**: 点数が付いたテクニックが Sigma ルールの `attack.*` テクニックタグと*正確に*一致します。
  レイヤーに欠けたルールのテクニックもなく、ルールにないレイヤーのテクニックもありません。タクティクも同じ方式で一致します。
- **根拠があること**: 点数が付いたすべてのテクニックのコメントが実在するルールファイルを指すので、レイヤーが名前の
  変わったルールや削除されたルールを引用することはできません。

これは発火テストではなく一貫性検査です。検知バックエンドは不要で Python 標準ライブラリさえあれば
よいので、Sigma・Suricata テストと違い、バージョンに依存するアラート数はありません。[`attack/check.py`](attack/check.py)
はコンテナの内側の半分です。読み取り専用でマウントした検知ツリーを読み、何も書きません。

### 実行

Docker さえあれば足ります。検査が Python コンテナで動き、リポジトリには何も書きません。

```sh
detections/tests/attack/run.sh
```

期待する出力（省略）:

```
  PASS  scored techniques match the rule set exactly (8: T1059, T1105, T1485, T1489, T1557, T1561.002, T1592, T1595)
  PASS  scored tactics match the rule set exactly (collection, command-and-control, credential-access, execution, impact, reconnaissance)
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了するので、CI や pre-commit フックへそのまま入れられ
ます。内部にミラーがあるなら `PYTHON_IMAGE` でイメージを上書きしてください。

## 指標の根拠（source-of-truth）: [`indicators/`](indicators/)

[`indicators/run.sh`](indicators/run.sh) は、上の三つのテストができない一つのことを証明します。各ルールが
固定した指標が、今も Liminwall 自身のソースが実際に出す文字列であることです。Sigma テストは指標が
ルールからクエリへの*コンパイル*を経て残ることを証明し、ATT&CK テストはレイヤーがルールのタグと一致することを
証明し、Suricata テストはネットワークルールが生成したキャプチャで*発火*することを証明します。どれも、指標が
由来したと主張するソースファイルを辿り返しはしません。これらがすべて見逃す腐敗は、プローバの User-Agent
を `liminwall-enrich/2.0` へ上げたりガードマーカーを書き直したりする上流の再同期です。それでもルールはすべて
コンパイルされ、レイヤーは今も一致し、pcap テストも今も発火します。ところが配備されたルールは実際の
Liminwall トラフィックへのマッチを静かに止めます。各指標について双方向にアサートします。

- **ソースが今も出すこと**: 値が、それを作り出す上流のソースファイルに存在します（`enrich/enrich.go`
  の `liminwall-enrich/1.0`、`selfupdate/` の `liminwall-selfupdate`、`guard/guard.go` のガードマーカー）。値が
  ないことは、ルールがまだ追い付いていない上流の変更を意味します。
- **ルールが今も固定すること**: 値が、それを根拠に立てたルールに存在するので、ルールの編集が指標をソースから
  静かに切り離すことはできません。Suricata ルールは `startswith` 接頭辞で確認し、これはそのルールが
  実際にワイヤをマッチする方式と同じです。
- **拒否一覧の対応**: 破壊的コマンドのトークン（`rm -rf`、`mkfs`、`DROP DATABASE`、`FLUSHALL`）が Liminwall
  ガードの拒否一覧（`db/db.go`）と、それを反映したハンティングルールの両方に現れます。これらは固有の指紋
  ではなく一般的なハンティングの手がかりなので、テストはルールが実際に主張する対応関係だけをアサートします。
- **公開一覧が根拠を保つこと**: 防御者が持っていく成果物である、機械が読む指標一覧
  [`detections/indicators/liminwall_indicators.csv`](../indicators/liminwall_indicators.csv) を行単位で読み
  直します。すべての値は引用したソースファイルにまだ存在し、引用したルールに固定されていなければならず、テストが
  根拠を確認したすべての指紋はこの一覧に現れなければなりません。そのため公開された CSV は、自分が由来したと主張する
  ソースからどちらの方向へも静かにずれることはできません。
- **二つの関門が、固定した各ソースで発火すること**: テストが読むすべての上流ソースは、それを回す二つの関門に
  含まれます。CI ワークフローの `push`・`pull_request` の paths フィルタ（[`.github/workflows/detections.yml`](../../.github/workflows/detections.yml)）と
  ローカル pre-commit フックの `files` 正規表現（[`.pre-commit-config.yaml`](../../.pre-commit-config.yaml)）です。
  必要な集合は指標自身から導かれるので、新しいソースを固定しながら（以前の `cmd/liminwall/main.go` のポートが
  そうだったように）*二つの*関門の両方へ配線しなければ、ここで失敗します。そうしなければ、そのソースだけを触る変更が
  そのソースを外した関門でテストを飛ばします。CI ではマージゲートを緑のまま通り、フックでは
  「CI と同じソース範囲」と約束しておきながらローカルでは最後まで捉えられません。

これは [`../README.md`](../README.md) の約束（「ここにあるすべての指標は推定ではなく、このリポジトリのソースで確認した
文字列に根拠を置く」）と CONTRIBUTING の最初の貢献契約を、レビュアーがもう一度回せるガードへ
変えます。ATT&CK テストのように検知バックエンドは不要で、Python 標準ライブラリさえあれば足ります。
[`indicators/check.py`](indicators/check.py) はルールツリー、公開指標一覧、固定したソースパッケージ、そして
それを発火させる二つの関門（CI ワークフローと pre-commit 設定）を読み取り専用でマウントして読み、何も書き
ません。

### 実行

Docker さえあれば足ります。検査が Python コンテナで動き、リポジトリには何も書きません。

```sh
detections/tests/indicators/run.sh
```

期待する出力（省略）:

```
  PASS  enrichment prober User-Agent: 'liminwall-enrich/1.0' emitted by enrich/enrich.go
  PASS  detections/sigma/liminwall_enrich_user_agent.yml pins 'liminwall-enrich/1.0'
  PASS  'FLUSHALL' present in both db/db.go and detections/sigma/destructive_command_hunting.yml
  PASS  enrich-user-agent: 'liminwall-enrich/1.0' grounded in enrich/enrich.go
  PASS  tested fingerprint 'liminwall-enrich/1.0' is published in the list
  PASS  .github/workflows/detections.yml push paths covers cmd/liminwall/main.go
  PASS  .pre-commit-config.yaml files covers cmd/liminwall/main.go
RESULT: PASS
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了するので、CI や pre-commit フックへそのまま入れられ
ます。内部にミラーがあるなら `PYTHON_IMAGE` でイメージを上書きしてください。

## MISP エクスポートの一貫性: [`misp/`](misp/)

[`misp/run.sh`](misp/run.sh) は指標の第二の公開形態、そのまま取り込める MISP イベント
[`detections/indicators/liminwall_indicators.misp.json`](../indicators/liminwall_indicators.misp.json) を
扱います。上の指標テストが CSV をソースに根拠付けて保つなら、このテストは防御者が実際に脅威
インテリジェンスのプラットフォームへ読み込む成果物である MISP イベントが、その CSV からずれないように保ちます。アサートすること:

- **本当に MISP であること**: イベントが [pymisp](https://github.com/MISP/PyMISP) で読み込まれ、そのオブジェクト
  モデルは `type` が本物の MISP 型ではない属性を拒否します。もっともらしく見えても妥当でない型は
  ここで失敗するので、「妥当な MISP」はただ主張するのではなく、MISP サーバーが使うライブラリで
  証明されます。
- **CSV との行単位の同期**: すべての CSV 行が、意図した型・カテゴリを持つ MISP 属性ちょうど一つに
  対応し（`http.user-agent` → `user-agent`、ガードマーカーの `string` → `pattern-in-file`、`port` →
  `port`、`ip-dst|port` → 合成 `ip|port` 値を持つ `ip-dst|port`、探索スキーマの `other` → `other`）、CSV 行なしに残る MISP 属性が
  一つもありません。イベントは CSV と一緒に手で維持するので、`liminwall_indicators.misp.json` を同じ
  コミットで合わせて更新せずに CSV 行を追加・削除・型変更すると失敗します。
- **`to_ids` が `rule` 列を反映すること**: ルールが支える指標は `to_ids: true` であり、ルールがない
  ホストのフォレンジック行は `disable_correlation: true` と一緒に `to_ids: false` です。CSV が含意する
  ものと違うようにフラグをひっくり返すと失敗するので、MISP イベントはどの指紋が実行可能かを静かに
  膨らませたり縮めたりして主張することはできません。
- **ガードマーカーがバイト単位で保たれ**、`detections/**` が CI の paths フィルタにあるので、CSV やイベントを
  変えるとこのスイートが発火します。

上の純粋な標準ライブラリのテストと違い、このスイートはコンテナの中に固定した `pymisp` を
入れます（ホストには何も入れません）。[`misp/check.py`](misp/check.py) は CSV、MISP イベント、
CI ワークフローを読み取り専用でマウントして読み、何も書きません。

### 実行

Docker さえあれば足ります。pymisp がコンテナに入り、リポジトリには何も書きません。

```sh
detections/tests/misp/run.sh
```

アサートが一つでも失敗するとスクリプトは 0 以外のコードで終了します。内部にミラーがあるなら
`PYTHON_IMAGE` でイメージを、`PYMISP_VERSION` で固定したライブラリを上書きしてください。

## 貢献

新しい検知ルールは、それが発火することを示すテストがあるときにより強いものです。テストは自分の入力を決定論的に
生成し、エンジンのバージョンに依らない性質は正確にアサートし（それより緩い性質は基準値を記録した下限にし）、攻撃の
案内として読まれ得る内容は避けてください。[`../../CONTRIBUTING.md`](../../CONTRIBUTING.md) と
[`../README.md`](../README.md) のルール索引を見てください。

八つのスイートはすべて、`detections/` を触るすべての push や pull request で CI として動きます
（[`../../.github/workflows/detections.yml`](../../.github/workflows/detections.yml) を参照）。そして指標
テストは、それが固定した上流のソースファイル（`enrich/`、`selfupdate/`、`guard/`、`db/`、`cmd/liminwall/main.go`）が
変わるときにも動きます。そのため、指標を落としたり、ATT&CK レイヤーからずれたり、文書化したバックエンドで
変換が止まったり、SigmaHQ の慣例を破ったり、ソースとの同期がずれたり、MISP イベントが CSV からずれたり、
ワークフローがまだ監視しない新しいソースを固定したりするルール変更は、マージされる前にビルドを赤く
します。
