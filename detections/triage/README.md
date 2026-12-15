日本語 · [English](README.en.md)

# Liminwall ホストのトリアージ

> このリポジトリの正本は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

[`liminwall_host_triage.py`](liminwall_host_triage.py) は、Liminwall が実行された様子が疑われる**ホスト一台で直接**
回す、読み取り専用のトリアージスクリプトです。このディレクトリの残りの資料は、SIEM（[Sigma](../sigma/)）・ネットワーク
センサー（[Suricata](../suricata/)）・脅威インテリジェンスのプラットフォーム（[侵害指標](../indicators/)）を運用する防御者のための
ものです。このスクリプトはそれとは別の対応者、つまり SIEM なしに不審なホストのシェルの前に立ち、ローカルの状態だけで「ここで
Liminwall が動いたか」に、速く根拠を持って答えなければならない人のためのものです。

このスクリプトは、ディレクトリのほかの資料が含む指紋をそのまま点検し、それに加えて **[侵害指標
一覧](../indicators/liminwall_indicators.csv) が意図的に Sigma ルールなしで置いた三つのホスト・DB 指標**まで
点検します。その三つの指標はログやネットワークでは観測されず、ホストで直接確認するほかないものです
（`server-listen-port`、`recording-proxy-endpoint`、`postgres-exploration-schema`）。

## 何を点検するか

すべての点検項目は、このリポジトリのソースで確認した文字列またはパスに根拠を置き、各発見には対応する Sigma ルールまたは
侵害指標の行と同じ限界を一緒に記します。

- **リッスンポート**: `:8787`（管理 UI）と `127.0.0.1:8788`（記録プロキシ）を確認します。二つの値は
  [`cmd/liminwall/main.go`](../../cmd/liminwall/main.go) の `--addr`・`--proxy` フラグの既定値です。実行中の
  ホストでは `ss`・`netstat`・`lsof` の出力をパースし、`--ports-from` で渡したファイルから読むこともできます。
- **記録プロキシのアーティファクト**: 記録器が最初の実行で作る中間者（MITM）CA ファイル
  `<データディレクトリ>/traffic/_ca/mitmproxy-ca-cert.pem` と、その隣の `_index/index.sqlite`・`_blobs/` を
  確認します（[`traffic/traffic.go`](../../internal/containment/traffic/traffic.go)。データディレクトリの既定値は実行ファイルの隣の
  `data/` です）。この CA は、行き来する HTTP(S) を復号して記録する中間者トラフィック記録器の信頼アンカーです
  （MITRE ATT&CK T1557）。
- **ログマーカー**: ログファイルから、エンリッチメントプローブの User-Agent `liminwall-enrich/1.0`
  （[`enrich/enrich.go`](../../internal/ai/enrich/enrich.go)）、自己更新の送信の User-Agent `liminwall-selfupdate`
  （[`selfupdate/github.go`](../../internal/security/selfupdate/github.go)）、プラットフォームガードの監査マーカー
  （[`guard/guard.go`](../../internal/containment/guard/guard.go)）を探します。ガードマーカーは非 ASCII のフレーミングまで原文のまま
  残し、grep が実際に一致するようにしました。ログローテーションで `.gz`・`.bz2`・`.xz` に圧縮された過去のログも解いて
  一緒に検査するので、ホストのログ履歴まで含みます。ただし Python 標準ライブラリにコーデックがない形式
  （`.zst`・`.lz4`）は検査せず、**飛ばしたファイルとして報告**します。静かにきれいだったことにはしないので、そういう
  ファイルは先に解凍するか、手で `grep` して別に確認してください。
- **PostgreSQL の探索スキーマ**: Liminwall リポジトリの二重グラフのテーブル（`exploration_nodes`・`_edges`・`_anchors` と
  `assets`・`companies`・`activity`、そして `agent_prompts` のシード）を確認します
  （[`db/schema.sql`](../../internal/core/db/schema.sql)）。DSN を渡すと `psql` で問い合わせ、`psql` がなければ手で回せる
  読み取り専用クエリをそのまま出力します。
- **実行中プロセスの環境変数注入**: プロキシ変数（`HTTP_PROXY`・`HTTPS_PROXY`・`ALL_PROXY`）と、mitmproxy
  CA（`mitmproxy-ca-cert.pem`）を指すツールチェインの CA 信頼変数（`SSL_CERT_FILE`・`CURL_CA_BUNDLE`・
  `REQUESTS_CA_BUNDLE`・`GIT_SSL_CAINFO`・`NODE_EXTRA_CA_CERTS`）を**一緒に**持つプロセスを探します。Liminwall は
  生成するすべての worker ツールへ、まさにこれらの変数を注入します（[`agent/worker.go`](../../internal/ai/agent/worker.go) の
  `proxyEnv`。[`agent/proxyenv_test.go`](../../internal/ai/agent/proxyenv_test.go) がアサート）。**変数名がソースにハードコード**
  されているため（値だけは変えられる）、この指紋は運用者がバイナリ名を変えたりポートを変えたりしても残り、リッスンポート一つより
  特異です。実行中の Linux ホストでは `/proc` を読み、オフライン・フォレンジックイメージでは `--proc-from` で
  キャプチャした環境変数ダンプを読みます。プロキシと CA が一緒なら高い重大度、mitmproxy CA 一つまたは Liminwall 既定のプロキシ
  エンドポイント（`127.0.0.1:8788`）一つだけなら中程度の重大度で報告しますが、mitmproxy CA がない社内プロキシは
  手がかりに上げません。

発見は**トリアージのための手がかりであり、断定ではありません。** また、どの項目も掛からなかったからといって安全だという意味では
ありません。運用者はバイナリ名を変えたり、データディレクトリを移したり、ポートを変えたりできるからです。

## プラットフォーム対応

このスクリプトは純粋な Python 3（標準ライブラリのみ）なので、Python 3 が動くところならどこでも動作し、Linux（CI
の自己テスト）と macOS で実際に回して確認しました。OS に依存する点検は二つで、どちらも失敗せず
きれいに縮小します。

- **実行中のポート点検**: `ss` → `netstat` → `lsof` の順に試し、出力が出る最初のツールを使います。Linux では
  `ss`・`netstat` が使われ、`ss` がなく `netstat` が Linux 式の `-ltnp` フラグを受け付けない macOS・BSD（この場合
  出力なしで終了）では `lsof -nP -iTCP -sTCP:LISTEN` へ移り、同じ方式でパースします。リアルタイムに走査する
  代わりに保存しておいた一覧を読むには `--ports-from` を使ってください。
- **実行中プロセスの環境変数点検**: `/proc` を読むので Linux でだけ動きます。`/proc` がないホスト
  （macOS・BSD）では、きれいだったことではなく**スキップ**として報告するので、Linux ホストでダンプを取って `--proc-from` で
  渡してください（使い方を参照）。

残りの点検（記録プロキシのアーティファクト・ログマーカー・PostgreSQL スキーマ）はファイルシステム・ログファイル・（DSN があれば）
`psql` を読むので、OS にはよりません。

## 使い方

```sh
# ホストを最初から最後まで点検します
detections/triage/liminwall_host_triage.py \
    --data-dir /opt/liminwall/data \
    --log /var/log/syslog --log-dir /var/log/liminwall \
    --pg-dsn "$LIMINWALL_PG_DSN"

# 機械が読む形式で出力し、一つでも掛かれば非 0 で終了します
detections/triage/liminwall_host_triage.py --data-dir /opt/liminwall/data --json --exit-code

# オフライン・フォレンジックイメージ: キャプチャしたプロセス環境変数のダンプを読みます
#   ホストでダンプを作る方法:
#   for p in /proc/[0-9]*; do echo "# $p"; tr '\0' '\n' < "$p/environ"; echo; done > proc_env_dump.txt
detections/triage/liminwall_host_triage.py --proc-from proc_env_dump.txt

# 再現可能なフィクスチャの自己テスト（ホストの状態には触れません）
detections/triage/liminwall_host_triage.py --self-test
```

このスクリプトは純粋な Python 3 の標準ライブラリだけを使います。インストールは不要で、ネットワークも使わず、
`--self-test` が使う自分の一時ディレクトリ以外にはどこにも書きません。ホストの状態（開いているポート、データ
ディレクトリ、ログファイル、そして DSN を渡したときだけのデータベース）を読んで、発見した内容を出力します。終了コードは
既定では `0` です（ゲートではなくトリアージ用途です）。`--exit-code` を付けると、指標が一つでも掛かったときに `1`
で終了します。

## どう正直さを保つか

`--self-test` は合成ホストを作ります。仕込んだ CA・索引・ブロブストアがあるデータディレクトリ、各マーカーが入った
ログ、ポート一覧、キャプチャしたプロセス環境変数のダンプを作ったあと、すべての点検がその上で発火するかをアサートし、続いて
きれいなホスト・正常なログ・社内プロキシのプロセスでは発見が **0** 件か（誤検知がないか）をアサートします。この自己テストは [`detections` の CI
ワークフロー](../../.github/workflows/detections.yml) に繋がっており、[`detections/tests/run-all.sh`](../tests/run-all.sh)
が再び回します。そのため、どの点検が壊れたり、指標が grep するソース文字列からずれたりすると、マージゲートで
失敗します。回して確かめられない検知は主張にすぎない、という原則に従います。
