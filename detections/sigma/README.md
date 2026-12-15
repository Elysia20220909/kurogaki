日本語 · [English](README.en.md)

# Liminwall 検知ルール（Sigma / ホスト・ログ・SIEM）

> このリポジトリの正本は日本語です。`LIMINWALL_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

このディレクトリは、Liminwall 検知の束でホスト・ログ・SIEM の層を担います。ここに載る
[Sigma](https://sigmahq.io) ルールは、防御ガイド（[defense.md](../../docs/security/defense.md)（日本語）・[defense-en.md](../../docs/security/defense-en.md)（英語））第4節の疑似ルールをベンダー中立の形式へ正式化したもので、各自の
SIEM・EDR のクエリ言語へ変換して使います。すべての指標は推定ではなく、このリポジトリのソースで実際に確認した
文字列または行動に根拠を置きます。ネットワーク層は [`../suricata/`](../suricata/) にあり、ATT&CK レイヤーと
指標 CSV・MISP エクスポート、ホストのトリアージスクリプトを含む検知の束全体は
[`../README.md`](../README.md) が索引します。すべてのルールは、自分が所有するか書面で許可を受けた
システムを守る**防御・検知の目的にだけ**使ってください。

## アトミック（atomic）ルール

ルール一つが、観測できる事実一つに対応します。個別に変換しても、ツリー全体の一部として変換しても
かまいません。

- **[`liminwall_enrich_user_agent.yml`](liminwall_enrich_user_agent.yml)**: *Liminwall Asset Enrichment Probe
  User-Agent*。資産エンリッチメント（`enrich/enrich.go`）が送るインバウンドの `liminwall-enrich/1.0` User-Agent です。
  対象側で観測する補助指標です。`level: high`。
- **[`liminwall_selfupdate_egress.yml`](liminwall_selfupdate_egress.yml)**: *Liminwall Self-Update Egress
  User-Agent*。自己更新ルーチン（`selfupdate/github.go`）が外へ出すアウトバウンドの `liminwall-selfupdate`
  User-Agent です。ホスト・フォレンジックの egress 指標です。`level: medium`。
- **[`liminwall_guard_audit_framing.yml`](liminwall_guard_audit_framing.yml)**: *Liminwall Platform Guard
  Audit-Log Framing*。ツール呼び出しが遮断されたとき監査ログに記録される、プラットフォームガードの統制マーカーです
  （`guard/guard.go`）。ホスト・フォレンジック指標です。`level: high`。
- **[`liminwall_recording_proxy_ca.yml`](liminwall_recording_proxy_ca.yml)**: *Liminwall Recording-Proxy MITM CA
  Certificate Artifact*。記録プロキシが `_ca/mitmproxy-ca-cert.pem` の配置で生成する MITM CA ファイルです
  （`traffic/traffic.go`）。ホスト・フォレンジックの成果物であり、ファイル名自体は単独実行の mitmproxy とも共有されるため、
  ハンティングの手がかり（hunting lead）として扱います。`level: medium`。
- **[`destructive_command_hunting.yml`](destructive_command_hunting.yml)**: *Destructive Command
  Execution (Liminwall Guard-List Hunting)*。Liminwall ガードの組み込み拒否一覧（`db/db.go` のシード）を反映した破壊的な
  シェル・DB コマンドです。Liminwall 固有のシグネチャ**ではなく**、一般的なハンティングの手がかりです。`level: medium`。

## 相関（correlation）ルール（行動ベース）· [`correlation/`](correlation/)

静的な文字列は変えられますが、行動は隠しにくいものです。これらの Sigma **相関**ルールは、防御ガイド
第4.1〜4.2節と第4.4節の行動ベースの層を正式化します。各ルールは上のアトミックルール一つを `id` で参照するため、
相関ファイル一つではなく **`sigma/` ツリー全体を変換して**参照が解けます（[Sigma テスト](../tests/sigma/) が
まさにこの依存をアサートします）。

- **[`correlation/liminwall_enrich_scan_velocity.yml`](correlation/liminwall_enrich_scan_velocity.yml)**:
  *Enrichment Scan Velocity*。一つの送信元が短い窓の中で `liminwall-enrich/1.0` プローブを浴びせる場合です
  （エンリッチメントは同時実行数 4 で、レート制限なしに動きます）。単発ルールが見逃す速度を捉えます。`event_count`、
  `level: high`。
- **[`correlation/liminwall_enrich_fanout.yml`](correlation/liminwall_enrich_fanout.yml)**: *Enrichment
  Fan-Out*。一つの送信元がエンリッチメント User-Agent を、互いに異なる複数のホストへ広げる場合です。リクエスト量ではなく
  接触した互いに異なるホスト数が信号であり、資産一覧を機械的な速度でなぞる幅を捉えます。`value_count`、
  `level: high`。
- **[`correlation/liminwall_guard_block_burst.yml`](correlation/liminwall_guard_block_burst.yml)**:
  *Guard-Block Burst*。一つのホストでプラットフォームガードの統制マーカーが繰り返される場合です。マーカーを引用しただけの
  文書ではなく、実際に動いている Liminwall の実行が自分のガードに触れている状況を指します。`event_count`、
  `level: high`。
- **[`correlation/liminwall_guard_marker_then_destructive.yml`](correlation/liminwall_guard_marker_then_destructive.yml)**:
  *Guard Marker With Destructive Command*。ガードマーカーと破壊的コマンドが、一つのホストで一つの窓の中に一緒に
  現れる場合です（防御ガイド第4.2節、多段階）。Liminwall 固有のマーカーを、もともとは一般的な破壊的コマンドの信号と
  組み合わせるので特異度が上がります。`temporal`、`level: high`。

閾値と窓は保守的な既定値なので、自分のベースラインに合わせて調整してください。純粋なウェブ多段階の場合（列挙 →
プロービング → 認証）は、今も環境ごとの基本ルールが必要です。そのパターンは Liminwall 固有の User-Agent 一つに
還元されないからです。出発点に使う一般的な行動ベースの基本テンプレートは [防御ガイド第4.2節](../../docs/security/defense.md)（[日本語](../../docs/security/defense.md)・[English](../../docs/security/defense-en.md)）に
あり、Liminwall のソースに根拠を置けないため、この検証済みツリーからは意図的に外しました。

## 範囲と正直さ: 配備する前に読んでください

- **静的な指標は変えられます。** 運用者が User-Agent を変えたり CA ファイルを消したりできるため、アトミック
  指標がないからといって安全だという意味では**ありません**。長く残る信号は、`correlation/` ルールが基準にする
  行動です。一つの送信元が偵察から列挙、プロービング、認証・注入の試みへと続き、応答に適応し、休まず
  動く流れがそれです。
- **破壊的コマンドのルールは一般的なハンティングです。** Liminwall ガードの拒否一覧を反映しますが、同じコマンドを正当な
  管理者も実行します。ヒットは手がかりとして扱い、自分の環境を許可リストで濾し、それだけで Liminwall
  だと断定しないでください。
- **ポートとスキーマはネットワークではなくホストのフォレンジックです。** サーバーの既定ポート `:8787` と記録プロキシ
  `127.0.0.1:8788`（`cmd/liminwall/main.go`）、そして PostgreSQL の探索グラフスキーマは、疑わしいホストで直接
  確認するほうがよいです。そのため騒がしいルールの代わりに [指標 CSV](../indicators/) と
  [ホストのトリアージスクリプト](../triage/) で提供します。
- **`logsource` とフィールド名は一般値です。** ルールは一般的な `category`・`product` のログソースとフィールド名
  （`cs-user-agent`、`CommandLine`、`TargetFilename`）を使います。変換時にパイプライン（`-p`）で自分の
  製品スキーマへ対応付けてください。下のバックエンドの説明を参照してください。

## 検証と変換

[sigma-cli](https://github.com/SigmaHQ/sigma-cli)（pySigma）で検証しました。リポジトリのルートで実行します。

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install sigma-cli

# 構造とベストプラクティスの検証（期待: 0 errors, 0 issues）
sigma check detections/sigma/

# このルールセットの文書化された基準で、SigmaHQ の慣例全体を検査する（期待: 0 issues）
pip install pySigma-validators-sigmahq
sigma check --validation-config detections/tests/sigma_lint/validators.yml detections/sigma/

# 相関ルールが参照するアトミックルールを解けるよう、ツリー全体を変換する
sigma plugin install splunk
sigma convert -t splunk --without-pipeline detections/sigma/
```

バックエンドごとに相関ルールの対応が違うので、`-t` の選択が重要です。Splunk、Elasticsearch EQL、Grafana Loki は
ツリー全体を変換し、Elasticsearch Lucene、OpenSearch、Microsoft の `kusto` バックエンドはアトミックルール
五つだけを変換します（窓は製品でネイティブに表現します）。バックエンドごとの実測表と `--without-pipeline`・
`-p` のフィールド対応の説明は [`../README.md`](../README.md) にあり、
[`../tests/sigma_backends/`](../tests/sigma_backends/) が再現します。

## テスト

[`../tests/`](../tests/) の下にある再現可能な四つのスイートがこれらのルールを扱い、それぞれ Docker さえあれば足ります。
[`sigma/`](../tests/sigma/) は検証とツリー全体のコンパイル、そして相関ルールが単独では変換に失敗することを
アサートし、[`sigma_match/`](../tests/sigma_match/) はルールが悪意のあるサンプルで実際に発火し、良性サンプルでは
沈黙するかを確認し、[`sigma_backends/`](../tests/sigma_backends/) は五種のバックエンドの移植性を、
[`sigma_lint/`](../tests/sigma_lint/) は SigmaHQ 検証器の基準全体（0 issues）を確認します。
[`../tests/README.md`](../tests/README.md) を参照してください。

## 貢献

検知の貢献を歓迎します。新しいルールは、すべての指標を観測できる事実に根拠を置き、限界を `description` に
明らかにし、SigmaHQ 検証器の基準をきれいに通過し
（`sigma check --validation-config ../tests/sigma_lint/validators.yml .`）、攻撃の案内として読める内容を
含まないようにしてください。[`../../CONTRIBUTING.md`](../../CONTRIBUTING.md) と
[`../suricata/`](../suricata/) のネットワーク層、そして [`../README.md`](../README.md) を
参照してください。
