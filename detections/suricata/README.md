日本語 · [English](README.en.md)

# Kurogaki 検知ルール（Suricata / ネットワーク）

> このリポジトリの正本は日本語です。`KUROGAKI_LOCALE=ko` と `NEXT_PUBLIC_LOCALE=ko` は廃止され、日本語になります。

[Sigma ルール](../sigma/) のネットワーク層の対です。この [Suricata](https://suricata.io) シグネチャは
ネットワーク上で観測される二種類の Kurogaki の成果物を扱い、すべての指標は推定ではなく、このリポジトリの
ソースで確認した文字列または行動に根拠を置きます。ホスト・ログ・SIEM の層は [`../sigma/`](../sigma/) に
あり、全体像は防御ガイド（[defense.md](../../docs/defense.md)（日本語の正本）。韓国語は [defense.md](../../docs/defense.md)、英語は [defense-en.md](../../docs/defense-en.md)）が
説明します。

## ルール: [`kurogaki.rules`](kurogaki.rules)

- **sid 1000001**: `Kurogaki enrichment prober User-Agent`。User-Agent が `kurogaki-enrich/` で始まる
  インバウンドの HTTP `GET` です（資産エンリッチメントプローバ `enrich/enrich.go:233`）。単発リクエストの存在指標です。
  `classtype: attempted-recon`。
- **sid 1000002**: `Kurogaki enrichment prober high-rate enumeration`。同じ User-Agent が
  `detection_filter` の閾値である**送信元あたり 300 秒に 30 リクエスト**を超える場合です。単発ルールが見逃す、機械
  的な速度で浴びせる頻度です。Sigma 相関ルール `kurogaki_enrich_scan_velocity` を反映します。
  `classtype: attempted-recon`。
- **sid 1000003**: `Kurogaki worker WebFetch User-Agent`。User-Agent が `norma/` で始まるインバウンドの
  HTTP リクエストです（norma SDK の WebFetch ツール `github.com/Autumn-27/norma/tool/webfetch.go`）。この UA は norma の全バージョン
  （v0.1.0–v0.4.3、検証済み）にわたってハードコードされており、記録プロキシはリクエストヘッダを変更しないため
  （`traffic/traffic.go`）、対象ホストのワイヤへそのまま届きます。エンリッチメントプローバと違い、
  **攻撃段階**（能動的な脆弱性プロービング）で発火します。`classtype: attempted-recon`。

## 範囲と正直さ: 配備する前に読んでください

- **二種類の Kurogaki User-Agent がネットワークで観測されます。** エンリッチメントプローバは偵察段階で
  `kurogaki-enrich/1.0`（`enrich/enrich.go:233`）を、norma SDK の WebFetch ツールは攻撃段階で
  `norma/0.4`（`github.com/Autumn-27/norma/tool/webfetch.go`）を送ります。記録プロキシ（`traffic/traffic.go`）はリクエストヘッダを
  変えないため、二つの UA はどちらも対象のワイヤに届きます。それ以外の worker ツール（Bash の子プロセスである
  `curl`、`nmap` など）は独自の User-Agent を使うので、一般的なスキャナーのシグネチャと
  [`../sigma/`](../sigma/) の行動ベース SIEM ルールで検知してください。
- **User-Agent は平文でだけ見えます。** トラフィックが平文 HTTP であるか、TLS を終端するプロキシ・WAF で
  検査されるときに現れます。終端間の TLS はこれを暗号化するため、実際に HTTP リクエストバッファを見られる
  場所へ配備してください。
- **静的な User-Agent は運用者が変えられるため**、ないからといって安全だという意味では**ありません**。
  長く残る信号は行動、つまり速度と幅です。sid 1000002（そして Sigma の相関層）が速度を基準に
  する理由、そして純粋なウェブ多段階の検知が環境ごとの基本ルールを必要とする理由がここにあります。
- **意図的に外したもの。** 自己更新の User-Agent `kurogaki-selfupdate` は GitHub へ HTTPS で向かうため
  ネットワークでは観測されません（TLS SNI だけでは、警報を掛けるにはありふれすぎています）。監査の統制マーカーは
  対象へ向かうトラフィックではなく運用者側のログ成果物なので、
  [`../sigma/kurogaki_guard_audit_framing.yml`](../sigma/kurogaki_guard_audit_framing.yml) で検知してください。
  サーバーポート `:8787` と記録プロキシ `127.0.0.1:8788`（`cmd/kurogaki/main.go`）はネットワークシグネチャ
  ではなく、ホストのフォレンジック用（`ss`・`netstat`）です。
- **指標の一つは、このリポジトリのソースではなく固定した依存に根拠を置きます。** 冒頭ですべての指標がこのリポジトリの
  ソースで確認したものだと述べましたが、sid 1000003 がその唯一の例外です。このルールの `norma/` User-Agent は
  norma SDK（`github.com/Autumn-27/norma/tool/webfetch.go`）にハードコードされており、Kurogaki はこの SDK をリポジトリ
  ツリーへ取り込まず（vendoring せず）、`go.mod` に `v0.4.3` として固定した依存として使うため、この文字列は
  リポジトリ内のファイルではなく、固定した上流の依存（v0.1.0–v0.4.3 にわたってハードコード、検証済み）に根拠を
  置きます。指標の根拠テストが Kurogaki 自身の放出文字列は読み直しても、この値だけは読み直せない理由が
  ここにあります。同じ手がかりを [指標一覧](../indicators/README.md) も述べており、上の「このリポジトリの
  ソースで確認」という文が、明示されない例外なしに成り立つよう、ここにも書いておきます。

## 検証とテスト

Suricata 8 で検証しました。読み込みテストはトラフィックが不要で、常に動きます。

```sh
# 文法とエンジンの読み込みテスト（期待: "Configuration provided was successfully loaded"）
docker run --rm -v "$PWD/detections/suricata":/r -w /r jasonish/suricata:latest \
  suricata -T -S kurogaki.rules -l /tmp --init-errors-fatal
```

`--init-errors-fatal` は、パースはできるが初期化に失敗するルールもハードエラーにするので、静かに捨てられた
シグネチャがあると読み込みテストは通りません。

ルールが実際に発火するかを確認するには、再現可能な回帰テストが [`../tests/suricata/`](../tests/suricata/) に
あります。まず同じ読み込み点検を回し、scapy で決定的なキャプチャを合成したあと、その上で `suricata -r` を
回してアラート数をアサートします。Docker さえあれば足ります。

```sh
detections/tests/suricata/run.sh
```

sid 1000001 がプローブごとに正確に一度発火し（35 フローのキャプチャで 35 回）、sid 1000002 が 300 秒に 30 の
閾値を超え（Suricata 8.0.7 でアラート **5** 回、31〜35 番目のフロー）、同じキャプチャを良性（benign）のブラウザ
User-Agent で回すとアラートが **0** であることをアサートします。シグネチャが特異であることを確認するものです。
[`../tests/README.md`](../tests/README.md) を参照してください。代わりに自分のトラフィックで確認するなら、ローカル
サーバーに対するループバックの `curl -A 'kurogaki-enrich/1.0'` をキャプチャしてアラートを読んでください。

```sh
suricata -r enrich.pcap -S kurogaki.rules -l out && \
  grep -c '"signature_id":1000001' out/eve.json    # 存在: プローブごとに一度
```

## 貢献

検知の貢献を歓迎します。新しいルールは、すべての指標を観測できる事実に根拠を置き、限界をコメントに
明らかにし、`suricata -T` をきれいに通過し、攻撃の案内として読める内容を含まないようにしてください。
[`../../CONTRIBUTING.md`](../../CONTRIBUTING.md) と [`../sigma/`](../sigma/) の Sigma 層 /
[`../README.md`](../README.md) を参照してください。
