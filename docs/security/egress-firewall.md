# 出口のファイアウォール（nftables）

Liminwall のコンテナから外へ出る通信を、Docker のホストの nftables で絞る手順です。許可した宛先のほかは断ります。

Liminwall の中にも検査はあります（承認ゲート、記録プロキシの許可ルール、ランナー）。このファイアウォールは、その外側に置く二重の守りです。Liminwall のサーバーが乗っ取られても、Liminwall からは書き換えられません。

## 何が変わるか

| 通信 | ルールを置いたあと |
|---|---|
| コンテナ → 許可した宛先（標的、LLM の API） | 通る |
| コンテナ → LAN の機器、クラウドのメタデータ、そのほか | 断る（記録する） |
| コンテナ → ホスト自身のサービス | 断る |
| コンテナどうし（PostgreSQL、ランナー） | 変わらない |
| ブラウザーから管理用の画面（`127.0.0.1:8787`） | 変わらない |
| ホストのほかの通信、ほかのコンテナ | 変わらない |

## 前提

- Linux のホストで、Docker Engine（Docker Desktop ではありません）を使い、Liminwall を Docker Compose で動かしていること（`./scripts/dev/local-start.sh`）。
- nftables（`nft`）が入っていること。root の権限が要ります。
- Docker Desktop は、OS（Windows、macOS、Linux）や仮想マシンの種類（WSL 2、Docker VMM など）によらず対象外です。コンテナが Docker Desktop の仮想マシンの中で動くので、ホストの nftables のルールは効きません。

## 手順

1. Liminwall のネットワークの範囲を調べます。

   ```sh
   docker network inspect -f '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' $(docker network ls -q -f name=liminwall)
   ```

2. `deploy/nftables/liminwall-egress.nft` を `/etc/nftables.d/` などへコピーし、2 つの一覧を書き換えます。

   - `liminwall_nets`：手順 1 で出た範囲。**空のまま、または範囲が違うと、何も絞られません。**
   - `allowed`：通す宛先。標的と、使っている LLM の API のアドレスです。名前は書けません。

3. 読み込みます。

   ```sh
   sudo nft -f /etc/nftables.d/liminwall-egress.nft
   ```

4. 効いていることを確かめます。許可していない宛先が断られ、許可した宛先に届けば成功です。

   ```sh
   docker compose --env-file .env.local -f deploy/compose/local.yml exec liminwall curl -m 5 -sS -o /dev/null -w '%{http_code}\n' https://example.com/
   sudo nft list chain inet liminwall_egress guard    # counter の数が増えている
   ```

5. 再起動のあとも残すには、ディストリビューションの方法で読み込ませます（たとえば `/etc/nftables.conf` に `include "/etc/nftables.d/*.nft"` を書き、`nftables.service` を有効にする）。

外すときは、次のとおりです。ほかのルールには触れません。

```sh
sudo nft delete table inet liminwall_egress
```

## 宛先を足す・消す

読み込み直さずに、その場で変えられます。再起動のあとにも残すには、ファイルも直してください。

```sh
sudo nft add element inet liminwall_egress allowed '{ 203.0.113.10 }'
sudo nft delete element inet liminwall_egress allowed '{ 203.0.113.10 }'
```

断った通信は、カーネルのログに `liminwall-egress-drop` の印で残ります（1 分に 10 件まで）。

## テスト

ルールのテストは、権限なしの隔離した名前空間の中で動きます。機械のファイアウォールは変えません。root も Docker もいりません。

```sh
./scripts/test-egress-firewall.sh
```

ルールを掛けたままの「コンテナ役」の中で、好きなコマンドを試すこともできます。

```sh
./scripts/test-egress-firewall.sh -- curl -m 3 http://192.168.50.10:8080/
```

## 限界

- **宛先はアドレスで指定します。** アドレスが変わる相手（LLM の API など）は、一覧の手入れが要ります。届かなくなったら、ログの `liminwall-egress-drop` を見てください。
- **名前の解決（DNS）は絞りません。** コンテナの名前の解決は Docker が代わりに行うので、このルールを通りません。DNS を使った持ち出しは防げません。
- **IPv6 は見ていません。** Docker の既定では IPv6 を使いません。有効にしている場合は、IPv6 の出口が素通りになります。
- **Docker のネットワークを作り直すと、範囲が変わることがあります。** 変わると、何も絞られなくなります。作り直したら、手順 1 と 4 をやり直してください。
- **Liminwall の許可ルールとは連動しません。** タスクの許可ルールを変えても、この一覧は変わりません。Liminwall にファイアウォールを書き換えさせると、乗っ取られたときに外されるので、わざと分けています。
- **ホストで直接動かす場合（Docker なし）は対象外です。** このルールは、コンテナから転送される通信を見ます。
- **実機の Docker での確認は、まだしていません（`UNTESTED`）。** 確かめたのは、テスト用の名前空間の中での動きです。初めて使うときは、手順 4 を必ず行ってください。
