# RFC 0006：保存している秘密を暗号化する

- 状態：実装完了（2026-12-10）。第 1 段階（鍵の分離・LLM API キー・ログ接続認証情報・鍵の置き場所）、第 2 段階（検索 API キー・通知チャネル設定）、第 3 段階（MCP サーバー環境変数/ヘッダー・出口プロキシ・`llm_profiles.proxy`・カスタム HTTP ツール `tools.exec` の `headers`/`proxy`）、およびログイン JWT 署名鍵の HKDF-SHA3-512 分離（旧鍵互換付き）とマスターキーローテーション CLI（`liminwall secrets rotate-key`）まですべて実装しました
- 作成：2026-12-03
- 追跡：旧開発追跡 #184（第 1 段階の実装）
- 追跡（第 2 段階）：旧開発追跡 #193（検索の API キー、通知チャネルの設定）、旧開発追跡 #192（3〜5）
- 対象：データベースに保存する秘密（LLM の API キー、ログ接続の認証情報）と、それを暗号化する鍵
- 関連：[RFC 0004](0004-command-runner.md)（サーバーの秘密を、コマンドを実行する場所へ渡さない）

## 概要

データベースに保存する秘密を、保存する前に暗号化します。第 1 段階で入れるのは、次の 3 つです。

1. **鍵の分離。** マスターキー（`jwt.key`）から、用途ごとに別の鍵を導きます（HKDF-SHA256）。暗号化は、新しいパッケージ `secretbox` だけが行います。
2. **LLM の API キー。** `llm_profiles.api_key` は、これまで平文でした。AES-256-GCM で暗号化し、行に結び付けて保存します。以前の版が保存した平文は、起動のときに暗号化します。
3. **ログ接続の認証情報。** これまでも暗号化していましたが、鍵をマスターキーの SHA-256 から直接作っていました。新しく保存する値は、`secretbox` の鍵と形式に変えます。以前の値は、そのまま読めます。

残りの平文の秘密（検索の API キー、通知の設定、MCP の環境変数など）は、「残る限界」の順で、あとの段階に回します。

## 今の仕組み

実装前（`58231c9`）のコードを読んで確かめた内容です。

### 鍵

- マスターキーは `jwt.key` の 1 つだけです。実行ファイルの隣に、権限 0600 で置きます（`server/auth.go` の `loadOrCreateJWTKey`）。英数字 62 種の 32 文字で、初回の起動で作ります。
- `data` フォルダーには置きません。`data` は画面のファイル管理から見え、一部はコマンドを実行する場所（ランナー）にも見えるためです。以前は `data/jwt.key` にあり、起動時に実行ファイルの隣へ移します。以前の場所のファイルが読めない、または写せないときは、新しい鍵を作らずに起動を止め、元のファイルを残します。
- **読めないとき、短いときも、黙って作り直していました。** ファイルがないときと同じ扱いで、新しい鍵で上書きしていました。
- **`docker-compose.yml` の構成では、鍵が残りませんでした。** 鍵は `/app/jwt.key` にあり、マウントしているのは `/app/data` と `/app/skills` だけです。コンテナを作り直す（`update.sh` の Docker 更新、`docker compose up` でのイメージの入れ替え）たびに、鍵が新しくなります。これまでは、ログインが切れ、ログ接続の認証情報が読めなくなるだけでした。API キーを暗号化すると、保存した API キーがすべて開けなくなります。`docker-compose.local.yml`（標準の入口）は、`.local-runtime/jwt.key` を読み取り専用でマウントしているので、残ります。
- この鍵は、ログインのトークン（HS256）の署名と、パスワードの指紋に、そのまま使っています。
- ログ接続の認証情報の鍵は、`SHA-256("liminwall-security-sources/v1\0" || jwt.key)` でした（`server/security_sources.go`）。用途ごとの鍵を導く共通の仕組みは、ありませんでした。

### 保存している秘密の棚卸し

| 秘密 | 保存先 | 書く場所 | 読む場所 | 保存の形（実装前） | 画面・API への返し方 |
|---|---|---|---|---|---|
| LLM の API キー | `llm_profiles.api_key`（TEXT） | `db/config.go` の `SaveProfile` | `db/config.go` の `ActiveProfile`・`ProfileByID`・`PoolProfiles` | **平文** | 返さない。末尾 4 文字（`api_key_hint`）だけ |
| ログ接続（Splunk）の認証情報 | `security_sources.secret_cipher`（BYTEA） | `server/security_sources.go` の `encryptSourceCredentials` | 同じファイルの `securitySourceCredentials` | AES-256-GCM（鍵は `jwt.key` の SHA-256） | 返さない。`credential_set` の真偽だけ |
| Brave・Tavily の検索の API キー | `settings` の `brave_search_api_key`・`tavily_search_api_key` | `server/manager.go` の `SetWebSearch` | `server/manager.go` の `NewManager`（起動時） | **平文**（第 2 段階で暗号化） | 返さない。`brave_key_set`・`tavily_key_set` の真偽だけ。第 2 段階で、復号できないときの `brave_key_unreadable`・`tavily_key_unreadable` を足す |
| 検索用プロキシ・全体のプロキシの URL（パスワードを含み得る） | `settings` の `web_search_proxy`・`global_proxy` | `server/manager.go` の `SetWebSearch`・全体のプロキシの保存 | `server/manager.go` の `NewManager` | **平文** | **全文を返す**（`server/server.go` の `settingsPayload`） |
| LLM のプロキシの URL（パスワードを含み得る） | `llm_profiles.proxy` | `SaveProfile` | プロファイルを読む 4 つの関数 | **平文** | **全文を返す** |
| 通知チャネルの設定（Webhook の URL、署名の秘密、ボットのトークン、SMTP のパスワード） | `notification_channels.config`（JSONB） | `db/notification.go` の `SaveNotificationChannel` | `db/notification.go` の読み出しと `FanOutPendingEvents` | **平文**（第 2 段階で暗号化） | 秘密の項目は伏せ字（`notify/mask.go` の `MaskConfig`。末尾 6 文字まで）。第 2 段階で、復号できないときの `config_unreadable` を足す |
| MCP サーバーの環境変数・HTTP ヘッダー（`X-API-Key` など）、URL、引数 | `mcp_servers.env`（JSONB）・`url`・`args` | `db/config.go` の `SaveMCP` | `db/config.go` の `ListMCP` | **平文**（第 3 段階で `env` を暗号化） | **全文を返す**（`server/server_mgmt.go` の `pgListMCP`）。第 3 段階で、`env` の値を伏せ字にし、復号できないときの `env_unreadable` を足す |
| HTTP 型のカスタムツールのヘッダー、プロキシ。スクリプト型の本文 | `tools.exec`（JSONB） | `db/tools.go` の `CreateCustomTool`・`UpdateCustomTool` | `db/tools.go` の `ListTools`・`GetTool` | **平文** | **全文を返す** |
| ログインのパスワード | `settings` の `auth.password_hash` | `server/auth.go` | `server/auth.go` | bcrypt のハッシュ（別の PR で Argon2id へ） | 返さない |

秘密ではないもの、またはこの RFC の対象の外のものは、次のとおりです。

- `target_ownership.token`：所有の確認のために、対象の側に公開して置く値です。
- 環境変数の LLM のキー（`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`。`agent/provider.go`）：データベースに入りません。
- API のトークンを発行する機能は、ありません（`/api/tokens/*` は、LLM のトークン使用量の集計です）。
- 記録した通信（トラフィックの記録、LLM の記録）には、対象の認証情報が含まれ得ます。設定の秘密とは扱いが違うので、この RFC では扱いません。
- ファイルに置く秘密（`jwt.key`、記録プロキシの CA の秘密鍵、設定ファイルの DB のパスワード）は、ファイルの権限で守っています。

## 目的と範囲

守りたいのは、**データベースだけが漏れた場合**です。バックアップの持ち出し、読み取り権限だけの侵害、SQL の読み出しの不具合がこれに当たります。このとき、`jwt.key` が一緒に漏れていなければ、LLM の API キーとログ接続の認証情報は読めません。

第 1 段階の範囲は、次のとおりです。

- 用途ごとの鍵を導き、暗号化と復号を行うパッケージ `secretbox`。
- `llm_profiles.api_key` の暗号化（書く・読む・以前の平文の移行）。
- 復号できない API キーを「入力し直す」状態として画面と API に出すこと。
- ログ接続の認証情報を、`secretbox` の鍵と形式で保存すること（以前の形式は読める）。

## やらないこと

- **`jwt.key` を奪われた場合は守りません。** サーバーのホストに入られ、`jwt.key` とデータベースの両方を読まれると、秘密は復号できます。サーバーは、秘密を使うために復号できなければならないからです。
- **動いているサーバーのメモリは守りません。** 復号した API キーは、これまでどおりメモリにあります。
- **ログインのトークンの署名鍵は変えません。** マスターキーをそのまま使い続けます。署名の鍵を導いた鍵に変えると、全員のログインが切れます。暗号化とは別の判断なので、この段階では触りません（「残る限界」）。
- **鍵の交換（ローテーション）の仕組みは入れません。** `jwt.key` を替えると、保存した秘密は読めなくなり、入力し直すことになります。
- **棚卸しの残りの秘密は、この段階では暗号化しません。**
- **API が返す範囲は広げません。** キーの末尾 4 文字のヒントは、これまでと同じです。

## 設計

### 鍵の階層

```
jwt.key（マスターキー、32 バイト以上）
 ├─ そのまま：ログインのトークンの署名（HS256）、パスワードの指紋（変更なし）
 ├─ HKDF-SHA256(info = "liminwall/secretbox/v1/llm-profile-api-key")        → LLM の API キーの鍵
 └─ HKDF-SHA256(info = "liminwall/secretbox/v1/security-source-credentials") → ログ接続の認証情報の鍵
```

- 導出は、Go の標準ライブラリの `crypto/hkdf` です（`hkdf.Key`、SHA-256、salt なし、出力 32 バイト）。依存は増やしません。
- 用途（info）が違えば、鍵は無関係になります。ある用途の値を、別の用途の鍵で開くことはできません。
- マスターキーが 32 バイトより短いときは、鍵を作りません（`secretbox.ErrNoKey`）。`loadOrCreateJWTKey` は、32 文字以上のキーだけを返します（短いファイルでは、起動を止めます）。
- マスターキーは英数字 62 種の 32 文字なので、エントロピーは約 190 ビットです（計算値：32 × log2(62)）。HKDF は、一様でない入力から鍵を作るための関数です。

### 保存する形式

```
"enc:v1:" + base64url（パディングなし）( nonce[12] || 暗号文 || タグ[16] )
```

- 暗号は AES-256-GCM です。nonce は、値ごとに `crypto/rand` から 12 バイト取ります。
- 接頭辞 `enc:v1:` は、形式の版です。導出、暗号、並びのどれかを変えるときは、接頭辞を変えます。以前の接頭辞は読めるままにします。
- 文字列なので、TEXT の列にそのまま入ります。BYTEA の列（`security_sources.secret_cipher`）には、この文字列のバイト列を入れます。
- 1 つの値に対する表記は 1 つだけです。base64 は厳密に読み（`Strict`。末尾の余りのビットが違う表記を断ります）、改行（CR・LF）を含む値は断ります（Go の base64 は、厳密に読むときも改行を読み飛ばすためです）。
- **結び付ける文脈（追加の認証データ）。** 保存はしませんが、開くときに同じ値が要ります。
  - LLM の API キー：`llm_profiles.api_key/<行の ID>`。ある行の値を、別の行や別の列に写しても開けません。
  - ログ接続の認証情報：`security_sources.secret_cipher`。列までです（「残る限界」）。
- エラーは、平文、保存した値、鍵を含みません。鍵が違う、文脈が違う、値が壊れている、の 3 つは区別しません（`secretbox.ErrOpen`）。

### LLM の API キー

- **書く（`SaveProfile`）。** 新規のときは、キーなしで行を入れ、返った ID に結び付けて暗号化し、同じトランザクションの中でキーを書きます。更新のときは、その行の ID で暗号化します。キーを空にした更新は、これまでどおり保存済みのキーを残します。
- **ヒント。** これまでどおり、平文のキーの末尾 4 文字から作ります。移行は、ヒントの列に触れません。
- **読む（`ActiveProfile`・`ProfileByID`・`PoolProfiles`）。** `enc:v1:` で始まれば復号します。始まらなければ、以前の平文としてそのまま使います。
- **復号できないとき。** キーを空にして、`APIKeyUnreadable` を立てます。呼び出し側は、空のキーをこれまでも「未設定」として扱うので、暗号文がキーとしてプロバイダーに送られることはありません。LLM の順送り（`PoolProfiles`）には入れません。
- **`enc:v1:` で始まるキーは保存を断ります（`ErrProfileKeySealed`）。** 保存すると、次に読むときに暗号文と見なされ、開けなくなるためです。
- **一覧（`ListProfiles`）。** キーは、これまでどおり読みません。暗号化された行について復号を試し、開けない行に印を付けます。

### 以前の平文の移行

起動のとき、`cmd/liminwall/main.go` が `Server.EncryptStoredSecrets` を 1 回呼びます。

- 平文の行を 1 行ずつ、暗号化し、開けることを確かめてから、`UPDATE ... WHERE id=$2 AND api_key=<読んだ平文>` で書き換えます。
- 1 行の書き換えは 1 つの文です。途中で止まっても、行は「以前の平文」か「開けることを確かめた暗号文」のどちらかです。キーは失われません。
- 何度動いても、結果は同じです。暗号化された行には触りません。
- 書き換えの条件に、読んだ平文を入れています。移行の途中で人が保存したキーは、上書きしません。
- **起動時にしたのは、平文を残さないためです。** 「次に保存したとき」に暗号化する方式だと、保存し直さない行が平文のまま残り続けます。
- **`New` の中で動かさないのは、テストのためです。** テストは、一時的な鍵でサーバーを作ります。`New` が移行すると、同じデータベースにある平文の行が、捨てられる鍵で暗号化されてしまいます。

### ログ接続の認証情報

- **新しく保存する値**は、`secretbox` の形式です（用途 `security-source-credentials`）。
- **以前の値**（接頭辞なし。`jwt.key` の SHA-256 を鍵にした AES-256-GCM）は、そのまま読めます。次にその接続の認証情報を保存したとき、新しい形式になります。
- **起動時に書き換えないのは、急ぐ理由がないためです。** 以前の値も暗号化されていて、平文は残っていません。書き換えは、失敗したときに認証情報を失う処理を 1 つ増やします。
- マスターキーが 32 バイトより短いと、以前の版では暗号化できましたが、これからは「暗号化するキーがありません」で断ります。`jwt.key` は 32 文字以上なので、実際の構成では起きません。

### 鍵の置き場所と、作るとき

- **`jwt.key` を作るのは、ファイルがないときだけです。** ファイルがあるのに読めない、空である、32 文字より短いときは、上書きせずに起動を止めます。作るときは、あいだに置かれたファイルを上書きしません（`O_EXCL`）。
- **環境変数 `LIMINWALL_KEY_DIR` で、置き場所を変えられます**（`cmd/liminwall/keydir.go`）。指定がなければ、これまでどおり実行ファイルの隣です。
  - 絶対パスだけを受け付けます。`data` フォルダーの中は断ります（上の理由です）。
  - そのフォルダーに `jwt.key` がなく、実行ファイルの隣にあるときは、写して引き継ぎます。元のファイルは残します。一時ファイルに書いてから名前を変えるので、途中で止まっても半端な鍵は残りません。
  - 決められないときは、データベースを開く前に止まります。
- **`docker-compose.yml` は、鍵専用の名前付きボリューム `liminwall-keys` を `/app/keys` にマウントし、`LIMINWALL_KEY_DIR=/app/keys` を渡します。** データベースのボリューム `pgdata` と同じ寿命になります（`docker compose down -v` は、両方を消します）。ホストのフォルダーにしなかったのは、鍵を `data/` の隣に平文で置くことになるためです。
- **起動のログ。** 今回の起動で `jwt.key` を新しく作ったのに、以前の鍵で暗号化された API キーがあるときは、警告を 1 行出します（件数と、`LIMINWALL_KEY_DIR` の案内）。鍵の置き場所が残っていない構成に、気づけるようにするためです。

### コンテナで動かすとき（`docker-compose.yml`）

この構成で、すでに動かしている場合は、**鍵を引き継いでからコンテナを作り直します。**

- `./update.sh` の Docker 更新は、作り直す前に、コンテナの `/app/jwt.key` を `liminwall-keys` へ写します（`carry_jwt_key`）。
  - 止まっているコンテナ（クラッシュループ中を含む）からも、`docker cp` で取り出します。止まっていても、コンテナの書き込み層に鍵は残っていて、作り直すと消えるためです。
  - コンテナがすでに `liminwall-keys` を `/app/keys` にマウントしているときは、引き継ぎを行わず、そのことを知らせます（このフォークのイメージなら、鍵はボリュームにあります。上流のイメージについては下を見てください）。コンテナがないときも、何もしません。
  - コンテナはあるのに鍵を取り出せない（ファイルがない、空、`docker cp` の失敗）ときは、作り直す前に止まります。そのコンテナが API キーを暗号化していれば、作り直すと開けなくなるためです。
  - 鍵はホストのディスクに置かず、メモリとパイプで渡します。受け側は一時ファイルに受け、送った長さと一致したときだけ `jwt.key` へ名前を変えます。途中で切れた鍵は `jwt.key` にしません。長さが 0 のときは受け取らず、空の `jwt.key` も置きません。
  - `liminwall-keys` にすでに鍵があるときは上書きせず、同じ鍵なら引き継ぎ済みとして進み、違う鍵なら止まります。
- 手で更新するときは、`docker compose up -d` の前に、同じことを bash で行います。

  ```
  set -o pipefail
  cid=$(docker compose ps -aq liminwall)
  n=$(docker cp "$cid:/app/jwt.key" - | tar -xOf - jwt.key | wc -c)
  docker cp "$cid:/app/jwt.key" - | tar -xOf - jwt.key | docker compose run --rm --no-deps -T --entrypoint sh liminwall -c 'umask 077; if [ -e /app/keys/jwt.key ]; then cmp -s - /app/keys/jwt.key; else [ "$1" -gt 0 ] && cat > /app/keys/jwt.key.tmp && [ $(wc -c < /app/keys/jwt.key.tmp) -eq "$1" ] && mv /app/keys/jwt.key.tmp /app/keys/jwt.key || { rm -f /app/keys/jwt.key.tmp; exit 1; }; fi' sh "$n"
  ```

  2 行目の `cid` が空なら、コンテナはなく、引き継ぐ鍵もありません。3 行目が失敗するか、`n` が 0 のときは、先へ進みません（`n` が 0 のまま最後の行を実行しても、受け側は空の `jwt.key` を置かずに失敗します）。最後の行が失敗した（終了コードが 0 でない）ときは、作り直さずに原因を調べます。`liminwall-keys` に違う鍵があるときは、どちらの鍵で API キーを暗号化したかを確かめてから、手で置き換えます。

- 鍵を取り出せずに止まったとき、コンテナが一度も起動できていないなど、鍵がないことを確かめられたときだけ、`docker compose rm -s liminwall` でコンテナを消してから、もう一度 `./update.sh` を実行します。消したコンテナの鍵は戻せません。
- **上流のイメージでは、鍵は残りません。** `docker-compose.yml` は外部配布イメージ（`LIMINWALL_IMAGE`）を前提にした参考用の構成ですが、`LIMINWALL_KEY_DIR` は本リポジトリ独自の環境変数であり、旧上流 ARTEX のバイナリはこれを読みません。上流のイメージは、鍵をこれまでどおりコンテナの中（`/app/jwt.key`）に作り、作り直すたびに新しくなります。`liminwall-keys` に鍵が残るのは、このフォークのコードからビルドしたイメージだけです。この構成で一度作り直したあとの上流のイメージのコンテナは、`liminwall-keys` をマウントしているので、次からの `./update.sh` は引き継ぎを行わず、そのことを知らせてから作り直します（`/app/jwt.key` は作り直すたびに失われます）。マウントのない古いコンテナからの初回の更新では、引き継ぎを行いますが、上流のバイナリはボリュームの鍵を読みません。

- 引き継がずに作り直すと、新しい鍵が作られます。保存した API キーは「Key を再入力」になり、起動のログに上の警告が出ます。作り直す前のコンテナが残っていなければ、鍵は戻せません。API キーを入力し直します。
- 画面のワンクリック更新は、コンテナを作り直さないので、鍵はそのままです。ただし、その鍵はコンテナの中にしかありません。次に作り直す前に、上の手順で引き継ぎます。

### 第 2 段階：検索の API キーと通知チャネルの設定

第 1 段階と同じ流儀です。用途ごとに鍵を導き、値を鍵名や行に結び付け、起動時に 1 行ずつ移行し、復号できない値は空として扱って印とログで知らせます。

```
jwt.key
 ├─ HKDF-SHA256(info = "liminwall/secretbox/v1/setting-secret")              → settings に置く秘密の鍵
 └─ HKDF-SHA256(info = "liminwall/secretbox/v1/notification-channel-config") → 通知チャネルの設定の鍵
```

**検索の API キー（`settings` の `brave_search_api_key`・`tavily_search_api_key`）**

- **書く。** `SetWebSearch` が `db.SetSecretSetting` で書きます。結び付ける文脈は `settings.value/<鍵名>` です。Brave のキーを Tavily の鍵名へ写しても開けません。空の値は空のまま（未設定）にします。
- **読む。** `db.GetSecretSetting` が、`enc:v1:` で始まれば復号し、始まらなければ以前の平文としてそのまま返します。暗号化するのは `server/stored_secrets.go` の `secretSettingKeys` に挙げた鍵名だけです。ふつうの `GetSetting`・`SetSetting` は、暗号化も復号もしません。
- **読む順。** `NewManager` は鍵を読む前に動くので、そこで読めるのは平文だけです。`server.New` が鍵を入れたあと（`unlockStoredSecrets`）に読み直します。エージェントを作る（`applyLLM`）のは、そのあとです。
- **復号できないとき。** キーを空にし、設定の応答に `brave_key_unreadable`・`tavily_key_unreadable` を出します。空のキーは、これまでどおり「未設定」です。そのバックエンドの検索はオンになりません。キーを入力し直すと、印は消えます。
- `enc:v1:` で始まるキーは、400 で断ります（`ErrSettingSecretSealed`）。

**通知チャネルの設定（`notification_channels.config`）**

- **列まるごと暗号化します。** 秘密の項目だけにしないのは、多くのチャネルで宛先（パスにトークンを含む Webhook の URL）がそのまま認証情報であり、`db` はチャネルの種類ごとの項目を知らないためです（決定事項 10）。
- **列は JSONB のままです。** 暗号化した設定は、`{"_sealed": "enc:v1:..."}` という鍵 1 つの封筒にして置きます。結び付ける文脈は `notification_channels.config/<行の ID>` です。新規のときは、設定なしで行を入れ、返った ID で暗号化し、同じトランザクションの中で設定を書きます。
- **読む。** 一覧、ID での読み出し、配信の取り出し（`claimDeliveries`）、配信の履歴は、どれも設定そのものを返します。振り分け（`FanOutPendingEvents`）は、設定を読まないようにしました。絞り込み条件だけで足ります。
- **復号できないとき。** 設定を `{}` にし、`ConfigUnreadable` を立てます。API は `config_unreadable: true` を返します。
  - そのチャネルの配信は、「設定を復号できません」という理由で失敗にします。再試行はしません。空の設定で送ると、「必須の項目がありません」という、原因と違う記録が残るためです。
  - テスト送信は、400 で理由を返し、何も送りません。
  - 設定を送らない更新（名前、有効・無効、モード、絞り込み）は、設定の列に触れません。元の `jwt.key` を戻せば、設定は読めます。
  - 設定を送る更新は、新しい設定で置き換えます。保存値は `{}` として扱うので、宛先を変えても、古い秘密が新しい宛先へ送られることはありません。
- `_sealed` を持つ設定は、作成でも更新でも 400 で断ります（`ErrChannelConfigSealed`）。
- 画面・API への返し方は、これまでと同じ伏せ字（`MaskConfig`）です。暗号文は、応答にもログにも出しません。

**起動時の移行。** `EncryptStoredSecrets` が、LLM の API キーのあとに、`EncryptLegacySecretSettings` と `EncryptLegacyChannelConfigs` を呼びます。やり方は第 1 段階と同じです。1 行ずつ暗号化し、開けることを確かめてから、読んだ値と一致するときだけ書き換えます（`WHERE value=<読んだ平文>`、`WHERE config=<読んだ設定>::jsonb`）。開けない行には触れず、鍵名・チャネル名と件数だけをログに出します。30 秒の上限は、3 つの移行で共有します。

**鍵を入れていない `db`。** 第 1 段階と同じく、暗号化された値は読めず（「入力し直す」状態）、書くときは平文です（次の節）。

### 第 3 段階：MCP サーバーの環境変数・ヘッダー

下の「3〜5 の設計（第 3 段階）」の 3 を実装しました。4 のうちカスタムツールのヘッダー、4 のプロキシ、5 は、まだです（#192）。

```
jwt.key
 └─ HKDF-SHA256(info = "liminwall/secretbox/v1/mcp-server-env") → mcp_servers.env の鍵
```

- **列まるごと暗号化します。** 通知チャネルと同じ封筒 `{"_sealed": "enc:v1:..."}` にし、文脈は `mcp_servers.env/<行の ID>` です（`db/mcp_secrets.go`）。**名前も暗号化します。** `OPENAI_API_KEY` のような名前は、値がどのサービスの鍵かを教えるためです。API と画面では名前を見せます（どの変数・ヘッダーが設定済みかを見分けるため）。
- **読む。** `ListMCP` が復号します。MCP を使う場所（エージェントの組み立て、起動時の自動検出、ツールの再取得、ScopeSentry の同期、browser MCP のプロキシの同期）は、どれも `ListMCP` から読むので、子プロセスの環境変数と HTTP のヘッダーには平文が渡ります。
- **応答。** `GET /api/mcp` は、値をすべて `notify.MaskedValue` の伏せ字にして返します（`server/mcp_secrets.go` の `maskMCPEnv`）。空の値は空のまま返します。隠すものがなく、伏せ字だと値があるように見えるためです。
- **保存（`POST /api/mcp`）。** `prepareMCPSave` が、保存する `env` を決めます。
  - 伏せ字のままの値は、同じ名前の保存値を使います。保存値のない名前に伏せ字を送ると 400 です。
  - 送られなかった名前は消します。画面は `env` をまるごと送るので、行を消した変数を消せるようにするためです（通知の `MergeConfig` は、送られなかった項目を残します）。`env` そのものを送らない更新は、保存値をそのまま使います。
  - **宛先（`transport`・`command`・`args`・`url`）を変えた更新**は、伏せ字の値が 1 つでも残っていれば 400 です。`env` を送らずに宛先を変え、保存値に値があるときも 400 です。値を入れ直すか、空にして送ります。
  - 要求の `env_unreadable` は読みません。保存値を保つかは、サーバーが保存値から決めます。
- **復号できないとき。** `env` を `{}` にし、`EnvUnreadable` を立てます。API は `env_unreadable: true` を返し、画面は「値を再入力」と出します。
  - その MCP サーバーには、つなぎません（`connectMCP` が断ります）。空の `env` で起動すると、設定した認証情報なしでコマンドが動くか、要求が送られ、原因と違う失敗になるためです。エージェントの組み立てはログに名前を出して飛ばし、起動時の自動検出は黙って飛ばします（名前は起動時の移行のログに出ます）。ツールの再取得は理由を返します。ScopeSentry の同期も断ります。
  - `env` を送らない、または空で送る更新（有効・無効、名前）は、`env` の列に触れません。元の `jwt.key` を戻せば読めます。その間に宛先を変える更新は、値を入れ直さない限り 400 です。
  - browser MCP のプロキシの同期は、`env` を書き換えるので、復号できない間は行いません。`NewManager` は鍵を入れる前に同期するので、`unlockStoredSecrets` が鍵を入れたあとにもう一度同期します。同期は、引数か `env` を変える必要があるときだけ保存します。保存のたびに、そのプロセスの鍵で封じ直すためです（一時的な鍵で動くテストのサーバーが、共有するデータベースの行を封じないように）。
- `_sealed` という名前を持つ `env` は、400 で断ります（`ErrMCPEnvSealed`）。
- `env` は、ないか `null`、または JSON のオブジェクトに限ります。文字列・配列・数などは、`SaveMCP` が問い合わせの前に断ります（`ErrMCPEnvNotObject`）。暗号化すると `env` として開けず、平文でもどの読み手も空として扱う値だからです。
- **ScopeSentry のデータソース**（`POST /api/sync/scopesentry/datasource`）も、URL を変えるときは API Key を入れ直さない限り 400 です。保存した API Key は `mcp_servers.env` にあります。API Key を復号できない間に Key なしで送っても（画面がプレースホルダーを作る空の本文を含む）、有効・無効は変えません。元の `jwt.key` を戻せば、そのまま使えます。
- **エージェントの道具（`create_mcp`・`update_mcp`）** は、これまでどおり `env` をまるごと置き換えます。エージェントには値を見せていないので、伏せ字の規則は使いません。`_sealed` を持つ `env` と、オブジェクトでない `env` には、`SaveMCP` のエラー（`ErrMCPEnvSealed`・`ErrMCPEnvNotObject`）が返ります。
- **起動時の移行。** `EncryptStoredSecrets` が、第 2 段階の移行のあとに `EncryptLegacyMCPEnvs` を呼びます。やり方は同じです（`WHERE env=<読んだ値>::jsonb`）。開けない行には触れず、サーバー名と件数だけをログに出します。JSON のオブジェクトでない平文の行（以前の版のエージェントの道具は、`null`・文字列・配列を検証せずに保存し得ました）は、書き換えずに残し、サーバー名をログに出して次の行へ進みます。その行で止まると、後ろの行がいつまでも平文のまま残るためです。

### 暗号化の鍵を入れていない `db` の扱い

`db` パッケージは、鍵（`SetProfileKeyBox`）を入れなくても動きます。そのときは、暗号化された値を読めず（「入力し直す」状態）、書くときは以前の版と同じ平文になります。サーバー（`server.New`）は、設定を読む前に必ず鍵を入れます。

鍵なしで書くことを断らないのは、既存のテスト（約 30 か所）が、鍵なしでプロファイルを保存しているためです。サーバー以外に `db` を開いて API キーを書くプログラムは、今はありません。鍵なしで書かれた平文は、次の起動で暗号化されます。

## 障害時の振る舞いと復旧

| 起きたこと | 振る舞い | 復旧 |
|---|---|---|
| `jwt.key` を失った、または替えた | サーバーは起動します。新しい `jwt.key` が作られた場合は、ログインもやり直しです。LLM の設定は「Key を再入力」と出て、使われません。起動のログに、復号できない設定の名前が出ます。ログ接続は、使うときに「復号できませんでした。もう一度入力してください」と返ります | 元の `jwt.key` を戻します。戻せなければ、LLM の設定の画面で API キーを、ログ接続の画面で認証情報を、入力し直します |
| 暗号化された値が壊れた、別の行に写された | その行だけ「Key を再入力」になります。ほかの行は影響を受けません | その行のキーを入力し直します |
| 移行の途中で止まった、データベースの障害で失敗した | 平文の行は読めるままです。ログに失敗を残し、サーバーは動き続けます | 次の起動で、続きから動きます |
| 移行が 30 秒で終わらなかった | 同じです。そこまでの行は暗号化され、残りは平文のまま読めます | 次の起動で、続きから動きます |
| `jwt.key` があるのに読めない（権限、マウントの誤りなど）、空、または 32 文字より短い | サーバーは起動しません（`[auth] JWT key`）。ファイルは上書きせず、そのまま残します。以前は、黙って新しい鍵で上書きしていました | 権限やマウントを直すか、元の `jwt.key` を戻します。戻せないときは、ファイルを消してから起動します（新しい鍵が作られ、秘密は入力し直しです） |
| コンテナを作り直して、鍵が新しくなった（鍵の置き場所が残っていない） | サーバーは起動します。保存した API キーは「Key を再入力」になります。起動のログに、今回鍵を作ったことと、開けない件数が出ます | 作り直す前の鍵があれば戻します。なければ入力し直します。`LIMINWALL_KEY_DIR` と永続するボリュームを設定します（「コンテナで動かすとき」） |
| `LIMINWALL_KEY_DIR` が相対パス、`data` の中、または作れない | サーバーは起動しません。データベースは開きません | 環境変数を直します |
| キーを入れ直さずに、復号できない設定の宛先（プロバイダー、Base URL）を変えようとした | 400 で断ります。暗号文は行に残っているので、鍵が戻ったときに、保存済みのキーが新しい宛先へ送られるのを防ぎます | API キーを一緒に入力し直します |
| `enc:v1:` で始まる API キーを保存しようとした | 400 で断ります | プロバイダーが発行したキーを入力します |
| `jwt.key` を失った、または替えた（検索の API キー） | 設定画面の Brave・Tavily のキーの欄に「保存済みの API Key を復号できません。入力し直してください」と出ます。キーは未設定として扱われ、そのバックエンドの検索はオンになりません。起動のログに、鍵名が出ます | 元の `jwt.key` を戻すか、キーを入力し直します |
| `jwt.key` を失った、または替えた（通知チャネル） | 一覧に「設定を再入力」と出ます。そのチャネルの配信は、理由を付けて失敗になります。テスト送信は断ります。名前の変更や無効化はできます。起動のログに、チャネル名が出ます | 元の `jwt.key` を戻すか、チャネルを開いて設定を入力し直します。失敗になった配信は、どちらの場合も、配信の履歴から再送します |
| 移行の途中で止まった（検索の API キー、通知チャネル） | 第 1 段階と同じです。平文の行は読めるままで、次の起動で続きから動きます | 不要です |
| `enc:v1:` で始まる検索の API キー、`_sealed` を持つ通知の設定を保存しようとした | 400 で断ります | 正しい値を入力します |
| `jwt.key` を失った、または替えた（設定の出口プロキシ） | 設定画面に「保存済みのプロキシを復号できません」と出ます。この版で動いているあいだは、そのプロキシを使うはずの通信を直接接続には落としません。グローバルプロキシは、記録プロキシの上流と SOCKS5 を止め、エージェントの `HTTP_PROXY`・WebFetch、記録プロキシを使う HTTP 型のツール、資産の補完、更新の確認と取得をどこへもつなぎません。もともとグローバルプロキシを通らない通信（`HTTP_PROXY` を見ないコマンド、記録プロキシも独自のプロキシも使わない HTTP 型のツール）は、読めるときと同じく直接接続のままです。検索用プロキシは、ウェブ検索をオフにします。起動のログに、鍵名が出ます | 元の `jwt.key` を戻すか、パスワードを含めてプロキシを入力し直します。空欄で保存すると、直接接続になります |
| 伏せ字のパスワードのまま、プロキシのスキーム・ホスト・ポート・ユーザー名を変えようとした | 400 で断ります。保存値は変えません | パスワードも入力し直します |
| `jwt.key` を失った、または替えた（MCP サーバー） | 一覧に「値を再入力」と出ます。そのサーバーにはつなぎません（エージェントのツールから消え、ツールの再取得は理由を返します）。有効・無効の切り替えはできます。起動のログに、サーバー名が出ます | 元の `jwt.key` を戻すか、サーバーを開いて環境変数・ヘッダーを入力し直します |
| MCP サーバーのコマンド・引数・URL を、値を入れ直さずに変えようとした | 400 で断ります。保存値は変わりません | 値を一緒に入力し直します |
| `env` が JSON のオブジェクトでない MCP サーバーの行（以前の版のエージェントの道具が保存したもの） | 移行は、その行を平文のまま残し、起動のたびにサーバー名をログに出します。ほかの行は暗号化します | システム → MCP でそのサーバーを開いて保存し直すと、空の `env` として暗号化します |

**バックアップ。** データベースのバックアップを戻すには、同じ `jwt.key` が要ります。`jwt.key` は、データベースと対にして保管します。ただし、**同じ場所に、保護なしで一緒に置かないでください。** 一緒に漏れると、暗号化の意味がなくなります。

## 互換性とロールバック

- **データベースの形（スキーマ）は変わりません。** 列の型も同じで、中身の形式だけが変わります。
- **新しい版は、以前の版のデータを読めます**（平文の API キー、以前の形式のログ接続の認証情報）。
- **以前の版は、新しい版のデータを読めません。** 移行のあとに以前のバイナリへ戻すと、次のようになります。
  - LLM の API キー：以前の版は、`enc:v1:...` という文字列を API キーとして、そのままプロバイダーへ送ります。呼び出しは認証で失敗します。送られるのは暗号文で、平文のキーではありませんが、望ましい動きではありません。
  - ログ接続の認証情報（新しい版で保存し直したもの）：以前の版は「復号できませんでした」と返します。
- **自動で戻す道は、ありません。** 戻すときは、次のどちらかです。
  1. アップグレード前のデータベースのバックアップを戻す。
  2. 以前の版に戻したあと、LLM の設定の画面で API キーを入力し直す（以前の版が平文で上書きします）。ログ接続も同じです。
- アップグレードの前に、データベースのバックアップを取ってください。
- 自己更新が起動の失敗で自動的に戻る場合（`selfupdate`）も、移行が済んだ行は暗号化されたままです。上の 2 に当たります。
- **第 2 段階のあとで以前の版に戻すと**（コードを読んだ結果。推測）：
  - 検索の API キー：以前の版は、`enc:v1:...` をキーとして検索のサービスへ送ります。呼び出しは認証で失敗します。設定画面でキーを入力し直すと、以前の版が平文で上書きします。
  - 通知チャネル：以前の版は、`{"_sealed": ...}` を設定として読みます。必須の項目がないので、配信は失敗します。チャネルを開いて設定を入力し直すと、以前の版が平文で上書きします。
- **第 3 段階（設定の出口プロキシ）のあとで以前の版に戻すと、出口の制御が外れます**（コードを読んだ結果。推測。`selfupdate` の起動失敗による自動の戻しも同じです）。第 1・第 2 段階と違い、失敗ではなく、黙って直接接続になります。
  - グローバルプロキシ：以前の版は、`enc:v1:...` をプロキシの URL として読みます。スキームが `enc` なので記録プロキシの上流に使えず、ログに「无效，已忽略」と出すだけで、上流なし（直接接続）で動きます。記録を有効にしていると、対象への通信は、運用者が設定した出口を通りません。記録を止めているときは、エージェントに解析できないアドレスを渡すので、`HTTP_PROXY` を使う通信は失敗します。
  - 検索用プロキシ：以前の版は、`enc:v1:...` を検索のプロキシとして使おうとし、検索は失敗します。
  - 戻す前後の手順は、次のどちらかです。
    1. 戻す前に、アップグレード前のデータベースのバックアップを戻す（上の 1）。
    2. 戻したら、対象への通信を始める前に、すぐ設定画面でプロキシをパスワードを含めて入力し直す（以前の版が平文で上書きします）。記録を有効にしているなら、入力し直すまで記録を止めるか、タスクを動かさないでください。
- **第 3 段階のあとで以前の版に戻すと**（コードを読んだ結果。推測）：以前の版は、`{"_sealed": ...}` を環境変数 `_sealed`（または HTTP のヘッダー）として読みます。暗号文が子プロセスの環境変数や、MCP サーバーへの要求のヘッダーに入りますが、平文は出ません。認証は失敗します。サーバーを開いて値を入力し直すと、以前の版が平文で上書きします。

## テスト

守るルールと、それを破ると失敗するテストです。実装の前に書き、失敗を確かめました（`9d3dd40`。PostgreSQL が要るテストの失敗は、CI の記録にあります）。

| 守るルール | テスト |
|---|---|
| 暗号化して、元の値に戻せる | `secretbox`：`TestSealOpenRoundTrip` |
| 保存する値に、平文が含まれない | `secretbox`：`TestSealedValueDoesNotContainPlaintext` |
| nonce を使い回さない | `secretbox`：`TestSealUsesFreshNonce` |
| nonce・暗号文・タグのどのバイトを変えても開けない。切り詰めても開けない | `secretbox`：`TestOpenRejectsTamperedValue` |
| 保存する文字列のどの文字を変えても開けない | `secretbox`：`TestOpenRejectsEveryChangedCharacter` |
| 別の行・別の列の文脈では開けない | `secretbox`：`TestOpenRejectsOtherContext` |
| 別の用途の鍵では開けない | `secretbox`：`TestOpenRejectsOtherPurpose` |
| 別のマスターキーでは開けない | `secretbox`：`TestOpenRejectsOtherMasterKey` |
| 短い・空のマスターキー、空の用途では鍵を作らない | `secretbox`：`TestNewRejectsUnusableInput` |
| 鍵がないとき、暗号化も復号もしない | `secretbox`：`TestNilBoxFailsClosed` |
| 壊れた入力で落ちない | `secretbox`：`TestOpenRejectsUnsealedAndMalformed` |
| エラーの文言に、平文も保存した値も入らない | `secretbox`：`TestErrorsDoNotCarryTheValue` |
| 保存する形式が、気づかないうちに変わらない（既知の答え） | `secretbox`：`TestSealedFormatKnownAnswer` |
| API キーは暗号化して保存し、読み戻せる | `db`：`TestProfileKeyIsSealedAndReadsBack` |
| ある行のキーは、別の行では読めない | `db`：`TestProfileKeyBoundToItsRow` |
| マスターキーが違う・ないとき、「入力し直す」状態になり、落ちず、暗号文をキーとして返さない | `db`：`TestProfileKeyUnreadableWithOtherOrMissingMasterKey` |
| 壊れた値は「入力し直す」状態になる | `db`：`TestProfileKeyDamagedValueIsUnreadable` |
| 以前の平文の行は、移行の前でも読める | `db`：`TestProfileKeyLegacyPlaintextStillReads` |
| `enc:v1:` で始まるキーは保存しない | `db`：`TestSaveProfileRejectsSealedLookingKey` |
| 鍵がなければ移行しない | `db`：`TestEncryptLegacyProfileKeysNeedsABox` |
| 行のどの列にも平文のキーがない。ヒントは末尾 4 文字のまま。一覧はキーを返さない。順送りは復号したキーを返す | `db`：`TestSaveProfileStoresOnlyCiphertext`（PostgreSQL） |
| 別の行に写した暗号文は、その行のキーにならない。順送りに入らない。一覧に印が付く | `db`：`TestProfileKeyCopiedToAnotherRowDoesNotOpen`（PostgreSQL） |
| マスターキーが変わったあと、キーを入力し直すと使える | `db`：`TestProfileKeyReenteredAfterMasterKeyChange`（PostgreSQL） |
| 平文の行は 1 回だけ暗号化される。途中で止まってもキーを失わない。もう一度動かしても変わらない。開けない行には触らず、名前で報告する | `db`：`TestEncryptLegacyProfileKeysMigratesOnceAndSurvivesInterruption`（PostgreSQL） |
| API の応答に `key_unreadable` が出る。キーは出ない | `server`：`TestLLMProfileDTOReportsUnreadableKey` |
| タスクの LLM の解決が、入力し直しを促す理由を返す | `server`：`TestTaskLLMResolutionAsksToReenterUnreadableKey` |
| ログ接続の認証情報は、用途の鍵で暗号化する。以前の導き方の鍵や、LLM の鍵では開けない | `server`：`TestSecuritySourceCredentialsUseOwnSubkey` |
| 以前の形式のログ接続の認証情報を読める。改ざんは断る | `server`：`TestSecuritySourceLegacyCiphertextStillOpens` |
| マスターキーが違う・ないとき、ログ接続はエラーを返し、落ちず、エラーに秘密が入らない | `server`：`TestSecuritySourceCredentialsWithOtherMasterKey` |
| 起動のログは、設定の名前と件数だけを出す | `server`：`TestSecretsMigrationLogNamesProfilesNotKeys` |
| 表記が違うだけの同じ値（base64 の余りのビット）を開かない | `secretbox`：`TestOpenRejectsSpareBitChange` |
| 改行を含む値を開かない | `secretbox`：`TestOpenRejectsLineBreaks` |
| 移行が行を読んでから書くまでの間に保存されたキーを、上書きしない | `db`：`TestEncryptLegacyProfileKeysDoesNotOverwriteAKeySavedMeanwhile`（PostgreSQL） |
| 復号できない保存済みキーのまま、キーなしの更新で宛先を変えられない | `server`：`TestUnreadableStoredKeyBlocksEndpointChange`、`TestProfileSaveAPIRefusesSealedLookingKeyAndBlindEndpointChange`（PostgreSQL） |
| `enc:v1:` で始まるキーは、400 と文言で断る | `server`：`TestSealedLookingKeyIsRefusedWithAMessage`、同上の API のテスト（PostgreSQL） |
| 有効な設定のキーを復号できないとき、名前だけをログに出す | `server`：`TestUnreadableActiveProfileIsLogged` |
| 鍵を今回作ったのに暗号化済みの行があるとき、ログで知らせる。初回の起動では知らせない | `server`：`TestSecretsMigrationLogWarnsWhenTheKeyIsNewAndRowsAreSealed` |
| `jwt.key` は、ファイルがないときだけ作る。短い・空のファイルは上書きせず、起動を止める | `server`：`TestLoadOrCreateJWTKeyCreatesOnlyWhenTheFileIsMissing` |
| `jwt.key` を読めないときは、置き換えずに起動を止める | `server`：`TestLoadOrCreateJWTKeyStopsWhenTheFileCannotBeRead` |
| 起動時の全行の移行が平文を残さない。ログに、キーも暗号文も出ない | `server`：`TestStartupMigrationLogCarriesNoKeyOrCiphertext`（PostgreSQL） |
| `LIMINWALL_KEY_DIR` がなければ、これまでの場所を使う | `cmd/liminwall`：`TestKeyDirDefaultsToTheExecutableDir` |
| `LIMINWALL_KEY_DIR` へ、今の鍵を引き継ぐ。元のファイルは残す。すでにある鍵は上書きしない。鍵がなければ作らない | `cmd/liminwall`：`TestKeyDirFromEnvAdoptsTheExistingKey`、`TestKeyDirFromEnvKeepsTheKeyAlreadyThere`、`TestKeyDirFromEnvWithoutAnyKeyJustCreatesTheFolder` |
| `LIMINWALL_KEY_DIR` に、`data` の中と相対パスは指定できない | `cmd/liminwall`：`TestKeyDirRefusesAFolderInsideTheDataDir`、`TestKeyDirRefusesARelativePath` |
| サーバーが保存したキーは、行に平文で残らない。鍵が替わると一覧に `key_unreadable` が出て、設定は使われない。応答にもログにも、平文も暗号文も出ない | `server`：`TestServerSealsProfileKeysAndAsksAgainAfterKeyChange`（PostgreSQL） |
| （第 2 段階）検索の API キーは暗号化して保存し、読み戻せる。空は空のまま | `db`：`TestSettingSecretIsSealedAndReadsBack` |
| 検索の API キーは鍵名に結び付く。別の用途の鍵では開けない | `db`：`TestSettingSecretBoundToItsKey`、`TestSettingSecretNotOpenedByOtherPurposes` |
| マスターキーが違う・ないとき、空と「入力し直す」になる。以前の平文は読める | `db`：`TestSettingSecretUnreadableWithOtherOrMissingMasterKey`、`TestSettingSecretLegacyPlaintextStillReads` |
| `enc:v1:` で始まるキーは保存しない。鍵がなければ移行しない | `db`：`TestSetSecretSettingRejectsSealedLookingValue`、`TestEncryptLegacySecretSettingsNeedsABox` |
| 行に平文のキーが残らない。移行は 1 回だけで、途中で止まっても失わず、移行中に保存された値を上書きしない | `db`：`TestSecretSettingStoresOnlyCiphertext`、`TestEncryptLegacySecretSettingsMigratesOnceAndSurvivesInterruption`（PostgreSQL） |
| 通知チャネルの設定は暗号化して保存し、読み戻せる。行に結び付く | `db`：`TestChannelConfigIsSealedAndReadsBack`、`TestChannelConfigBoundToItsRow` |
| マスターキーが違う・ない、封筒が壊れているとき、空の設定と印になる。以前の平文は読める | `db`：`TestChannelConfigUnreadableWithOtherOrMissingMasterKey`、`TestChannelConfigDamagedEnvelopeIsUnreadable`、`TestChannelConfigLegacyPlaintextStillReads` |
| `_sealed` を持つ設定は保存しない。鍵がなければ移行しない | `db`：`TestSaveNotificationChannelRejectsSealedLookingConfig`、`TestEncryptLegacyChannelConfigsNeedsABox` |
| 行のどの列にも平文の設定がない。読み出しはどれも設定を返す。別の行に写した封筒は開けない。開けない設定は、設定なしの更新で書き換えない | `db`：`TestSaveNotificationChannelStoresOnlyCiphertext`、`TestChannelConfigCopiedToAnotherRowDoesNotOpen`、`TestSaveUnreadableChannelKeepsStoredConfig`（PostgreSQL） |
| 開けないチャネルの保存は、設定を持たないときだけ保存値を残し、設定を入力し直せば置き換える | `db`：`TestKeepsStoredChannelConfigOnlyWithoutANewConfig` |
| 通知チャネルの移行は 1 回だけで、途中で止まっても失わず、移行中に保存された設定を上書きしない | `db`：`TestEncryptLegacyChannelConfigsMigratesOnceAndSurvivesInterruption`（PostgreSQL） |
| API の応答に `config_unreadable` が出る。設定を送らない更新は保存値を残す。`_sealed` は作成でも更新でも 400 | `server`：`TestNotifyChannelDTOReportsUnreadableConfig`、`TestUnreadableChannelUpdateKeepsStoredConfig`、`TestChannelSaveErrorStatus` |
| 起動のログは、鍵名・チャネル名と件数だけを出す | `server`：`TestStoredSecretsMigrationLogNamesNotValues` |
| サーバーが保存した検索の API キーは平文で残らない。再起動で読み戻せる。鍵が替わると未設定と印になり、エージェントへ渡らず、移行も書き換えない | `server`：`TestServerSealsSearchKeysAndAsksAgainAfterKeyChange`（PostgreSQL） |
| サーバーが保存した通知チャネルの設定は平文で残らない。鍵が替わると印が出て、テスト送信は断り、無効化は保存値を残し、配信は理由を付けて失敗にする。応答にもログにも、平文も暗号文も出ない | `server`：`TestServerSealsChannelConfigAndAsksAgainAfterKeyChange`（PostgreSQL） |
| （第 3 段階、設定の出口プロキシ）伏せ字はパスワードだけ。解析できない値は全体を伏せる | `server`：`TestMaskProxyURLHidesOnlyThePassword` |
| 伏せ字のまま送り返すと保存値を保つ。宛先を変えると断る。復号できないときと、伏せ字の位置が違うときも断る | `server`：`TestProxyUpdateKeepsStoredPasswordWhenSentBackMasked`、`TestProxyUpdateRefusesNewDestinationWithStoredPassword`、`TestProxyUpdateNeedsThePasswordWhenStoredProxyIsUnreadable`、`TestProxyUpdateRefusesMisplacedMask` |
| 設定の保存と検索の「テスト」は、宛先を変えた伏せ字を 400 で断り、応答にパスワードを出さない | `server`：`TestPutSettingsRefusesMaskedPasswordForAnotherDestination`、`TestWebSearchTestRefusesMaskedPasswordForAnotherDestination` |
| 復号できないグローバルプロキシで、直結へ落ちない（エージェントの出口、更新の確認と取得、HTTP 型のツール、資産の補完、SOCKS5） | `server`：`TestUnreadableGlobalProxyIsNotDirect`、`TestUpdateCheckRefusesWhileTheGlobalProxyIsUnreadable`、`TestUpdateApplyRefusesWhileTheGlobalProxyIsUnreadable`、`TestHTTPToolProxyThatCannotBeUsedFailsTheCall`；`enrich`：`TestProbeClientRefusesAProxyItCannotUse`；`traffic`：`TestSOCKSRefusesWhileTheEgressProxyIsBlocked` |
| 記録プロキシの上流：サーバーが復号できないグローバルプロキシを封じとして渡し、対象へ届かない。読めるようになれば届く。封じた上流はどこへもつながない | `server`：`TestUnreadableGlobalProxyBlocksTheRecordingProxy`；`traffic`：`TestBlockedUpstreamDialsNothing` |
| 起動時の封じは、保存値が解析できないだけなら外れる（以前どおり無視して直結） | `server`：`TestInvalidStoredGlobalProxyLiftsTheStartupBlock` |
| 設定を読めない（データベースの失敗）ときも、読めないと数える。検索用プロキシを復号できず欄が空のとき、「テスト」は直結で検索しない | `server`：`TestProxySettingReadErrorCountsAsUnreadable`、`TestWebSearchTestRefusesDirectWhileItsProxyIsUnreadable` |
| 復号できない検索用プロキシで、検索をオフにする | `server`：`TestUnreadableSearchProxyTurnsSearchOff` |
| トラフィックの一覧と browser MCP の引数に、パスワードが出ない。起動のログは鍵名と件数だけ | `server`：`TestTrafficAPIMasksTheGlobalProxyPassword`、`TestBrowserMCPProxyCarriesNoCredentials`、`TestProxySettingMigrationLogNamesNotValues` |
| 保存した値は暗号文だけ。伏せ字で返し、伏せ字のまま保存すると保存値を保つ。起動時の移行で平文を暗号化する。鍵が替わると印が出て直結にならず、移行も書き換えない。入力し直すと戻る。応答にもログにも、平文も暗号文も出ない | `server`：`TestServerSealsProxySettingsAndStopsAfterKeyChange`（PostgreSQL） |
| （第 3 段階）オブジェクトでない `env` は保存しない。移行はオブジェクトでない平文の行で止まらず、その行を残して名前を返し、後ろの行を暗号化する。ログは飛ばした名前を出す | `db`：`TestSaveMCPRejectsEnvThatIsNotAnObject`、`TestEncryptLegacyMCPEnvsSkipsEnvsThatAreNotObjects`（PostgreSQL）。`server`：`TestMCPEnvMigrationLogNamesSkippedServers` |
| （第 3 段階）ScopeSentry のハンドラーは、Key なしの URL の変更を 400 で断り、何も変えない。復号できない Key の行に Key なしで送っても、有効・無効と保存値を変えない。browser MCP の同期は、変えることがなければ保存しない | `server`：`TestScopeSentryDatasourceRefusesNewURLWithoutTheKey`、`TestScopeSentryDatasourceKeepsTheSwitchWhenTheKeyIsUnreadable`、`TestBrowserMCPProxySyncLeavesAnUnchangedRowAlone`（PostgreSQL） |
| （第 3 段階）MCP の `env` は名前ごと暗号化して保存し、読み戻せる。行と用途に結び付く | `db`：`TestMCPEnvIsSealedAndReadsBack`、`TestMCPEnvBoundToItsRow`、`TestMCPEnvDoesNotOpenUnderAnotherPurpose` |
| マスターキーが違う・ない、封筒が壊れているとき、空の `env` と印になる。以前の平文は読める | `db`：`TestMCPEnvUnreadableWithOtherOrMissingMasterKey`、`TestMCPEnvDamagedEnvelopeIsUnreadable`、`TestMCPEnvLegacyPlaintextStillReads` |
| `_sealed` を持つ `env` は保存しない。鍵がなければ移行しない。開けない `env` は、`env` を持たない保存だけが残す | `db`：`TestSaveMCPRejectsSealedLookingEnv`、`TestEncryptLegacyMCPEnvsNeedsABox`、`TestKeepsStoredMCPEnvOnlyWithoutANewEnv` |
| 行のどの列にも名前も値もない。別の行に写した封筒は開けない。開けない `env` は、有効・無効の切り替えで書き換えない。移行は 1 回だけで、途中で止まっても失わず、移行中に保存された値を上書きしない | `db`：`TestSaveMCPStoresOnlyCiphertext`、`TestMCPEnvCopiedToAnotherRowDoesNotOpen`、`TestSaveUnreadableMCPKeepsStoredEnv`、`TestEncryptLegacyMCPEnvsMigratesOnceAndSurvivesInterruption`（PostgreSQL） |
| 応答は値をすべて伏せ字にし、名前を見せる。伏せ字のままの保存は保存値を保つ。宛先（転送方式・コマンド・引数・URL）を変えた更新は、値を入れ直さない限り 400。エラーに値が入らない | `server`：`TestMaskMCPEnvHidesEveryValue`、`TestMCPServerResponseMasksEnvAndReportsUnreadable`、`TestPrepareMCPSave`、`TestPrepareMCPSaveNamesTheChangeAndTheValues` |
| 復号できない `env` のサーバーは起動もせず、要求も送らない。起動時の自動検出に入らない。ScopeSentry の URL の変更は API Key を入れ直さない限り断る。起動のログは名前と件数だけ | `server`：`TestConnectMCPRefusesUnreadableEnv`、`TestScopeSentryURLChangeNeedsTheKeyAgain`、`TestMCPEnvMigrationLogNamesNotValues` |
| API の応答に平文も暗号文も出ない。伏せ字のままの保存で値が残る。宛先を変えた更新の 400 で何も変わらない。要求の `env_unreadable` を信じない。鍵が替わると印が出て、切り替えは保存値を残し、ツールの再取得は理由を返す。ログに平文も暗号文も出ない | `server`：`TestMCPAPIMasksAndKeepsStoredEnv`、`TestMCPAPIWithUnreadableEnv`（PostgreSQL） |
| stdio の MCP の子プロセスに渡る環境変数は、復号した平文 | `server`：`TestFakeMCPServerReportsItsEnv`、`TestMCPChildGetsDecryptedEnv`（PostgreSQL） |
| 画面は、復号できないサーバーを空欄のまま保存するときと、有効・無効の切り替えで `env` を送らない | `web`：`mcp-form.test.mjs` |

「（PostgreSQL）」のテストは、データベースがないと飛ばされます。CI の `go` ジョブで動きます。

第 2 段階のテストは、実装の前に書き、ビルドの失敗を確かめました（`5286ff6`、`9279dfd`、`36798da`、`cd90245`）。`cd90245` の規則は、CI の `TestChannelConfigCopiedToAnotherRowDoesNotOpen` の失敗（`c94046a`）で見つけたものです。PostgreSQL が要るテストは、手元にデータベースがないので、CI でだけ動きます。

既知の答え（`TestSealedFormatKnownAnswer`）の期待値は、Go の実装とは別に、Python（標準ライブラリの HMAC で HKDF、`cryptography` の AES-GCM）で計算して一致を確かめました（実測）。

## 残る限界

暗号化していない秘密と、進める順の案です。

1. **（第 2 段階で実装）Brave・Tavily の検索の API キー（`settings`）。** 「第 2 段階：検索の API キーと通知チャネルの設定」のとおりです。
2. **（第 2 段階で実装）通知チャネルの設定（`notification_channels.config`）。** 列ごと暗号化しました（決定事項 10）。
3. **（第 3 段階で実装）MCP サーバーの環境変数・ヘッダー（`mcp_servers.env`）。** `internal/core/db/mcp_secrets.go`・`internal/core/server/mcp_secrets.go` で実装済み。
4. **（第 3 段階で実装）カスタム HTTP ツールのヘッダー・プロキシ（`tools.exec`）。** `internal/core/db/tool_secrets.go`・`internal/core/server/tool_secrets.go` で実装済み（用途 `custom-tool-secret`、文脈 `tools.exec/<key>`、宛先変更時 400、復号不能時 fail-closed）。
5. **（第 3 段階で実装）プロキシの URL に含まれるパスワード（`settings`、`llm_profiles.proxy`）。** `web_search_proxy`・`global_proxy` および `llm_profiles.proxy`（用途 `llm-profile-proxy`、文脈 `llm_profiles.proxy/<id>`）を暗号化・伏せ字化・宛先変更時 400・復号不能時 fail-closed で実装済み。
6. **（実装済み）ログインのトークンの署名鍵の分離。** `internal/core/server/auth.go` でマスターキーから HKDF-SHA3-512（`"liminwall/session-jwt/v2"`）でセッション署名鍵を分離し、旧マスターキー直署名トークンとの段階的互換検証を保持しました。
7. **（実装済み）鍵の交換（ローテーション）。** `DB.RotateMasterKey`（`internal/core/db/rotate_secrets.go`）とオフライン CLI `liminwall secrets rotate-key`（`cmd/liminwall/secrets.go`）により、全 7 種の保存秘密を単一トランザクションで再暗号化し、旧 `jwt.key` のバックアップ保存後に置換します。

### 3〜5 の設計（第 3 段階）

3〜5 は、画面と API が値の全文を返しています。暗号化しても、API が平文を返せば、ログインした人の画面や通信からは読めるままです。そのため、暗号化と一緒に、API の返し方を変えます。返し方の規則は、通知チャネル（`notify.MaskConfig`・`notify.PrepareConfigUpdate`）ですでに使っているものに揃えます。

- **伏せ字で返す。** 秘密の値は、`notify.MaskedValue` と同じ形の伏せ字にして返します。
- **空欄・伏せ字のままなら、保存値を保つ。** 送られてきた値が空、または伏せ字のままなら、その項目は保存値を使います。
- **宛先が変わったら、保存値を使わない。** 宛先（下の各項目）が変わった更新では、秘密を入れ直さない限り 400 で断ります。保存値を新しい宛先へ送らないためです。
- **復号できないときは、空と印。** 第 1・第 2 段階と同じです。設定を送らない更新は、保存値に触れません。

| 秘密 | 暗号化する範囲と文脈 | 伏せ字にする項目 | 宛先（変わったら保存値を使わない） | 復号できないとき |
|---|---|---|---|---|
| 3. MCP サーバーの環境変数・ヘッダー | `mcp_servers.env` を列ごと封筒にする（用途 `mcp-server-env`、文脈 `mcp_servers.env/<行の ID>`） | `env` のすべての値（鍵の名前は見せる） | `transport`、`command`、`url`（実装では `args` も足した。決定事項 12） | `env` を空にし `env_unreadable` を返す。その MCP サーバーにはつながず、ログに名前を出す |
| 4. カスタムツールのヘッダー・プロキシ | `tools.exec` の `headers` と `proxy` だけを `exec` の中の封筒にする（用途 `custom-tool-secret`、文脈 `tools.exec/<行の ID>`）。URL・メソッド・本文の型は、画面で編集するので平文のまま | `headers` のすべての値、`proxy` のパスワード | `url` のスキームとホスト | ヘッダーを空にし `headers_unreadable` を返す。そのツールは呼ばず、理由を返す |
| 5. プロキシの URL のパスワード | `settings` の `web_search_proxy`・`global_proxy` は `SetSecretSetting`（第 2 段階）で暗号化する。`llm_profiles.proxy` は第 1 段階の `db/config.go` の担当と合わせ、用途 `llm-profile-proxy`、文脈 `llm_profiles.proxy/<行の ID>` | URL のパスワードだけ（`url.URL.Redacted` と同じ位置） | プロキシのスキーム、ホスト、ポート、ユーザー名 | プロキシを空にせず、**使わずに止める**（直結へ落とすと、記録や出口の制御を黙って外れるため）。印とログで知らせる |

- 5 の「復号できないときに直結へ落とさない」は、第 1・第 2 段階の「空として扱う」と違います。空のプロキシは「直結」を意味し、出口の制御を外れるためです。
- 実装の前に、規則ごとに壊したら落ちるテストを書きます。とくに、伏せ字のまま保存した値が保存値を保つこと、宛先を変えた更新が 400 になること、応答に平文も暗号文も出ないこと、の 3 つです。
- 追跡：旧開発追跡 #192。

**実装した範囲（5 のうち、設定の出口プロキシ）。** 上の表と次の点が違います。理由も書きます。

- **URL ごと暗号化します。** `SetSecretSetting` は値をまるごと封筒にするので、パスワードのない URL も暗号化します。復号できないと、宛先も分かりません（値は空、印は `web_search_proxy_unreadable`・`global_proxy_unreadable`）。
- **伏せ字に、末尾のヒントを付けません。** `notify.MaskedValue` は末尾 6 文字を見せますが、パスワードの末尾はパスワードの一部です。`notify.MaskedPrefix` だけをパスワードの位置に置きます（`http://user:__masked__@host:3128`）。`scheme://` と ホストを持たない値は、パスワードの位置が分からないので、全体を伏せます。
- **プロキシの空欄は、保存値を保たず直結にします。** 上の共通の規則（空欄なら保存値を保つ）と違います。プロキシの API では、以前から空が「直結にする（消す）」を意味し、画面もそう案内しているためです。復旧表にも書きました。保存値を保つのは、伏せ字のまま送り返したときだけです。
- **ポートは書いたとおりに比べます。** 既定のポートを書き足しただけでも宛先の変更とし、パスワードを入れ直してもらいます。ホストは大文字と小文字を区別しません。
- **復号できないグローバルプロキシの止め方。** エージェントには、つながらないアドレス（`http://`。WebFetch はつながずに断る）を渡します。Go の HTTP クライアントはホストのないプロキシで `:80` へつなぐので、HTTP 型のツールと資産の補完は、そのアドレスと解析できないアドレスでエラーにします。記録プロキシは、上流を止めてつながず、SOCKS5 も断ります。記録プロキシは、待ち受けを始める前から上流を封じ、保存値を開けるかどうかが決まってから外します（保存値が解析できないだけなら、以前どおり無視して直結にします）。更新の確認と取得は、理由を返します。browser MCP には、ループバックの discard ポート（`http://127.0.0.1:9`）を渡します。設定を読めないとき（データベースの失敗）も、同じく止めます。
- **browser MCP の `--proxy-server` に、ユーザー名とパスワードを渡しません。** これまでは、記録を止めているとグローバルプロキシの URL をそのまま渡し、`mcp_servers.args` に平文で残り、MCP の一覧の応答に出ていました。Chromium と Playwright は、この引数の資格情報を使わないと見ています（推測。確かめていません）。
- 起動時の移行は、検索の API キーと同じ `EncryptLegacySecretSettings` を、プロキシの鍵名で呼びます。ログは別にしました（鍵名を「検索の API キー」と書かないため）。

**完了（2026-12-10）。** `llm_profiles.proxy`（用途 `llm-profile-proxy`）、HTTP 型カスタムツール `tools.exec` の `headers`・`proxy`（用途 `custom-tool-secret`）、MCP サーバーの環境変数・ヘッダー（用途 `mcp-server-env`）、JWT 署名鍵の HKDF 分離、およびマスターキーローテーション（`liminwall secrets rotate-key`）まで全項目を実装しました。

この段階に残る、設計上の限界です。

- **ログ接続の認証情報は、行に結び付けていません。** 保存するときに行の ID がまだ決まっていないためです。データベースに書ける人は、ある接続の暗号文を別の接続の行へ写せます。写しても読めるのは同じサーバーだけで、平文は得られませんが、認証情報が別の接続先へ送られる余地があります。接続アドレスに結び付ける案があります。
- **API キーのヒント（末尾 4 文字）は平文です。** これまでと同じです。
- **`enc:v1:` で始まる平文のキーが以前の行にあると、暗号文と見なされ、開けません。** 実在する API キーの形式には、この接頭辞で始まるものは見当たりません（推測）。
- **鍵を入れていない `db` は、平文で書きます**（上の「暗号化の鍵を入れていない `db` の扱い」）。
- **（第 2 段階）`_sealed` という項目を持つ以前の平文の通知の設定は、封筒と見なされ、開けません。** どのチャネルの種類にも、この名前の項目はありません（コードを読んだ結果）。
- **（第 2 段階）復号できないチャネルへの配信は、失敗のまま残ります。** 元の `jwt.key` を戻しても、自動では送り直しません。配信の履歴から再送します。
- **（第 2 段階）復号できない検索の API キーは、移行も設定の保存も書き換えません。** 入力し直すまで、暗号文は行に残ります。
- **（第 3 段階）MCP サーバーの `insecure`（TLS の検証を飛ばす）を有効にする更新は、宛先の変更として扱いません。** 保存値は同じ URL に送られますが、経路の途中で読まれる余地が増えます（決定事項 12）。
- **（第 3 段階）stdio の MCP サーバーでは、宛先を変えずに環境変数を足すと、伏せ字の保存値を保ったまま、動くプログラムや通信先を変えられます。** `NODE_OPTIONS`・`NPM_CONFIG_REGISTRY`・`HTTPS_PROXY` などです。この段階が断るのは、宛先の 4 項目（`transport`・`command`・`args`・`url`）の変更だけで、保存値が別の宛先へ渡る道をすべて塞いではいません。同じ API を使える人は、任意のコマンドの stdio MCP を作れるので、新しくできることが増えるわけではないと見ています（推測）。
- **（第 3 段階）値の末尾 6 文字は、伏せ字に入ります。** 通知チャネルと同じです（`notify.MaskedValue`）。
- **（第 3 段階）動いている MCP サーバーの環境変数は守りません。** 復号した値は子プロセスに平文で渡ります。ランナーで起動するとき（`runner.Wrap`）は `env KEY=値` のコマンドの引数で渡すので、ランナーの中で同じ利用者として動くコマンドは、引数からも環境変数からも読めます。暗号化の前からの動きで、この段階では変えていません。

## 確かめていないこと

- **`cmd/liminwall/main.go` が、起動時に移行（`EncryptStoredSecrets`）と鍵の置き場所（`keyDir`）を呼ぶこと。** テストがありません（`UNTESTED`）。呼び出しを消しても、落ちるテストはありません。呼ばれる関数そのものは、テストしています。
- **`docker-compose.yml` と `update.sh` の変更。** Docker では動かしていません（`UNTESTED`）。`update.sh` は、構文の検査（`bash -n`）と、`carry_jwt_key` の試験（`scripts/tests/test_update_sh.py`）です。試験は本物の docker を呼ばず、偽の docker でコンテナと鍵のボリュームを表し、受け側のシェルだけを手元の `sh` で動かします。鍵のボリュームのマウント、本物の `docker cp`・`docker inspect`・`docker compose run` の振る舞い（止まっているコンテナからの取り出しを含む）、上流のイメージの中の `sh`・`cmp`・`wc` の有無、「コンテナで動かすとき」の手のコマンドは、実際のコンテナでは確かめていません。
- **`jwt.key` を読めない場合のうち、ディスクの上の権限による失敗。** テストは、鍵のパスにフォルダーがある場合と、読み取りを差し替えて「ファイルはあり、書けるが、読めない」状態を作った場合（`loadOrCreateJWTKeyWith`）で確かめています。権限を落とした本物のファイルは、Windows と root では再現できないので、テストしていません。
- **実際のデータベースでのアップグレード。** 実データでは試していません。件数が多いときの移行の時間は、測っていません。LLM の設定は通常は数件から数十件で、1 行につき 1 回の `UPDATE` なので、30 秒の上限に対して十分に短いと見ています（推測）。
- **画面の表示。** 「Key を再入力」の印は、型の検査とビルドだけで、ブラウザーでは確かめていません。
- **以前のバイナリへ戻したときの動き。** コードを読んだ結果で、実際には動かしていません。
- **（第 2 段階）PostgreSQL が要るテスト。** 手元にデータベースがないので、手元では飛ばされます。CI の `go` ジョブの結果を見ます。
- **（第 3 段階）以前の版へ戻したときの動き。** 記録プロキシが直結になることは、コードを読んだ結果で、以前のバイナリを動かしてはいません（`UNTESTED`）。
- **（第 3 段階）起動時の封じの順序。** `NewManager` が待ち受けの前に上流を封じることは、PostgreSQL と記録プロキシの両方が要るので、テストがありません（`UNTESTED`）。封じと設定の切り替え自体は単一の `atomic.Pointer` でまとめて更新し、切り替え中の直結抜けがないことを `traffic` の `TestBlockedToProxyTransitionNeverAllowsDirectSOCKS` で確かめています。
- **（第 3 段階）browser MCP の止め方。** Chromium が discard ポートのプロキシで直接接続へ落ちないことと、`--proxy-server` の資格情報を使わないことは、確かめていません（`UNTESTED`）。
- **（第 3 段階）画面の表示。** 設定画面のプロキシの欄の伏せ字と「復号できません」の表示は、`tsc`、`biome`、`node --test` だけで、ブラウザーでは確かめていません（`UNTESTED`）。
- **（第 2 段階）画面の表示。** 検索の API キーの欄と通知チャネルの一覧の印は、型の検査（`tsc`）、`biome lint`、`node --test` だけで、ブラウザーでは確かめていません（`UNTESTED`）。
- **（第 2 段階）移行の時間。** 検索の API キーは 2 行、通知チャネルは通常は数件なので、30 秒の上限に対して十分に短いと見ています（推測）。測っていません。
- **（第 3 段階）PostgreSQL が要るテスト。** 保存・一覧・移行・API の伏せ字と 400・子プロセスへ渡る平文のテストは、手元では飛ばされます。CI の `go` ジョブの結果を見ます。子プロセスのテストは、テストのバイナリを偽の stdio MCP サーバーとして起動して確かめます。本物の MCP サーバー（`npx` など）と、ランナー（`runner.Wrap`）を通す起動では確かめていません（`UNTESTED`）。
- **（第 3 段階）画面の表示。** 「値を再入力」の印と欄の説明は、`tsc`、`biome lint`、`node --test`（送る内容の関数）だけで、ブラウザーでは確かめていません（`UNTESTED`）。
- **（第 3 段階）HTTP 型の MCP サーバーへのヘッダー。** `mcphttp` に渡すのは `ListMCP` が復号した値ですが、ヘッダーが平文で届くことは、テストで確かめていません（stdio の子プロセスだけ）（`UNTESTED`）。

## 決定事項

1. **鍵は、マスターキーから HKDF-SHA256 で用途ごとに導く。** 見送った案：
   - **マスターキーでそのまま暗号化する。** 署名と暗号化に同じ鍵を使うことになり、用途を増やすたびに鍵の使い回しが広がります。
   - **用途ごとに `SHA-256(ラベル || 鍵)` を使う（これまでのやり方）。** 鍵を導くための標準の関数ではありません。用途ごとに書き方がばらつきます。
   - **用途ごとに別のファイルの鍵を持つ。** バックアップと復旧の対象が増えます。失うと読めなくなるファイルが増える割に、`jwt.key` と同じ場所に置くなら、守れる範囲は変わりません。
2. **暗号は AES-256-GCM、形式は版つきの文字列。** 標準ライブラリだけで済み、これまでのログ接続の暗号化と同じ暗号です。
3. **暗号化はアプリケーションで行う。** 見送った案：
   - **PostgreSQL の pgcrypto。** 鍵を SQL の引数としてデータベースへ送ることになります。データベースのログや統計に鍵や平文が残り得ます。守りたい相手（データベースを読める人）に、鍵を渡す形になります。拡張の導入も要ります。
   - **外部の KMS によるエンベロープ暗号化。** Liminwall は、手元の 1 台で動かす構成が主です。外部のサービスへの依存と通信が増え、止まると LLM を呼べなくなります。`secretbox` は鍵の取り出し口が 1 つなので、あとから KMS の鍵に差し替えられます。
   - **ディスクやデータベース全体の暗号化（TDE など）に任せる。** バックアップや SQL での読み出しは守れません。併用はできます。
4. **移行は起動時に行い、1 行ずつ条件つきで書き換える。** 見送った案は、「次に保存したとき」の移行（平文が残り続ける）と、全行を 1 つのトランザクションで書き換える方式（途中で人が保存したキーを上書きし得る。利点がない）です。
5. **復号できないキーは、空として扱い、入力し直しを促す。** サーバーを止める案は、採りません。鍵を失っただけで、ほかの機能まで使えなくなるためです。
6. **ログ接続の認証情報は、新しく保存する分から新しい形式にし、以前の値は読むだけにする。**
7. **ログインのトークンの署名鍵は、この段階では変えない。**
8. **コンテナの鍵は、鍵専用の名前付きボリュームに置き、`LIMINWALL_KEY_DIR` で指す。** 見送った案：
   - **`data/` に戻す。** 画面のファイル管理と、コマンドを実行する場所から読める場所に、鍵を置くことになります。鍵を `data/` の外へ出した理由を壊します。
   - **ホストのフォルダーをマウントする。** 鍵が、ホストの `data/` の隣に平文で残ります。権限も、ホストの OS に左右されます。
   - **鍵のファイルを 1 つだけマウントする（`docker-compose.local.yml` のやり方）。** マウント元のファイルがないと、Docker がフォルダーを作ります。先にファイルを作るスクリプトが要り、`docker compose up` だけでは動かせません。
   - **手順を文書に書くだけにする。** 手順を読まずに更新すると、保存した API キーをすべて失います。構成ファイルで残るようにし、文書と起動のログでも知らせます。
9. **`jwt.key` は、ファイルがないときだけ作る。** 読めない・短いときに作り直すと、権限やマウントの一時的な誤りで、保存した秘密をすべて失います。止めて、人に直してもらいます。
10. **通知チャネルの設定は、列ごと暗号化する。** 見送った案：
    - **秘密の項目（`SecretKeys`）だけを暗号化する。** DingTalk・WeCom・Feishu などでは、Webhook の URL のパスやクエリにトークンがあり、宛先そのものが認証情報です。`db` が種類ごとの項目を知る必要もあります。
    - **列を TEXT や BYTEA に変える。** スキーマが変わり、以前の版へ戻したときに起動で失敗し得ます。JSONB のまま封筒にすれば、スキーマは変わりません。
11. **検索の API キーは、`settings` の鍵名ごとに暗号化し、ふつうの `GetSetting`・`SetSetting` は変えない。** 見送った案は、`settings` のすべての値を暗号化する方式です。秘密でない設定まで読めなくなり、鍵を入れる前に読む設定（起動時の設定）が動かなくなります。
12. **MCP サーバーの `env` は、名前も含めて列ごと暗号化し、宛先に `args` を含める。** 見送った案：
    - **値だけを暗号化し、名前は平文で残す。** 名前（`OPENAI_API_KEY` など）が、どのサービスの鍵があるかを教えます。名前を画面に見せるのは、ログインした人に対してだけです。
    - **宛先を `transport`・`command`・`url` だけにする（設計の表のとおり）。** stdio では、`npx -y <パッケージ>` のように、動くプログラムを決めるのは引数です。引数だけを変えると、保存値を別のプログラムに渡せます。引数を変えるたびに値を入れ直す手間は増えますが、断る側を選びました。
    - **`insecure`（TLS の検証を飛ばす）も宛先に含める。** 宛先そのものは変わらず、値を受け取るのは同じ URL です。経路の途中で読まれる余地は増えますが、この段階では含めません（残る限界）。
    - **送られなかった名前を残す（通知の `MergeConfig` と同じ）。** 画面で行を消しても変数が消えなくなります。

