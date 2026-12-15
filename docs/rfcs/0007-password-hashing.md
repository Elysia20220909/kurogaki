# RFC 0007：管理者パスワードのハッシュを Argon2id にする

- 状態：実装しました（#183）
- 作成：2026-12-03
- 対象：管理者パスワードの保存と確認（`server/auth.go`、`server/auth_password.go`、`passwordhash`）、`reset-password.sh`
- 関連：ログインの試行回数の制限（`server/auth_limiter.go`）

## 概要

管理者パスワードのハッシュを、bcrypt（コスト 10）から Argon2id に替えます。いまのパスワードはそのまま使えます。次にログインしたとき、サーバーが同じパスワードからハッシュを作り直します。

## 今の仕組み

- 利用者は 1 人（`Liminwall`）で、ハッシュは `settings` テーブルの `auth.password_hash` に 1 つだけあります。
- セッションのトークン（HS256 の JWT、期限 7 日）は、保存されたハッシュの指紋（`HMAC(jwtKey, hash)`）を持ちます。サーバーは要求ごとにハッシュを読み、指紋が合わないトークンを断ります。パスワードを変えるか、`reset-password.sh` で書き換えると、すべてのセッションが切れます。
- ログインの試行回数には制限があります。接続元のアドレスごと（IPv6 は /64 ごと）に、続けて 5 回のあと、30 秒から 15 分まで倍々に締め出します。ハッシュを計算する前に数えます。

## 設計

### 方式と値

| 項目 | 値 |
|---|---|
| 方式 | Argon2id（版 19） |
| メモリ | 19456 KiB（19 MiB） |
| 反復 | 2 |
| 並列 | 1 |
| ソルト | 16 バイト（`crypto/rand`） |
| 出力 | 32 バイト |

OWASP の Password Storage Cheat Sheet が挙げる、Argon2id の最小の組です。値は `passwordhash/passwordhash.go` の `current` の 1 か所で決めます。保存する形は PHC の文字列です。

```
$argon2id$v=19$m=19456,t=2,p=1$<ソルト>$<出力>
```

ソルトと出力は、パディングのない標準の base64 です。実装は `golang.org/x/crypto/argon2` です（`golang.org/x/crypto` は、bcrypt のためにすでに依存していました。モジュールは増えません）。

- 実測（MEASURED）：1 回 28.3 ms、確保 19.9 MB（Windows、Ryzen 7 3700X、Go 1.26.10、`go test ./passwordhash/ -run '^$' -bench . -benchtime 30x`）。CI やコンテナでは変わります。
- 目標（TARGET）：小さなコンテナでも、ログイン 1 回が 1 秒を十分に下回ること。
- 推測（GUESS）：同時に計算する数を 4 に絞るので、ハッシュの計算が同時に持つメモリは、いまの設定値で 4 × 19 MiB = 76 MiB までです。保存された値を書き換えられる相手なら、受け入れる上限の 4 × 64 MiB = 256 MiB まで使わせられます。どちらも、GC が戻すまでの分は別です。

### いまのハッシュの扱い

bcrypt のハッシュは、これまでどおり確かめられます。`$2` で始まる値を、Go の bcrypt（`golang.org/x/crypto/bcrypt`）にそのまま渡します。Go の bcrypt は `$2` の次の 1 文字を見ないので、`$2a$`・`$2b$`・`$2y$` のほか、`$2x$` なども通ります。読むのは先頭の 60 バイトで、それより後ろは無視します（末尾に改行が付いた値でも、これまでどおりログインできます）。60 バイトに足りない値は断ります。ログインに成功したとき、ハッシュが bcrypt か、値が上の表と違う Argon2id なら、同じパスワードから作り直して保存します。パスワードが合わないときは、何も書きません。

bcrypt は 72 バイトより後ろを読みません。72 バイトを超える入力で bcrypt のハッシュに通ったときは、作り直しません。Argon2id は全体を読むので、後ろを省いて覚えている人を締め出さないためです。

### セッション

作り直しでもハッシュは変わるので、そのままでは、ほかの画面のセッションが切れます。そこで、作り直しのときだけ、「前の指紋.新しい指紋」を `auth.session_carryover` に保存します。指紋がいまのハッシュと合わないトークンは、次の 2 つがそろうときだけ通します。

1. 引き継ぎの「新しい指紋」が、いまのハッシュの指紋と同じ。
2. 引き継ぎの「前の指紋」が、トークンの指紋と同じ。

| 起きたこと | セッション |
|---|---|
| 作り直しを起こしたログイン | 新しいハッシュのもとでトークンを出す。そのまま使える |
| 作り直しの前に出したトークン | 引き継ぎで、引き続き使える |
| パスワードの変更、`reset-password.sh` | いまのハッシュが変わるので、引き継いだものも含めて、すべて切れる（これまでどおり） |
| 7 日のうちに値を 2 回変えて、2 回作り直した | 2 世代前のトークンは切れる（引き継ぐのは 1 世代） |

保存するのは指紋だけです。前の bcrypt のハッシュは残しません。

ハッシュの書き換えと引き継ぎの保存は、1 つのトランザクションで行います（`db.ReplaceSettingIfUnchanged`）。書き換えは「読んだときのハッシュのままなら」という条件付きです。同時のログインが先に作り直していたら、自分は書かず、読んだハッシュのもとでトークンを出します（先の作り直しの引き継ぎで使えます）。

### 保存された値を信用しない

データベースの値を書き換えられる相手が、ログインのたびに大きなメモリや時間を使わせられないようにします。次の値は、計算せずに断ります（ログインは 401）。

- Argon2id：メモリ 64 MiB、反復 8、並列 4 を超える値。0 の値。ソルトが 8〜64 バイト、出力が 16〜64 バイトの外の値。
- bcrypt：コスト 14 を超える値、コストを読めない値、60 バイトに足りない値。
- 形が崩れた値、知らない方式、`argon2i`・`argon2d`、版が 19 でない値、サーバーが書く形と 1 文字でも違う書き方（先頭の 0、符号、パディング）。

入力も絞ります。設定できるパスワードは、これまでどおり 8 文字以上、72 バイト以下です。確かめるときは、1024 バイトを超える入力を、計算せずに断ります。

ログインは認証の前に届くので、同時に計算する数を 4 に絞ります。空きは 3 秒まで待ちます（`passwordhash` の `slotWait`）。空かなければ計算せず、ログイン・パスワードの変更・初期設定は 503 を返します。待つ間に要求が取り消されたときも、計算しません。

3 秒の根拠は次のとおりです。ハッシュ 1 回は数十ミリ秒（上の実測で 28.3 ms）なので、4 つの枠は 1 秒に 100 回ほど空きます（GUESS：10 倍遅い環境でも 1 秒に 10 回ほど）。3 秒待っても空かないなら、サーバーは飽和しています。そのときは、要求を持ち続けるより、すぐに「混み合っている」と答えるほうが、利用者にも、ブラウザやリバースプロキシの待ち時間（多くは 30 秒以上）にも合います。

比較は定数時間です（`crypto/subtle`）。パスワードとハッシュは、ログにもエラーの文言にも出しません。

### `reset-password.sh`

これまでどおり、データベースの中で pgcrypto が bcrypt（コスト 10）を作ります。新しい道具は要りません。サーバーはこの値を受け入れ、次のログインで作り直します。

## 障害時の振る舞いと戻し方

- **作り直したハッシュを保存できないとき：** ログインは成功し、前のハッシュのまま残ります。次のログインでやり直します。
- **ハッシュの計算の空きが 3 秒で空かないとき：** 503 と「サーバーが混み合っていて、パスワードを確認できませんでした」を返します。パスワードは確かめていないので、合っているとも違うとも答えません。ログインのあとの作り直しだけが空かなかったときは、ログインは成功し、作り直しは次のログインに回ります。
- **保存された値を読めないとき：** ログインを断り、サーバーのログに、値を含まない 1 行を出します。`reset-password.sh` で直せます。
- **古い版へ戻すとき：** この変更より前の版は、Argon2id のハッシュを確かめられません。作り直しのあとで古い版に戻すと、正しいパスワードでもログインできず、出してあったトークンも使えません。`./reset-password.sh` でパスワードを再設定すると、bcrypt のハッシュが書かれ、古い版でログインできます。`auth.session_carryover` の行は、古い版が読みません。

## 限界

- ハッシュが作り直されるのは、ログインしたときだけです。ログインしない間は、bcrypt のままです（元のパスワードがないと作り直せません）。
- データベースを書き換えられる相手は、自分のパスワードのハッシュを書けます。上の上限が防ぐのは、メモリと時間を使わせることだけです。
- 同時に計算する数の上限は、プロセスごとです。締め出しの記録も、メモリの中だけにあります。
- 503 で終わった要求も、試行回数に数えます（数えるのは、計算の前だからです）。枠を埋め続けられる相手がいる間は、正しい利用者も 5 回で締め出されます。
- 要求の本文の上限（#185）と、リバースプロキシの後ろでの接続元の扱い（#186、`LIMINWALL_TRUSTED_PROXIES`）は、この RFC の範囲の外で扱いました。
- 締め出しの記録には、接続元の数の上限（`loginMaxTracked`、10000）があります。埋まると、まだ記録にない接続元はすべて 1 つの共有の記録（overflow）で数えられます。ログインに成功すると消えるのは本人の記録だけなので、失敗が続いていない利用者は、ふだんは記録になく、記録が埋まっているあいだは共有の記録で数えられます。多くのアドレスを持つ相手（IPv6 の /48 で /64 が 65536 個）は、記録を埋めてから共有の記録を締め出しにできます。すると、まだ記録にない利用者は、管理者を含めて、ログインとパスワードの変更ができないことがあります。続くのは、攻撃が続くあいだ（相手は記録を 1 時間以内ごとに新しくし、締め出しが解けるたびに試せば保てるので、期限はありません）と、止んでから相手の記録が忘れられるまで（`loginForgetAfter`、最長 1 時間）です。そのあいだは、共有の記録の締め出しが解けるたびに 1 回だけ試せますが、共有の記録は成功しても消えないので、パスワードが正しくても、その 1 回でまた締め出しになります（`loginMaxLockout`、最長 15 分）。記録はメモリの中だけにあり、サーバーを再起動すると消えます。テストは `TestLoginOverflowLockoutLastsWhileAttackContinues` です（#215）。共有の記録では数えるだけで締め出さない案は、アドレスを替え続ける相手に上限なく試させることになるため、見送りました（#197）。
- ペッパー（サーバーだけが持つ鍵をハッシュに混ぜる）は入れていません。

## 見送った案

- **bcrypt のコストを 12 以上に上げる。** 依存も形式も変わりませんが、メモリを使わないままなので、GPU での総当たりへの強さは、時間に比例してしか上がりません。72 バイトの切り捨ても残ります。
- **作り直しで、ほかのセッションを切る。** パスワードを変えていないのに、ほかの画面が 1 度ログアウトします。同時のログインが、使えないトークンを受け取る場合も出ます。
- **指紋を、ハッシュではなく別の番号に結び付ける。** `reset-password.sh` がハッシュだけを書き換えたとき、セッションが切れなくなります。
- **引き継ぎに、前のハッシュそのものを保存する。** 弱いハッシュがデータベースに残り、替える意味がなくなります。
- **`reset-password.sh` を、サーバーのバイナリのハッシュ計算を呼ぶ形にする。** Docker の構成では、スクリプトは postgres のコンテナの中で動き、バイナリがありません。

## テスト

| 守るルール | テスト |
|---|---|
| 新しいハッシュは Argon2id で、値は決めた組、ソルトは毎回違う | `passwordhash`：`TestHashUsesArgon2idWithCurrentParameters` |
| PHC の文字列の形が、参照実装の値と一致する | `passwordhash`：`TestArgon2idEncodingKnownAnswer` |
| bcrypt を確かめられ、作り直しを求める | `passwordhash`：`TestVerifyAcceptsBcryptAndAsksForRehash` |
| 値がいまの設定と同じなら、作り直しを求めない | `passwordhash`：`TestVerifyAsksForRehashOnlyWhenParametersDiffer` |
| 大きすぎる値は、メモリも時間も使わずに断る | `passwordhash`：`TestVerifyRefusesOversizedParametersWithoutWork` |
| 形が崩れた値は、通さない | `passwordhash`：`TestVerifyFailsClosedOnMalformedHash` |
| 入力の長さに上限がある | `passwordhash`：`TestInputLengthIsBounded` |
| 同時に計算する数に上限があり、取り消されたら計算しない | `passwordhash`：`TestHashingWaitsForASlotAndHonoursCancellation` |
| 空きは 3 秒まで待ち、空かなければやめる | `passwordhash`：`TestHashingGivesUpAfterSlotWait` |
| `reset-password.sh` のコストのハッシュを受け入れる | `passwordhash`：`TestResetScriptHashIsAccepted` |
| bcrypt でログインでき、そのあとは Argon2id になり、返したトークンも前のトークンも使える | `server`：`TestLoginUpgradesLegacyBcryptHash` |
| パスワードが合わないときは、作り直さない | `server`：`TestWrongPasswordNeverUpgradesHash` |
| 外からの再設定は、引き継いだセッションも切る | `server`：`TestExternalResetEndsSessionsCarriedOverByUpgrade` |
| パスワードの変更は Argon2id を保存し、ほかのセッションを切る | `server`：`TestChangePasswordStoresArgon2idAndEndsOtherSessions` |
| 作り直しのあとのパスワードの変更は、引き継いだセッションも切る | `server`：`TestPasswordChangeAfterUpgradeEndsCarriedOverSessions` |
| 初期設定は Argon2id を保存する | `server`：`TestSetupStoresArgon2id` |
| 読めない値・大きすぎる値では、ログインを断り、値を書き換えない | `server`：`TestLoginFailsClosedOnUnusableStoredHash` |
| 作り直しを保存できなくても、ログインは成功し、前のハッシュが残る | `server`：`TestLoginSucceedsWhenUpgradeCannotBeStored` |
| 72 バイトを超える入力で bcrypt に通ったときは、作り直さない | `server`：`TestOverlongInputOnBcryptHashIsNotUpgraded` |
| 本物の pgcrypto が作ったハッシュでログインでき、作り直される | `server`：`TestResetScriptHashLogsInAndIsUpgraded` |

| 引き継ぎが通すのは、作り直しの前のトークンだけ（無関係な指紋、空の値、入れ替えは通さない） | `server`：`TestSessionCarriedOverOnlyForTheUpgradedHash` |
| 外からの再設定より前のセッションは、そのあとの作り直しで生き返らない | `server`：`TestUpgradeAfterExternalResetDoesNotReviveEarlierSessions` |
| 読んだあとにハッシュが替わっていたら、作り直しは何も書かない | `server`：`TestUpgradeLeavesAReplacedHashAlone` |
| ハッシュと引き継ぎは、両方書くか、どちらも書かない | `server`：`TestUpgradeIsRolledBackWhenCarryoverCannotBeStored` |
| 空きがないことを、パスワードの間違いと区別する | `server`：`TestVerifyStoredPasswordReportsBusy` |
| 空きがないとき、ログイン・変更・初期設定は 503 を返し、何も書き換えない | `server`：`TestPasswordEndpointsAnswer503WhenHashingIsBusy` |
| 条件付きの書き換えは、値が替わっていたら何も書かない | `db`：`TestReplaceSettingIfUnchanged` |

`TestSessionCarriedOverOnlyForTheUpgradedHash` と `TestVerifyStoredPasswordReportsBusy` のほかの `server` のテスト（`LIMINWALL_AUTH_TEST_PG_DSN`）と、`db` のテスト（`LIMINWALL_PG_DSN`）は、PostgreSQL が要ります。CI が動かします。
