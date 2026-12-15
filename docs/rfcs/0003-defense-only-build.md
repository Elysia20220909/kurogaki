# RFC 0003：既定のビルドを防御専用にする

- 状態：実装しました（#60）
- 作成：2026-11-12
- 対象：既定のビルドで公開する API、常駐する攻撃エンジン、Web UI の導線、文書
- 関連：[RFC 0001](0001-defense-first.md)（防御を主役に据えた）、[RFC 0002](0002-abuse-resistance.md)（攻撃シミュレーションを許可された対象に閉じ込める）

## 概要

既定のビルドと配布物を、**侵害調査・検知ルールの評価・検知ルールの配布だけ**を行う防御ソフトにします。攻撃シミュレーション（脆弱性の点検、再検証、チャット、AWS の演習ループ）は、ビルドタグ `offensive` を付けてビルドしたときだけ動きます。

コードは削除しません。上流（ARTEX）の変更との差分を見通しよく保つためです（`MAINTAINING.md`）。

## RFC 0001 から変わる点

RFC 0001 は「攻撃の機能を減らさない」としていました。この RFC は、その一点を改めます。攻撃の機能は残しますが、**既定では動きません。** RFC 0001 のほかの方針（URL、プロンプト、帰属表示、ライセンスを変えない）は維持します。

## 目標

1. タグなしでビルドしたバイナリーは、攻撃を始める手段を API にも常駐処理にも持たない。
2. 攻撃の機能を有効にするには、ビルドし直す必要がある。設定の 1 項目や環境変数では有効にならない（RFC 0002 の目標 2 と同じ考え方）。
3. 防御の機能（Defensive、Closed-loop のログのルール評価、ログの接続、LLM 設定、通知、ログ、設定）は、これまでどおり動く。
4. `-tags offensive` でビルドすれば、これまでの全機能が動く。

## 設計

### ルール 1：タグなしのビルドは、許可リストにない API を 404 で断る

`server.DefenseOnly` が真のとき、`/api/` 以下は**許可リスト**（`server/defense_only.go`）に前方一致する経路だけを通し、それ以外は認証より前に 404 を返します。

拒否リストではなく許可リストにする理由：上流の取り込みで新しい攻撃系の API が増えても、リストに足さないかぎり既定のビルドには出ません。

許可する経路：`/api/auth`、`/api/health`、`/api/stats`、`/api/logs`、`/api/update`、`/api/settings`、`/api/llm`、`/api/notify`、`/api/tokens`、`/api/aegis`、`/api/defensive`、`/api/purple/sources`、`/api/closed-loop/suggest`、`/api/closed-loop/evaluate`、`/api/closed-loop/iterations`。

断る経路の例：`/api/tasks`、`/api/exploration`（脆弱性とその再検証・防御の検証・脆弱性からの調査を含む）、`/api/assets`、`/api/chat`、`/api/conversations`、`/api/agents`、`/api/tools`、`/api/mcp`、`/api/skills`、`/api/workspace`、`/api/intercept`、`/api/closed-loop/live-cycles`、`/api/closed-loop/range`。

### ルール 2：タグなしのビルドは、攻撃エンジンとトリガーを起動しない

API を断っても、以前のデータベースに残ったタスクは、起動時の復元（`restoreTaskRuntimes`）や並行数の調停（`reconcileConcurrency`）から動き出します。これらはすべて `Engine.Run` を通るので、`server.DefenseOnly` が真のとき `Engine.Run` は何もしません。カスタムエージェントのトリガー（`Scheduler.Run`）も起動しません。

### ルール 3：`DefenseOnly` を決めるのはビルドタグだけ

`cmd/liminwall` の `offensiveBuild` 定数（`//go:build offensive` のファイルで真）から、起動時に一度だけ `server.DefenseOnly` を設定します。環境変数、設定ファイル、API からは変えられません。

`server` パッケージの既定値は偽です。既存のテストは `Handler()` を直接呼ぶので、全機能を対象にしたまま変わりません。

### 画面

フロントエンドは静的に書き出すので、ビルド時の `NEXT_PUBLIC_OFFENSIVE=1` で攻撃の導線を出します。未設定（既定）では、サイドバー・Overview・Closed-loop のタブから攻撃の項目を外します。URL とページのファイルは変えません。直接開いても、API が 404 を返します。

全機能のビルド：

```sh
cd web && NEXT_PUBLIC_OFFENSIVE=1 npm run build:static
go build -tags embedui,offensive ./cmd/liminwall
```

追記（2026-11-15）：全機能のビルドは、エージェントのコマンドを別のコンテナで実行するようになりました（[RFC 0004](0004-command-runner.md)）。上のコマンドだけで作ったバイナリは、コマンドを実行しません。起動の方法は、README の「全機能のビルド」にあります。

## 障害時の振る舞いと戻し方

- 許可リストに漏れがあると、防御の画面の一部が 404 になります。リストに経路を足して直します。攻撃の機能が誤って開く方向には倒れません。
- 以前のデータベースの攻撃タスクは、消えません。動かないだけです。`-tags offensive` のビルドに戻せば、そのまま再開します。
- この変更を取り消すには、`cmd/liminwall/main.go` の 1 行（`server.DefenseOnly = !offensiveBuild`）を外します。

## 限界

- **ソースには攻撃エージェントが残ります。** オープンソースなので、タグを付けてビルドすれば誰でも有効にできます。この RFC が減らすのは、配布物をそのまま使ったときの危険だけです。
- 記録プロキシの待ち受け（既定は `127.0.0.1`）は、既定のビルドでも起動します。受け身の部品で、攻撃は始めません。
- 脆弱性を起点にした調査（`/api/exploration/findings/{id}/investigations`）と防御の検証（Attack-defense verification）は、攻撃の結果に依存するので、既定のビルドでは使えません。脆弱性なしで始める Defensive の案件は使えます。

## 見送った案

- **攻撃のコードを削除する。** 上流の取り込みが実質できなくなります。`agent` パッケージには AI 調査の本体もあり、切り分けに大きな書き換えが要ります。
- **実行時の環境変数で切り替える。** 設定の 1 項目で攻撃が有効になり、RFC 0002 の目標に反します。
- **攻撃系のルート登録を、タグ付きのファイルへ移す。** `server.go` の 150 行以上を動かすことになり、上流の取り込みのたびに競合します。入口の 1 か所で断るほうが小さく、新しい経路にも既定で効きます。

## テスト

- `server/defense_only_test.go`：ルール 1（攻撃系は 404、防御系は認証まで届く、`DefenseOnly` が偽なら従来どおり）、ルール 2（`Engine.Run` が何もしない）。
- ルール 3 は `UNTESTED`：ビルドタグの配線（2 つの定数ファイルと `main.go` の 1 行）は、単体テストではなく、両方のタグでのビルドと目視で確かめます。
