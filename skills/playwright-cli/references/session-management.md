# ブラウザセッションの管理

複数の分離されたブラウザセッションを、状態を保持したまま同時に実行します。

## 名前付きブラウザセッション

ブラウザコンテキストを分離するには `-s` フラグを使います。

```bash
# ブラウザ 1: 認証フロー
playwright-cli -s=auth open https://app.example.com/login

# ブラウザ 2: 公開ページの閲覧（Cookie とストレージは別）
playwright-cli -s=public open https://example.com

# コマンドはブラウザセッションごとに分離される
playwright-cli -s=auth fill e1 "user@example.com"
playwright-cli -s=public snapshot
```

## ブラウザセッションの分離プロパティ

各ブラウザセッションは、次のものを独立して持ちます。
- Cookie
- LocalStorage / SessionStorage
- IndexedDB
- キャッシュ
- 閲覧履歴
- 開いているタブ

## ブラウザセッションのコマンド

```bash
# すべてのブラウザセッションを一覧表示する
playwright-cli list

# ブラウザセッションを停止する（ブラウザを閉じる）
playwright-cli close                # 既定のブラウザを停止する
playwright-cli -s=mysession close   # 名前付きブラウザを停止する

# すべてのブラウザセッションを停止する
playwright-cli close-all

# すべてのデーモンプロセスを強制終了する（古い／ゾンビプロセス向け）
playwright-cli kill-all

# ブラウザセッションのユーザーデータ（プロファイルディレクトリ）を削除する
playwright-cli delete-data                # 既定のブラウザのデータを削除する
playwright-cli -s=mysession delete-data   # 名前付きブラウザのデータを削除する
```

## 環境変数

既定のブラウザセッション名を環境変数で設定できます。

```bash
export PLAYWRIGHT_CLI_SESSION="mysession"
playwright-cli open example.com  # 自動的に "mysession" を使う
```

## よくあるパターン

### 並行スクレイピング

```bash
#!/bin/bash
# 複数のサイトを並行してスクレイピングする

# すべてのブラウザを起動する
playwright-cli -s=site1 open https://site1.com &
playwright-cli -s=site2 open https://site2.com &
playwright-cli -s=site3 open https://site3.com &
wait

# それぞれからスナップショットを取得する
playwright-cli -s=site1 snapshot
playwright-cli -s=site2 snapshot
playwright-cli -s=site3 snapshot

# 後片付け
playwright-cli close-all
```

### A/B テストのセッション

```bash
# 異なるユーザー体験をテストする
playwright-cli -s=variant-a open "https://app.com?variant=a"
playwright-cli -s=variant-b open "https://app.com?variant=b"

# 比較する
playwright-cli -s=variant-a screenshot
playwright-cli -s=variant-b screenshot
```

### 永続プロファイル

既定では、ブラウザプロファイルはメモリ上にのみ保持されます。`open` に `--persistent` フラグを付けると、ブラウザプロファイルをディスクに永続化できます。

```bash
# 永続プロファイルを使う（場所は自動生成）
playwright-cli open https://example.com --persistent

# カスタムディレクトリで永続プロファイルを使う
playwright-cli open https://example.com --profile=/path/to/profile
```

## 実行中のブラウザへのアタッチ

新しいブラウザを起動する代わりに、すでに実行中のブラウザへ接続するには `attach` を使います。

### チャンネル名でアタッチする

実行中の Chrome または Edge のインスタンスに、そのチャンネル名で接続します。対象のブラウザではリモートデバッグが有効になっている必要があります。対象のブラウザで `chrome://inspect/#remote-debugging` を開き、「Allow remote debugging for this browser instance」にチェックを入れてください。

```bash
# Chrome にアタッチする
playwright-cli attach --cdp=chrome

# Chrome Canary にアタッチする
playwright-cli attach --cdp=chrome-canary

# Microsoft Edge にアタッチする
playwright-cli attach --cdp=msedge

# Edge Dev にアタッチする
playwright-cli attach --cdp=msedge-dev
```

サポートされるチャンネル: `chrome`、`chrome-beta`、`chrome-dev`、`chrome-canary`、`msedge`、`msedge-beta`、`msedge-dev`、`msedge-canary`。

`--session` を指定しない場合、セッションはチャンネル名にちなんで名付けられます（例: `--cdp=msedge` は `msedge` というセッションを作成します）。これにより、Chrome と Edge への並行アタッチが `default` で衝突しません。上書きするには `--session=<name>` を渡します。

### CDP エンドポイント経由でアタッチする

Chrome DevTools Protocol のエンドポイントを公開しているブラウザへ接続します。

```bash
playwright-cli attach --cdp=http://localhost:9222
```

### ブラウザ拡張機能経由でアタッチする

Playwright 拡張機能がインストールされたブラウザへ接続します。

```bash
playwright-cli attach --extension
```

### デタッチ

外部のブラウザに影響を与えずに、アタッチしたセッションを終了します。

```bash
# 既定のアタッチセッションをデタッチする
playwright-cli detach

# 特定のアタッチセッションをデタッチする
playwright-cli -s=msedge detach
```

`detach` は `attach` で作成したセッションにのみ有効です。`open` で作成したセッションには `close` を使ってください。

## 既定のブラウザセッション

`-s` を省略すると、コマンドは既定のブラウザセッションを使います。

```bash
# これらは同じ既定のブラウザセッションを使う
playwright-cli open https://example.com
playwright-cli snapshot
playwright-cli close  # 既定のブラウザを停止する
```

## ブラウザセッションの構成

ブラウザセッションを開くときに、特定の設定で構成できます。

```bash
# 設定ファイル付きで開く
playwright-cli open https://example.com --config=.playwright/my-cli.json

# 特定のブラウザで開く
playwright-cli open https://example.com --browser=firefox

# ヘッドありモードで開く
playwright-cli open https://example.com --headed

# 永続プロファイルで開く
playwright-cli open https://example.com --persistent
```

## ベストプラクティス

### 1. ブラウザセッションには意味のある名前を付ける

```bash
# 良い例: 目的が明確
playwright-cli -s=github-auth open https://github.com
playwright-cli -s=docs-scrape open https://docs.example.com

# 避けるべき例: 一般的すぎる名前
playwright-cli -s=s1 open https://github.com
```

### 2. 必ず後片付けする

```bash
# 終わったらブラウザを停止する
playwright-cli -s=auth close
playwright-cli -s=scrape close

# あるいは一度にすべて停止する
playwright-cli close-all

# ブラウザが応答しなくなったり、ゾンビプロセスが残ったりした場合
playwright-cli kill-all
```

### 3. 古いブラウザデータを削除する

```bash
# 古いブラウザデータを削除してディスク容量を空ける
playwright-cli -s=oldsession delete-data
```
