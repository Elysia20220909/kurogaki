---
name: playwright-cli
description: ブラウザ操作の自動化、Web ページのテスト、Playwright テストの取り扱いを行います。
allowed-tools: Bash(playwright-cli:*) Bash(npx:*) Bash(npm:*)
---

# playwright-cli によるブラウザ自動化

## クイックスタート

```bash
# 新しいブラウザを開く
playwright-cli open
# ページへ移動する
playwright-cli goto https://playwright.dev
# スナップショットの ref を使ってページを操作する
playwright-cli click e15
playwright-cli type "page.click"
playwright-cli press Enter
# スクリーンショットを撮る（スナップショットのほうが一般的なので、ほとんど使わない）
playwright-cli screenshot
# ブラウザを閉じる
playwright-cli close
```

## コマンド

### 基本

```bash
playwright-cli open
# 開いてすぐに移動する
playwright-cli open https://example.com/
playwright-cli goto https://playwright.dev
playwright-cli type "search query"
playwright-cli click e3
playwright-cli dblclick e7
# --submit は要素を埋めたあとに Enter を押す
playwright-cli fill e5 "user@example.com"  --submit
playwright-cli drag e2 e8
# ファイルやデータを要素にドロップする（ページの外から）
playwright-cli drop e4 --path=./image.png
playwright-cli drop e4 --data="text/plain=hello world"
playwright-cli hover e4
playwright-cli select e9 "option-value"
playwright-cli upload ./document.pdf
playwright-cli check e12
playwright-cli uncheck e12
playwright-cli snapshot
# スナップショットをテキストや正規表現で検索し、一致するノードを前後の文脈とともに返す
playwright-cli find "Sign in"
playwright-cli find --regex "Sign (in|up)"
# 正規表現をスラッシュで囲むとフラグを追加できる。例: /i で大文字小文字を区別しない
playwright-cli find --regex "/sign (in|up)/i"
playwright-cli eval "document.title"
playwright-cli eval "el => el.textContent" e5
# スナップショットに見えない要素の id、class、任意の属性を取得する
playwright-cli eval "el => el.id" e5
playwright-cli eval "el => el.getAttribute('data-testid')" e5
playwright-cli dialog-accept
playwright-cli dialog-accept "confirmation text"
playwright-cli dialog-dismiss
playwright-cli resize 1920 1080
playwright-cli close
```

### ナビゲーション

```bash
playwright-cli go-back
playwright-cli go-forward
playwright-cli reload
```

### キーボード

```bash
playwright-cli press Enter
playwright-cli press ArrowDown
playwright-cli keydown Shift
playwright-cli keyup Shift
```

### マウス

```bash
playwright-cli mousemove 150 300
playwright-cli mousedown
playwright-cli mousedown right
playwright-cli mouseup
playwright-cli mouseup right
playwright-cli mousewheel 0 100
```

### 名前を付けて保存

```bash
playwright-cli screenshot
playwright-cli screenshot e5
playwright-cli screenshot --filename=page.png
playwright-cli screenshot --hires
playwright-cli pdf --filename=page.pdf
```

### タブ

```bash
playwright-cli tab-list
playwright-cli tab-new
playwright-cli tab-new https://example.com/page
playwright-cli tab-close
playwright-cli tab-close 2
playwright-cli tab-select 0
```

### ストレージ

```bash
playwright-cli state-save
playwright-cli state-save auth.json
playwright-cli state-load auth.json

# Cookie
playwright-cli cookie-list
playwright-cli cookie-list --domain=example.com
playwright-cli cookie-get session_id
playwright-cli cookie-set session_id abc123
playwright-cli cookie-set session_id abc123 --domain=example.com --httpOnly --secure
playwright-cli cookie-delete session_id
playwright-cli cookie-clear

# LocalStorage
playwright-cli localstorage-list
playwright-cli localstorage-get theme
playwright-cli localstorage-set theme dark
playwright-cli localstorage-delete theme
playwright-cli localstorage-clear

# SessionStorage
playwright-cli sessionstorage-list
playwright-cli sessionstorage-get step
playwright-cli sessionstorage-set step 3
playwright-cli sessionstorage-delete step
playwright-cli sessionstorage-clear
```

### ネットワーク

```bash
playwright-cli route "**/*.jpg" --status=404
playwright-cli route "https://api.example.com/**" --body='{"mock": true}'
playwright-cli route-list
playwright-cli unroute "**/*.jpg"
playwright-cli unroute
```

### DevTools

```bash
playwright-cli console
playwright-cli console warning
playwright-cli requests
playwright-cli request 5
playwright-cli run-code "async page => await page.context().grantPermissions(['geolocation'])"
playwright-cli run-code --filename=script.js
playwright-cli tracing-start
playwright-cli tracing-stop
playwright-cli video-start video.webm
playwright-cli video-chapter "Chapter Title" --description="Details" --duration=2000
playwright-cli video-stop

# 以降の各操作（click、type など）に、操作名を示し対象を強調する吹き出しを付ける
playwright-cli video-show-actions --duration=600 --position=top-right
playwright-cli video-hide-actions

# UI レビュー / デザインのフィードバック用にダッシュボードを起動する — ユーザーがページに注釈を付け、注釈付きのスクリーンショット、スナップショット、メモを受け取る
playwright-cli show --annotate

# 要素の ref またはセレクタから Playwright のロケータを生成する
playwright-cli generate-locator e5 --raw

# 要素に対して、必要に応じてカスタムスタイルで、消えないハイライトのオーバーレイを表示する
playwright-cli highlight e5
playwright-cli highlight e5 --style="outline: 3px dashed red"
# 単一要素のハイライトを隠す。対象を指定しない場合はページ上のすべてのハイライトを隠す
playwright-cli highlight e5 --hide
playwright-cli highlight --hide
```

## 生出力（Raw output）

グローバルオプション `--raw` は、出力からページステータス、生成コード、スナップショットのセクションを取り除き、結果の値だけを返します。コマンドの出力を別のツールにパイプで渡すのに使います。出力を生成しないコマンドは、何も返しません。

```bash
playwright-cli --raw eval "JSON.stringify(performance.timing)" | jq '.loadEventEnd - .navigationStart'
playwright-cli --raw eval "JSON.stringify([...document.querySelectorAll('a')].map(a => a.href))" > links.json
playwright-cli --raw snapshot > before.yml
playwright-cli click e5
playwright-cli --raw snapshot > after.yml
diff before.yml after.yml
TOKEN=$(playwright-cli --raw cookie-get session_id)
playwright-cli --raw localstorage-get theme
```

すべての応答を JSON でラップした構造化出力が必要な場合は、--json を渡します。
```bash
playwright-cli list --json
```

## open のパラメータ
```bash
# セッション作成時に特定のブラウザを使う
playwright-cli open --browser=chrome
playwright-cli open --browser=firefox
playwright-cli open --browser=webkit
playwright-cli open --browser=msedge

# 一般的なモバイルデバイスをエミュレートする（Chromium は Pixel 10、WebKit は iPhone 17）。
# モバイルレイアウトで問題ない場合はこちらを優先する。モバイルページは通常
# 軽量なので、スナップショットが小さく安価になる。
playwright-cli open --mobile
playwright-cli open --device="iPhone 15"

# 永続プロファイルを使う（既定ではプロファイルはメモリ上）
playwright-cli open --persistent
# カスタムディレクトリで永続プロファイルを使う
playwright-cli open --profile=/path/to/profile

# Playwright 拡張機能経由でブラウザに接続する
playwright-cli attach --extension=chrome

# 実行中の Chrome または Edge にチャンネル名で接続する
playwright-cli attach --cdp=chrome
playwright-cli attach --cdp=msedge

# CDP エンドポイント経由で実行中のブラウザに接続する
playwright-cli attach --cdp=http://localhost:9222

# 設定ファイルで開始する
playwright-cli open --config=my-config.json

# ブラウザを閉じる
playwright-cli close
# アタッチしたブラウザからデタッチする（外部ブラウザは実行したままにする）
playwright-cli -s=msedge detach
# 既定のセッションのユーザーデータを削除する
playwright-cli delete-data
```

## Windows での `&` を含む URL

Windows では、`cmd.exe` と PowerShell が `&` をコマンドの区切りとして扱うため、複数のクエリパラメータを含む URL は `playwright-cli` が実行される前に途中で切れてしまいます。`cmd.exe` では `&` を `^&` でエスケープし、PowerShell では `--%` を使ってください。

```batch
playwright-cli goto "https://example.com/?a=1^&b=2"
```

```powershell
playwright-cli --% goto "https://example.com/?a=1&b=2"
```

## スナップショット

各コマンドの後、playwright-cli は現在のブラウザ状態のスナップショットを提供します。

```bash
> playwright-cli goto https://example.com
### Page
- Page URL: https://example.com/
- Page Title: Example Domain
### Snapshot
.playwright-cli/page-<timestamp>.yml
```

`playwright-cli snapshot` コマンドを使って、必要なときにスナップショットを取得することもできます。以下のオプションは必要に応じて組み合わせられます。

```bash
# 既定 - タイムスタンプベースの名前でファイルに保存する
playwright-cli snapshot

# ファイルに保存する。スナップショットがワークフローの結果の一部である場合に使う
playwright-cli snapshot --filename=after-click.yaml

# ページ全体ではなく、特定の要素のスナップショットを取る
playwright-cli snapshot "#main"

# 効率のためにスナップショットの深さを制限し、そのあとで部分的なスナップショットを取る
playwright-cli snapshot --depth=4
playwright-cli snapshot e34

# 各要素のバウンディングボックスを [box=x,y,width,height] として含める
playwright-cli snapshot --boxes

# 大きなスナップショットを丸ごと取得する代わりに検索する — 各一致の前後 3 行の文脈とともに
# 一致するノードを返す（grep -C のように）
playwright-cli find "Add to cart"
playwright-cli find --regex "\\$[0-9]+\\.[0-9]{2}"
```

## 要素の指定

既定では、スナップショットの ref を使ってページ要素を操作します。

```bash
# ref 付きのスナップショットを取得する
playwright-cli snapshot

# ref を使って操作する
playwright-cli click e15
```

CSS セレクタや Playwright のロケータを使うこともできます。

```bash
# CSS セレクタ
playwright-cli click "#main > button.submit"

# ロールロケータ
playwright-cli click "getByRole('button', { name: 'Submit' })"

# テスト ID
playwright-cli click "getByTestId('submit-button')"
```

## ブラウザセッション

```bash
# 永続プロファイルで "mysession" という名前の新しいブラウザセッションを作成する
playwright-cli -s=mysession open example.com --persistent
# プロファイルディレクトリを手動で指定した同様の例（明示的に要求された場合に使う）
playwright-cli -s=mysession open example.com --profile=/path/to/profile
playwright-cli -s=mysession click e6
playwright-cli -s=mysession close  # 名前付きブラウザを停止する
playwright-cli -s=mysession delete-data  # 永続セッションのユーザーデータを削除する

playwright-cli list
# すべてのブラウザを閉じる
playwright-cli close-all
# すべてのブラウザプロセスを強制終了する
playwright-cli kill-all
```

## インストール

グローバルの `playwright-cli` コマンドが利用できない場合は、`npx playwright cli` 経由でローカル版を試します。

```bash
npx --no-install playwright --version
```

ローカル版が利用できる場合は、すべてのコマンドで `npx playwright cli` を使います。利用できない場合は、`playwright-cli` をグローバルコマンドとしてインストールします。

```bash
npm install -g @playwright/cli@latest
```

## 例: フォームの送信

```bash
playwright-cli open https://example.com/form
playwright-cli snapshot

playwright-cli fill e1 "user@example.com"
playwright-cli fill e2 "password123"
playwright-cli click e3
playwright-cli snapshot
playwright-cli close
```

## 例: 複数タブのワークフロー

```bash
playwright-cli open https://example.com
playwright-cli tab-new https://example.com/other
playwright-cli tab-list
playwright-cli tab-select 0
playwright-cli snapshot
playwright-cli close
```

## 例: DevTools を使ったデバッグ

```bash
playwright-cli open https://example.com
playwright-cli click e4
playwright-cli fill e7 "test"
playwright-cli console
playwright-cli requests
playwright-cli close
```

```bash
playwright-cli open https://example.com
playwright-cli tracing-start
playwright-cli click e4
playwright-cli fill e7 "test"
playwright-cli tracing-stop
playwright-cli close
```

## 例: 対話的なセッション

ユーザーに UI レビューやデザインのフィードバックを求めます。ユーザーが動作中のページ上にボックスを描いてコメントを入力すると、注釈付きのスクリーンショット、マークした領域のスナップショット、ユーザーのメモを受け取ります。ユーザーが「UI レビュー」「デザインのフィードバック」を求めたとき、または「ユーザーがどう思うか／何を望むか／何を意図しているかを尋ねる」ときは、いつでもこれを使ってください。

```bash
playwright-cli open https://example.com
playwright-cli show --annotate
```

## 個別のタスク

* **Playwright テストの実行とデバッグ** [references/playwright-tests.md](references/playwright-tests.md)
* **リクエストのモック** [references/request-mocking.md](references/request-mocking.md)
* **Playwright コードの実行** [references/running-code.md](references/running-code.md)
* **ブラウザセッションの管理** [references/session-management.md](references/session-management.md)
* **ストレージ状態（Cookie、localStorage）** [references/storage-state.md](references/storage-state.md)
* **テスト生成（plan / generate / heal）** [references/test-generation.md](references/test-generation.md)
* **トレース** [references/tracing.md](references/tracing.md)
* **動画の録画** [references/video-recording.md](references/video-recording.md)
* **要素属性の確認** [references/element-attributes.md](references/element-attributes.md)
