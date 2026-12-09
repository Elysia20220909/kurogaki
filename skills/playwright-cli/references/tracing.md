# トレース

デバッグと分析のために、詳細な実行トレースを記録します。トレースには DOM スナップショット、スクリーンショット、ネットワーク活動、コンソールログが含まれます。

## 基本的な使い方

```bash
# トレース記録を開始する
playwright-cli tracing-start

# 操作を実行する
playwright-cli open https://example.com
playwright-cli click e1
playwright-cli fill e2 "test"

# トレース記録を停止する
playwright-cli tracing-stop
```

## トレースの出力ファイル

トレースを開始すると、Playwright はいくつかのファイルを含む `traces/` ディレクトリを作成します。

### `trace-{timestamp}.trace`

**アクションログ** - 次を含むメインのトレースファイルです。
- 実行されたすべての操作（クリック、入力、ナビゲーション）
- 各操作の前後の DOM スナップショット
- 各ステップのスクリーンショット
- タイミング情報
- コンソールメッセージ
- ソースの位置

### `trace-{timestamp}.network`

**ネットワークログ** - 完全なネットワーク活動です。
- すべての HTTP リクエストとレスポンス
- リクエストのヘッダーとボディ
- レスポンスのヘッダーとボディ
- タイミング（DNS、接続、TLS、TTFB、ダウンロード）
- リソースサイズ
- 失敗したリクエストとエラー

### `resources/`

**リソースディレクトリ** - キャッシュされたリソースです。
- 画像、フォント、スタイルシート、スクリプト
- 再生用のレスポンスボディ
- ページの状態を再構築するために必要なアセット

## トレースが記録する内容

| カテゴリ | 詳細 |
|----------|---------|
| **アクション** | クリック、入力、ホバー、キーボード入力、ナビゲーション |
| **DOM** | 各操作の前後の完全な DOM スナップショット |
| **スクリーンショット** | 各ステップでの視覚的な状態 |
| **ネットワーク** | すべてのリクエスト、レスポンス、ヘッダー、ボディ、タイミング |
| **コンソール** | すべての console.log、warn、error のメッセージ |
| **タイミング** | 各操作の正確なタイミング |

## ユースケース

### 失敗した操作のデバッグ

```bash
playwright-cli tracing-start
playwright-cli open https://app.example.com

# このクリックが失敗する — なぜ？
playwright-cli click e5

playwright-cli tracing-stop
# トレースを開き、クリックを試みたときの DOM 状態を確認する
```

### パフォーマンスの分析

```bash
playwright-cli tracing-start
playwright-cli open https://slow-site.com
playwright-cli tracing-stop

# ネットワークのウォーターフォールを見て、遅いリソースを特定する
```

### 証跡の記録

```bash
# 文書化のために、ユーザーフロー全体を記録する
playwright-cli tracing-start

playwright-cli open https://app.example.com/checkout
playwright-cli fill e1 "4111111111111111"
playwright-cli fill e2 "12/25"
playwright-cli fill e3 "123"
playwright-cli click e4

playwright-cli tracing-stop
# トレースは一連のイベントを正確に示す
```

## トレース・動画・スクリーンショットの比較

| 機能 | トレース | 動画 | スクリーンショット |
|---------|-------|-------|------------|
| **形式** | .trace ファイル | .webm 動画 | .png / .jpeg 画像 |
| **DOM の検査** | 可 | 不可 | 不可 |
| **ネットワークの詳細** | 可 | 不可 | 不可 |
| **ステップごとの再生** | 可 | 連続 | 単一フレーム |
| **ファイルサイズ** | 中 | 大 | 小 |
| **適した用途** | デバッグ | デモ | 手軽な記録 |

## ベストプラクティス

### 1. 問題が起きる前からトレースを開始する

```bash
# 失敗するステップだけでなく、フロー全体をトレースする
playwright-cli tracing-start
playwright-cli open https://example.com
# ... 問題に至るまでのすべてのステップ ...
playwright-cli tracing-stop
```

### 2. 古いトレースを片付ける

トレースはディスク容量を大きく消費することがあります。

```bash
# 7 日より古いトレースを削除する
find .playwright-cli/traces -mtime +7 -delete
```

## 制限事項

- トレースは自動化にオーバーヘッドを加えます
- 大きなトレースはディスク容量を大きく消費することがあります
- 動的コンテンツの一部は完全には再生できないことがあります
