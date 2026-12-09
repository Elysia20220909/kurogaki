# Playwright テストの実行

Playwright テストを実行するには、`npx playwright test` コマンド、またはパッケージマネージャーのスクリプトを使います。対話的な HTML レポートが開くのを避けるには、環境変数 `PLAYWRIGHT_HTML_OPEN=never` を使います。

```bash
# すべてのテストを実行する
PLAYWRIGHT_HTML_OPEN=never npx playwright test

# カスタムの npm スクリプト経由ですべてのテストを実行する
PLAYWRIGHT_HTML_OPEN=never npm run special-test-command
```

# Playwright テストのデバッグ

失敗している Playwright テストをデバッグするには、`--debug=cli` オプションを付けて実行します。このコマンドはテストの開始時に一時停止し、デバッグ手順を表示します。

**重要**: コマンドはバックグラウンドで実行し、「Debugging Instructions」が表示されるまで出力を確認してください。作業が終わったら、必ずコマンドを停止してください。

セッション名を含む手順が表示されたら、`playwright-cli` でそのセッションにアタッチし、ページを調べます。

```bash
# テストを実行する
PLAYWRIGHT_HTML_OPEN=never npx playwright test --debug=cli
# ...
# ... "tw-abcdef" セッションのデバッグ手順 ...
# ...

# テストにアタッチする
playwright-cli attach tw-abcdef
```

調査と修正探しの間、テストはバックグラウンドで実行したままにします。
テストは開始時に一時停止しているので、問題が起きていそうな特定の箇所まで、ステップオーバーするか一時停止させてください。

`playwright-cli` で実行するすべての操作は、対応する Playwright の TypeScript コードを生成します。
このコードは出力に現れ、そのままテストにコピーできます。ほとんどの場合は特定のロケータや期待値を更新することになりますが、アプリ側のバグのこともあります。状況に応じて判断してください。

テストを修正したら、バックグラウンドのテスト実行を停止します。再実行して、テストが通ることを確認してください。
