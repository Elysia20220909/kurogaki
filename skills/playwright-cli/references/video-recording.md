# 動画の録画

ブラウザ自動化のセッションを動画として記録し、デバッグ、文書化、検証に使います。WebM（VP8/VP9 コーデック）を生成します。

## 基本的な録画

```bash
# まずブラウザを開く
playwright-cli open

# 録画を開始する
playwright-cli video-start demo.webm

# セクションの切り替わりにチャプターマーカーを追加する
playwright-cli video-chapter "Getting Started" --description="Opening the homepage" --duration=2000

# ナビゲーションして操作を実行する
playwright-cli goto https://example.com
playwright-cli snapshot
playwright-cli click e1

# 別のチャプターを追加する
playwright-cli video-chapter "Filling Form" --description="Entering test data" --duration=2000
playwright-cli fill e2 "test input"

# 停止して保存する
playwright-cli video-stop
```

## ベストプラクティス

### 1. わかりやすいファイル名を使う

```bash
# ファイル名に文脈を含める
playwright-cli video-start recordings/login-flow-2024-01-15.webm
playwright-cli video-start recordings/checkout-test-run-42.webm
```

### 2. ヒーロースクリプト全体を録画する

ユーザー向けの動画や作業の証拠として録画する場合は、コードスニペットを作成し、run-code で実行するのが最適です。
これにより、操作の間に適切な間を入れ、動画に注釈を付けられます。そのための新しい Playwright API があります。

1) CLI を使ってシナリオを実行し、すべてのロケータと操作を書き留めます。ハイライト用のバウンディングボックスを要求するために、それらのロケータが必要になります。
2) 動画用に意図したスクリプト（下記）を含むファイルを作成します。きれいなタイピングには delay 付きの pressSequentially を使い、適度な間を入れます。
3) playwright-cli run-code --filename your-script.js を使います。

**重要**: オーバーレイは `pointer-events: none` です — ページの操作を妨げません。固定オーバーレイを表示したまま、ページ上でクリック、入力、その他の操作を安全に続けられます。

```js
async page => {
  await page.screencast.start({ path: 'video.webm', size: { width: 1280, height: 800 } });
  await page.goto('https://demo.playwright.dev/todomvc');

  // チャプターカードを表示する — ページをぼかしてダイアログを表示する。
  // duration が経過するまでブロックし、その後自動で取り除かれる。
  // 単純な用途にはこれを使うが、await page.screencast.showOverlay() で
  // 自作の美しいオーバーレイを組み立てても構わない。
  await page.screencast.showChapter('Adding Todo Items', {
    description: 'We will add several items to the todo list.',
    duration: 2000,
  });

  // 操作を実行する
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Walk the dog', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1000);

  // 次のチャプターを表示する
  await page.screencast.showChapter('Verifying Results', {
    description: 'Checking the item appeared in the list.',
    duration: 2000,
  });

  // 操作中も表示され続ける固定の注釈を追加する。
  // オーバーレイは pointer-events: none なので、クリックを妨げない。
  const annotation = await page.screencast.showOverlay(`
    <div style="position: absolute; top: 8px; right: 8px;
      padding: 6px 12px; background: rgba(0,0,0,0.7);
      border-radius: 8px; font-size: 13px; color: white;">
      ✓ Item added successfully
    </div>
  `);

  // 注釈が表示されたまま、さらに操作を実行する
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Buy groceries', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1500);

  // 終わったら注釈を取り除く
  await annotation.dispose();

  // 関連するロケータをハイライトし、文脈に応じた注釈を付けることもできる。
  const bounds = await page.getByText('Walk the dog').boundingBox();
  await page.screencast.showOverlay(`
    <div style="position: absolute;
      top: ${bounds.y}px;
      left: ${bounds.x}px;
      width: ${bounds.width}px;
      height: ${bounds.height}px;
      border: 1px solid red;">
    </div>
    <div style="position: absolute;
      top: ${bounds.y + bounds.height + 5}px;
      left: ${bounds.x + bounds.width / 2}px;
      transform: translateX(-50%);
      padding: 6px;
      background: #808080;
      border-radius: 10px;
      font-size: 14px;
      color: white;">Check it out, it is right above this text
    </div>
  `, { duration: 2000 });

  await page.screencast.stop();
}
```

創造性を発揮してください。オーバーレイは強力です。

### オーバーレイ API の概要

| メソッド | ユースケース |
|--------|----------|
| `page.screencast.showChapter(title, { description?, duration?, styleSheet? })` | 背景をぼかした全画面のチャプターカード — セクションの切り替わりに最適 |
| `page.screencast.showOverlay(html, { duration? })` | カスタム HTML オーバーレイ — 吹き出し、ラベル、ハイライトに使う |
| `disposable.dispose()` | duration を付けずに追加した固定オーバーレイを取り除く |
| `page.screencast.hideOverlays()` / `page.screencast.showOverlays()` | すべてのオーバーレイを一時的に非表示／表示する |

## トレースと動画の比較

| 機能 | 動画 | トレース |
|---------|-------|---------|
| 出力 | WebM ファイル | トレースファイル（Trace Viewer で閲覧可能） |
| 表示内容 | 視覚的な録画 | DOM スナップショット、ネットワーク、コンソール、アクション |
| ユースケース | デモ、文書化 | デバッグ、分析 |
| サイズ | 大きめ | 小さめ |

## 制限事項

- 録画は自動化にわずかなオーバーヘッドを加えます
- 大きな録画はディスク容量を大きく消費することがあります
