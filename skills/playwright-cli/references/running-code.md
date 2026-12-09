# カスタム Playwright コードの実行

CLI コマンドでは扱えない高度なシナリオでは、`run-code` を使って任意の Playwright コードを実行します。

## 構文

```bash
playwright-cli run-code "async page => {
  // ここに Playwright コードを書く
  // ブラウザコンテキストの操作には page.context() を使う
}"
```

関数をファイルから読み込むこともできます。

```bash
playwright-cli run-code --filename=./my-script.js
```


コードは単一の関数式でなければならず、`(...)` で囲まれて評価されます。
import/export/require 構文はサポートされていません。

## 位置情報

```bash
# 位置情報の権限を付与し、位置を設定する
playwright-cli run-code "async page => {
  await page.context().grantPermissions(['geolocation']);
  await page.context().setGeolocation({ latitude: 37.7749, longitude: -122.4194 });
}"

# 位置をロンドンに設定する
playwright-cli run-code "async page => {
  await page.context().grantPermissions(['geolocation']);
  await page.context().setGeolocation({ latitude: 51.5074, longitude: -0.1278 });
}"

# 位置情報の上書きを解除する
playwright-cli run-code "async page => {
  await page.context().clearPermissions();
}"
```

## 権限

```bash
# 複数の権限を付与する
playwright-cli run-code "async page => {
  await page.context().grantPermissions([
    'geolocation',
    'notifications',
    'camera',
    'microphone'
  ]);
}"

# 特定のオリジンに対して権限を付与する
playwright-cli run-code "async page => {
  await page.context().grantPermissions(['clipboard-read'], {
    origin: 'https://example.com'
  });
}"
```

## メディアのエミュレーション

```bash
# ダークカラースキームをエミュレートする
playwright-cli run-code "async page => {
  await page.emulateMedia({ colorScheme: 'dark' });
}"

# ライトカラースキームをエミュレートする
playwright-cli run-code "async page => {
  await page.emulateMedia({ colorScheme: 'light' });
}"

# モーション軽減をエミュレートする
playwright-cli run-code "async page => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
}"

# 印刷メディアをエミュレートする
playwright-cli run-code "async page => {
  await page.emulateMedia({ media: 'print' });
}"
```

## 待機の方法

```bash
# ネットワークがアイドルになるまで待つ
playwright-cli run-code "async page => {
  await page.waitForLoadState('networkidle');
}"

# 特定の要素を待つ
playwright-cli run-code "async page => {
  await page.locator('.loading').waitFor({ state: 'hidden' });
}"

# 関数が true を返すまで待つ
playwright-cli run-code "async page => {
  await page.waitForFunction(() => window.appReady === true);
}"

# タイムアウト付きで待つ
playwright-cli run-code "async page => {
  await page.locator('.result').waitFor({ timeout: 10000 });
}"
```

## フレームと iframe

```bash
# iframe を操作する
playwright-cli run-code "async page => {
  const frame = page.locator('iframe#my-iframe').contentFrame();
  await frame.locator('button').click();
}"

# すべてのフレームを取得する
playwright-cli run-code "async page => {
  const frames = page.frames();
  return frames.map(f => f.url());
}"
```

## ファイルのダウンロード

```bash
# ファイルのダウンロードを処理する
playwright-cli run-code "async page => {
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Download' }).click();
  const download = await downloadPromise;
  await download.saveAs('./downloaded-file.pdf');
  return download.suggestedFilename();
}"
```

## クリップボード

```bash
# クリップボードを読み取る（権限が必要）
playwright-cli run-code "async page => {
  await page.context().grantPermissions(['clipboard-read']);
  return await page.evaluate(() => navigator.clipboard.readText());
}"

# クリップボードに書き込む
playwright-cli run-code "async page => {
  await page.evaluate(text => navigator.clipboard.writeText(text), 'Hello clipboard!');
}"
```

## ページ情報

```bash
# ページタイトルを取得する
playwright-cli run-code "async page => {
  return await page.title();
}"

# 現在の URL を取得する
playwright-cli run-code "async page => {
  return page.url();
}"

# ページの内容を取得する
playwright-cli run-code "async page => {
  return await page.content();
}"

# ビューポートのサイズを取得する
playwright-cli run-code "async page => {
  return page.viewportSize();
}"
```

## JavaScript の実行

```bash
# JavaScript を実行して結果を返す
playwright-cli run-code "async page => {
  return await page.evaluate(() => {
    return {
      userAgent: navigator.userAgent,
      language: navigator.language,
      cookiesEnabled: navigator.cookieEnabled
    };
  });
}"

# evaluate に引数を渡す
playwright-cli run-code "async page => {
  const multiplier = 5;
  return await page.evaluate(m => document.querySelectorAll('li').length * m, multiplier);
}"
```

## エラー処理

```bash
# run-code 内での try-catch
playwright-cli run-code "async page => {
  try {
    await page.getByRole('button', { name: 'Submit' }).click({ timeout: 1000 });
    return 'clicked';
  } catch (e) {
    return 'element not found';
  }
}"
```

## 複雑なワークフロー

```bash
# ログインして状態を保存する
playwright-cli run-code "async page => {
  await page.goto('https://example.com/login');
  await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');
  await page.getByRole('textbox', { name: 'Password' }).fill('secret');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForURL('**/dashboard');
  await page.context().storageState({ path: 'auth.json' });
  return 'Login successful';
}"

# 複数ページからデータを収集する
playwright-cli run-code "async page => {
  const results = [];
  for (let i = 1; i <= 3; i++) {
    await page.goto(\`https://example.com/page/\${i}\`);
    const items = await page.locator('.item').allTextContents();
    results.push(...items);
  }
  return results;
}"
```
