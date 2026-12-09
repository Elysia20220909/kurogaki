# ストレージの管理

Cookie、localStorage、sessionStorage、およびブラウザのストレージ状態を管理します。

## ストレージ状態

Cookie とストレージを含むブラウザ状態全体を、保存・復元します。

### ストレージ状態を保存する

```bash
# 自動生成されるファイル名で保存する（storage-state-{timestamp}.json）
playwright-cli state-save

# 特定のファイル名で保存する
playwright-cli state-save my-auth-state.json
```

### ストレージ状態を復元する

```bash
# ファイルからストレージ状態を読み込む
playwright-cli state-load my-auth-state.json

# Cookie を適用するためにページを再読み込みする
playwright-cli open https://example.com
```

### ストレージ状態ファイルの形式

保存されるファイルには次が含まれます。

```json
{
  "cookies": [
    {
      "name": "session_id",
      "value": "abc123",
      "domain": "example.com",
      "path": "/",
      "expires": 1893456000,
      "httpOnly": true,
      "secure": true,
      "sameSite": "Lax"
    }
  ],
  "origins": [
    {
      "origin": "https://example.com",
      "localStorage": [
        { "name": "theme", "value": "dark" },
        { "name": "user_id", "value": "12345" }
      ]
    }
  ]
}
```

## Cookie

### すべての Cookie を一覧表示する

```bash
playwright-cli cookie-list
```

### ドメインで Cookie を絞り込む

```bash
playwright-cli cookie-list --domain=example.com
```

### パスで Cookie を絞り込む

```bash
playwright-cli cookie-list --path=/api
```

### 特定の Cookie を取得する

```bash
playwright-cli cookie-get session_id
```

### Cookie を設定する

```bash
# 基本的な Cookie
playwright-cli cookie-set session abc123

# オプション付きの Cookie
playwright-cli cookie-set session abc123 --domain=example.com --path=/ --httpOnly --secure --sameSite=Lax

# 有効期限付きの Cookie（Unix タイムスタンプ）
playwright-cli cookie-set remember_me token123 --expires=1893456000
```

### Cookie を削除する

```bash
playwright-cli cookie-delete session_id
```

### すべての Cookie をクリアする

```bash
playwright-cli cookie-clear
```

### 応用: 複数の Cookie やカスタムオプション

複数の Cookie を一度に追加するような複雑なシナリオでは、`run-code` を使います。

```bash
playwright-cli run-code "async page => {
  await page.context().addCookies([
    { name: 'session_id', value: 'sess_abc123', domain: 'example.com', path: '/', httpOnly: true },
    { name: 'preferences', value: JSON.stringify({ theme: 'dark' }), domain: 'example.com', path: '/' }
  ]);
}"
```

## Local Storage

### すべての localStorage の項目を一覧表示する

```bash
playwright-cli localstorage-list
```

### 単一の値を取得する

```bash
playwright-cli localstorage-get token
```

### 値を設定する

```bash
playwright-cli localstorage-set theme dark
```

### JSON 値を設定する

```bash
playwright-cli localstorage-set user_settings '{"theme":"dark","language":"en"}'
```

### 単一の項目を削除する

```bash
playwright-cli localstorage-delete token
```

### すべての localStorage をクリアする

```bash
playwright-cli localstorage-clear
```

### 応用: 複数の操作

複数の値を一度に設定するような複雑なシナリオでは、`run-code` を使います。

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    localStorage.setItem('token', 'jwt_abc123');
    localStorage.setItem('user_id', '12345');
    localStorage.setItem('expires_at', Date.now() + 3600000);
  });
}"
```

## Session Storage

### すべての sessionStorage の項目を一覧表示する

```bash
playwright-cli sessionstorage-list
```

### 単一の値を取得する

```bash
playwright-cli sessionstorage-get form_data
```

### 値を設定する

```bash
playwright-cli sessionstorage-set step 3
```

### 単一の項目を削除する

```bash
playwright-cli sessionstorage-delete step
```

### sessionStorage をクリアする

```bash
playwright-cli sessionstorage-clear
```

## IndexedDB

### データベースを一覧表示する

```bash
playwright-cli run-code "async page => {
  return await page.evaluate(async () => {
    const databases = await indexedDB.databases();
    return databases;
  });
}"
```

### データベースを削除する

```bash
playwright-cli run-code "async page => {
  await page.evaluate(() => {
    indexedDB.deleteDatabase('myDatabase');
  });
}"
```

## よくあるパターン

### 認証状態の再利用

```bash
# 手順 1: ログインして状態を保存する
playwright-cli open https://app.example.com/login
playwright-cli snapshot
playwright-cli fill e1 "user@example.com"
playwright-cli fill e2 "password123"
playwright-cli click e3

# 認証済みの状態を保存する
playwright-cli state-save auth.json

# 手順 2: 後で状態を復元してログインを省略する
playwright-cli state-load auth.json
playwright-cli open https://app.example.com/dashboard
# すでにログイン済み！
```

### 保存と復元の往復

```bash
# 認証状態を用意する
playwright-cli open https://example.com
playwright-cli eval "() => { document.cookie = 'session=abc123'; localStorage.setItem('user', 'john'); }"

# 状態をファイルに保存する
playwright-cli state-save my-session.json

# ... 後で、新しいセッションにて ...

# 状態を復元する
playwright-cli state-load my-session.json
playwright-cli open https://example.com
# Cookie と localStorage が復元される！
```

## セキュリティ上の注意

- 認証トークンを含むストレージ状態ファイルは、決してコミットしないこと
- `*.auth-state.json` を `.gitignore` に追加すること
- 自動化が完了したら状態ファイルを削除すること
- 機密データには環境変数を使うこと
- 既定ではセッションはメモリ上で動作し、機密を扱う操作にはこのほうが安全です
