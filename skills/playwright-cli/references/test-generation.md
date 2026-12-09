# テスト生成（plan → generate → heal）

`playwright-cli` を使って Playwright テストを作成・保守するための一連のワークフローです。`playwright-cli` のすべての操作は、対応する Playwright の TypeScript を出力し、その生成コードがすべてのテストの素材になります。以下の各節は、それぞれ独立して使えます。

- **生成の仕組み** — ほかのすべてが依存する中核の仕組み。操作が TypeScript になること、そしてアサーションの追加方法。
- **Plan** — アプリを調べ、何をテストするかを記述した spec ファイルを作成する。
- **Generate** — spec を Playwright のテストファイルに変換する。曖昧だったり古かったりする場合は spec を更新する。
- **Heal** — 失敗しているテストを診断し、コードを修正し、spec を実態と整合させる。

Plan / generate / heal はいずれも同じ仕組みに依存します。`npx playwright test --debug=cli` をバックグラウンドで実行し、`playwright-cli attach tw-XXXX` で一時停止したページを対話的に操作します。debug/attach の仕組みについては [playwright-tests.md](playwright-tests.md) を参照してください。

---

## 0. 生成の仕組み

`playwright-cli` で実行するすべての操作は、対応する Playwright の TypeScript コードを生成します。このコードは出力に現れ、そのままテストファイルにコピーできます。

```bash
# セッションを開始する
playwright-cli open https://example.com/login

# スナップショットを取得して要素を確認する
playwright-cli snapshot
# 出力例: e1 [textbox "Email"], e2 [textbox "Password"], e3 [button "Sign In"]

# フォームフィールドを埋める - コードは自動生成される
playwright-cli fill e1 "user@example.com"
# 実行された Playwright コード:
# await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');

playwright-cli fill e2 "password123"
# 実行された Playwright コード:
# await page.getByRole('textbox', { name: 'Password' }).fill('password123');

playwright-cli click e3
# 実行された Playwright コード:
# await page.getByRole('button', { name: 'Sign In' }).click();
```

### テストファイルの組み立て

生成されたコードを集めて、Playwright のテストにまとめます。

```typescript
import { test, expect } from '@playwright/test';

test('login flow', async ({ page }) => {
  // playwright-cli セッションで生成されたコード:
  await page.goto('https://example.com/login');
  await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');
  await page.getByRole('textbox', { name: 'Password' }).fill('password123');
  await page.getByRole('button', { name: 'Sign In' }).click();

  // アサーションを追加する
  await expect(page).toHaveURL(/.*dashboard/);
});
```

### 意味のあるロケータを使う

生成されるコードは、可能な場合はロール（役割）ベースのロケータを使います。こちらのほうが変更に強くなります。

```typescript
// 生成されたコード（良い例 - 意味に基づく）
await page.getByRole('button', { name: 'Submit' }).click();

// 避けるべき例（壊れやすい - CSS セレクタ）
await page.locator('#submit-btn').click();
```

### 記録の前に探索する

操作を記録する前に、スナップショットを取得してページ構造を把握します。

```bash
playwright-cli open https://example.com
playwright-cli snapshot
# 要素の構造を確認する
playwright-cli click e5
```

### アサーションは手動で追加する

生成コードは操作を捉えますが、アサーションは捉えません。推奨されるマッチャーのいずれかを使って、テストに期待値を追加してください。

- `toBeVisible()` — 要素が描画されて表示されている
- `toHaveText(text)` — 要素のテキスト内容が一致する
- `toHaveValue(value) / toBeEmpty()` — input/select の値が一致する
- `toBeChecked() / toBeUnchecked()` — チェックボックスの状態が一致する
- `toMatchAriaSnapshot(snapshot)` — ページ（またはロケータ）が部分的なアクセシビリティスナップショットに一致する

アサーション用のロケータ式を作るには `playwright-cli generate-locator <target>` を、期待値を取得するには snapshot/eval コマンドを使います。

テキスト内容をアサートするときは、生成されたロケータがその要素自身のテキストを含まないようにしてください。`getByTestId()` や `getByLabel()` は、通常テキストのアサートとうまく組み合わせられます。ロケータがテキストベースの場合は、`toBeVisible()` を優先してください。

一致させるスナップショットは、すべての情報を含む必要はありません。アサーションに必要な分だけを捉えてください。不安定な値には正規表現を使えます。

```bash
# アサーションで使う、要素 ref の安定したロケータを取得する
playwright-cli --raw generate-locator e5
# getByRole('button', { name: 'Submit' })

# toHaveText 用に期待されるテキスト内容を取得する
playwright-cli --raw eval "el => el.textContent" e5

# toHaveValue/toBeEmpty 用に期待される入力値を取得する
playwright-cli --raw eval "el => el.value" e5

# toMatchAriaSnapshot/toBeChecked 用に期待される aria スナップショットを取得する
#（ページ全体、または ref を使って特定の領域に絞る）
playwright-cli --raw snapshot
playwright-cli --raw snapshot e5
```

```typescript
// 生成された操作
await page.getByRole('button', { name: 'Submit' }).click();

// 上記の出力を使った手動のアサーション:
await expect(page.getByRole('alert', { name: 'Success' })).toBeVisible();
await expect(page.getByTestId('main-header')).toHaveText('Welcome, user');
await expect(page.getByRole('textbox', { name: 'Email' })).toHaveValue('user@example.com');
await expect(page.getByRole('checkbox', { name: 'Enable notifications' })).toBeChecked();

// ページ全体に対する toMatchAriaSnapshot。一致する領域を探す
await expect(page).toMatchAriaSnapshot(`
  - heading "Welcome, user"
  - link /\\d+ new messages?/
  - button "Sign out"
`);

// 特定の領域に絞った toMatchAriaSnapshot
await expect(page.getByRole('navigation')).toMatchAriaSnapshot(`
  - link "Home"
  - link /\\d+ new messages?/
  - link "Profile"
`);
```

---

## 1. 計画（Planning）

目標: テストするシナリオを列挙した spec ファイル（例: `specs/<feature>.plan.md`）を作成すること。spec は **必ず** ファイルに書き出してください。

### 1.1 前提条件: ワークスペース

何よりもまず、ワークスペースに Playwright がインストールされているか確認します。

```bash
# 以下のいずれかでワークスペースを確認できる:
test -f playwright.config.ts || test -f playwright.config.js
npx --no-install playwright --version
```

Playwright がインストールされていない場合は、セットアップし、既定値はユーザーに選んでもらいます。

```bash
npm init playwright@latest
```

### 1.2 前提条件: シードテスト

**シードテスト** とは、すべてのシナリオが開始する状態（アプリへのナビゲーション、必要なログイン、フィーチャーフラグなど）にページを到達させる、最小限のテストです。シナリオは、シードの *後* の新しい開始状態を前提とします。`--debug=cli` はこのテストの *内部* で一時停止するため、すべての計画・生成セッションはシードから始まります。

実用最小限のシード:

```ts
// tests/seed.spec.ts
import { test } from '@playwright/test';

test('seed', async ({ page }) => {
  await page.goto('https://example.com/');
});
```

推奨 — シナリオのテストで再利用できるよう、ナビゲーションをフィクスチャに押し込む:

```ts
// tests/fixtures.ts
import { test as baseTest } from '@playwright/test';
export { expect } from '@playwright/test';

export const test = baseTest.extend({
  page: async ({ page }, use) => {
    await page.goto('https://example.com/');
    await use(page);
  },
});
```

```ts
// tests/seed.spec.ts
import { test } from './fixtures';

test('seed', async ({ page }) => {
  // フィクスチャがすでにナビゲートする。この空の本体は、エージェントに開始地点を伝える。
});
```

シードが存在しない場合は、少なくともアプリへナビゲートするものを作成してください。

### 1.3 アプリの探索

シードを通してアプリをバックグラウンドで起動し、アタッチします。

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/seed.spec.ts --debug=cli
# "Debugging Instructions" とセッション名 tw-XXXX を待つ
playwright-cli attach tw-XXXX
```

再開してシードを実行し、アプリを調べます。

```bash
playwright-cli resume                   # 再開してシードテストを最後まで実行する
playwright-cli snapshot                 # 操作可能な要素の棚卸し
playwright-cli click e5                 # フローをたどる
playwright-cli eval "location.href"     # URL / 状態を読む
playwright-cli show --annotate          # ユーザーに何かを指し示してもらう
```

次を洗い出します。

- 操作対象の面（フォーム、ボタン、リスト、フィルター、モーダル）。
- 主要なユーザージャーニーのエンドツーエンド。
- エッジケース: 空の状態、検証エラー、非常に長い入力、境界値。
- 永続化: リロード、local/session ストレージ、URL フラグメント。
- ナビゲーション: どのコントロールが URL を変えるか、戻る／進むの挙動。

**重要**: playwright-cli でアプリの URL を直接開くだけにせず、必ずテスト経由で行い、そこで行われるカスタムのセットアップを取り込んでください。
**重要**: 探索が終わったら、バックグラウンドのテストを停止してください。

### 1.4 spec ファイルの作成

`specs/<feature>.plan.md` に保存します。次の構造を使ってください。

```markdown
# <Feature> Test Plan

## Application Overview

<One paragraph describing what the feature does and why it matters.>

## Test Scenarios

### 1. <Group Name>

**Seed:** `tests/seed.spec.ts`

#### 1.1. <kebab-case-scenario-name>

**File:** `tests/<group>/<kebab-case-scenario-name>.spec.ts`

**Steps:**
  1. <Concrete user step>
    - expect: <observable outcome>
    - expect: <another observable outcome>
  2. <Next step>
    - expect: <outcome>

#### 1.2. <next-scenario>
...

### 2. <Next Group>

**Seed:** `tests/seed.spec.ts`
...
```

ガイドライン:

- 各シナリオは独立しており、シードの新しい開始状態から始まります。シナリオを連鎖させないこと。
- シナリオ名は kebab-case で、テストファイル名と一致させます（`should-add-single-todo` → `should-add-single-todo.spec.ts`）。
- ハッピーパス、エッジケース、検証、異常系、永続化を網羅します。
- ステップはユーザー目線で書きます（「入力欄に 'Buy milk' と入力する」）。API 目線では書きません（「`fill` を呼ぶ」）。
- 観測可能な結果は `- expect:` の箇条書きに書きます。これらは生成時にそれぞれアサーションになります。

---

## 2. 生成（Generate）

目標: spec ファイルを受け取り、Playwright のテストファイルを作成すること。必要なら、ずれてしまった spec を更新します。

### 2.1 入力

- **spec ファイル**（例: `specs/basic-operations.plan.md`）。
- **対象**: 単一のシナリオ（例: `1.2`）、グループ全体（`1`）、またはすべて。
- **シードファイル**。シナリオが属するグループの `**Seed:**` 行から読み取ります。

### 2.2 1 つのシナリオを生成する

対象の各シナリオについて、順番に（決して並行では行わない — シナリオはシードセッションを共有するため）進めます。

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test <seed-file> --debug=cli   # バックグラウンド
playwright-cli attach tw-XXXX
# 再開する
```

playwright-cli でアプリの URL を直接開くだけに **せず**、必ずテスト経由で行い、そこで行われるカスタムのセットアップを取り込んでください。

シナリオの `Steps:` を 1 つずつ `playwright-cli` でたどり、spec を計画として、動作中のアプリを信頼できる情報源として扱います。ステップが曖昧だったり（「ボタンをクリックする」— どのボタン？）、もう存在しない要素を参照していたり、アプリの実際の挙動と矛盾していたりする場合は、状況に応じて判断してください。アプリの実態に合わせて spec を更新し、そのまま続けます。生成の途中で spec を編集するのは想定どおりの動きです。

すべての操作は、対応する Playwright の TypeScript を出力します（[生成の仕組み](#0-生成の仕組み) を参照）。

```bash
playwright-cli snapshot                         # ref を探す
playwright-cli fill e3 "John Doe"               # -> page.getByRole('textbox', {...}).fill(...)
playwright-cli press Enter
playwright-cli click e7
```

`- expect:` の箇条書きごとに、明示的なアサーションを追加します。詳しくは [生成の仕組み](#0-生成の仕組み) を参照してください。

生成されたコードを集め、spec で指定されたパスにテストファイルを書き出します。

```ts
// spec: specs/basic-operations.plan.md
// seed: tests/seed.spec.ts
import { test, expect } from './fixtures';   // フィクスチャファイルがなければ '@playwright/test'

test.describe('Signing in and out', () => {
  test('should sign in', async ({ page }) => {
    // 1. アプリケーションへナビゲートする
    //（シードフィクスチャが処理する）

    // 2. ユーザー名フィールドに 'John Doe' と入力する
    await page.getByRole('textbox', { name: 'username' }).fill('John Doe');

    // 3. パスワードを入力する
    await page.getByRole('textbox', { name: 'password' }).fill('TestPassword');

    // 4. Enter を押して送信する
    await page.getByRole('textbox', { name: 'password' }).press('Enter');

    await expect(page.getByRole('heading')).toContainText('Welcome, John Doe!');
  });
});
```

ルール:

- **1 ファイルにつき 1 テスト。** ファイルパス、describe 名、テスト名は（序数を除いて）spec からそのまま取ります。
- 番号付きの各ステップには、その操作の前に `// N. <step text>` のコメントを付けます。
- describe グループ名は spec からそのまま使います（`1.` の序数は付けない）。
- プロジェクトにフィクスチャがあれば `./fixtures` から、なければ `@playwright/test` からインポートします。
- **重要**: 次のシナリオに移る前に、CLI セッションを閉じ、バックグラウンドのテストを停止してください。

### 2.3 複数のシナリオを生成する

対象のシナリオを 1 つずつ 2.2 でループし、各シナリオの間でシードを再起動して、どのテストも新しいページから始まるようにします。生成されるセッション名が一意なため、これは並列化しても安全です。ただし、各テスト実行を必ず停止するようにしてください。

### 2.4 生成したテストを実行する

生成後、新しいテストを一度実行します。

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts
```

失敗したものはすべてセクション 3 へ進みます。

---

## 3. 修復（Heal）

目標: 失敗しているテストを修正すること。また、アプリの意図した挙動が変わった場合は spec を更新すること。

### 3.1 失敗しているテストを見つける

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test
```

失敗している `<file>:<line>` のエントリを記録し、1 つずつ処理します。並行して修正しようとしないこと — 共有状態と単一の CLI セッションのため、そのやり方は壊れやすくなります。

### 3.2 1 つの失敗をデバッグする

失敗している単一のテストをデバッグモードでバックグラウンド実行し、アタッチします。

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts:<line> --debug=cli
# "Debugging Instructions" と tw-XXXX のセッション名を待つ
playwright-cli attach tw-XXXX
```

テストは開始時に一時停止しています。失敗する操作またはアサーションの直前までステップを進めるか実行し、そこで診断します。

```bash
playwright-cli snapshot                # 要素が変わった／移動した／名前が変わった？
playwright-cli console                 # アプリ側のエラー？
playwright-cli requests                # 失敗したリクエスト？ ペイロードが違う？
playwright-cli show --annotate         # ユーザーにどこかを指し示してもらう
```

よくある原因: セレクタのずれ、新しいラッパー要素、ラベル/ARIA の名称変更、タイミング（トランジション、非同期読み込み）、アプリ側で更新されたアサーションのテキスト、実行間でのテストデータの漏れ出し。

修正した操作を `playwright-cli` でリハーサルします — 出力に現れる生成コードが、テストに貼り戻すものです。

### 3.3 修正を適用する

テストファイルを編集し、修正後の挙動に合わせてロケータ、アサーション、ステップの順序、または入力を更新します。バックグラウンドのデバッグ実行を停止します。単一のテストを再実行して、グリーンになることを確認します。

修正としてフックをスキップしたり sleep を追加したりしないこと。`networkidle` は使わないこと。

### 3.4 spec との整合を取る

テストファイルの `// spec:` ヘッダーが参照する spec を開き、そのテストに対応するシナリオを見つけます。

- **修正が純粋に技術的なもの**（ロケータのずれ、より良いアサーションの形）で、spec のユーザー目線の挙動がアプリと一致したまま → spec はそのままにします。
- **修正が、spec に記述されたユーザーに見えるステップ、入力、順序、期待される結果を変えた** → 実態に合わせて spec を更新します。シナリオ ID とファイルパスは変えず、step / expect の行だけを変えます。
- **アプリの変更が意図的か**（spec が古い）**、リグレッションか**（テストは正しく、アプリが誤っている）**が不明** → **作業を止めてユーザーに確認します**。次を提示してください。
  - シナリオ ID（例: `2.3`）、
  - もう一致しない spec の行、
  - 観測されたアプリの挙動（スナップショットの抜粋や具体的な結果を引用する）。

ユーザーの回答を得てから、spec を更新する（意図的な変更）か、バグを扱うテストとして記録／フラグ付けする（リグレッション）かのいずれかを行います。

### 3.5 反復と見切り

- 失敗は 1 つずつ修正し、各修正の後で再実行します。
- 十分に調査したうえで、テストは正しいがアプリが誤っていると確信でき、*かつ* ユーザーがバグであると確認した場合は、ユーザーの判断や課題へのリンクを指すコメントを添えて、そのテストに `test.fixme(...)` を付けます。黙ってスキップしないこと。

---

## 相互参照

| 目的 | 参照先 |
|---|---|
| `--debug=cli` / attach の仕組み | [playwright-tests.md](playwright-tests.md) |
| 探索・生成中のリクエストのモック | [request-mocking.md](request-mocking.md) |
| CLI のブラウザセッションの管理 | [session-management.md](session-management.md) |
