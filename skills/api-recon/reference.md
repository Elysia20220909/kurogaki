# api-recon — リファレンス

Grep レシピ、`config.json` テンプレート、トラブルシューティング。すべての grep は `js/` ディレクトリに対して実行します。バンドルが 1 行のときは、先に `js-beautify` か `sed 's/}/}\n/g'` を使ってもよいですが、通常はコンテキスト窓付きの raw grep で十分です。

## スクリプトの説明

`scripts/` 内のすべてのファイルは**参考テンプレート**であり、実行前に必ず対象サイトに合わせて調整します。典型的な改変点：

| スクリプト | よく調整が必要な項目 |
|---|---|
| `harvest_static.py` | endpoint 正規表現、webpack/Vite の manifest 解析、マイクロフロントエンドの publicPath、リトライ/並行数 |
| `runtime_harvest.js` | neutralize のフィールド名と成功値、stub のマッチルールと body 構造、routes の取得元、WS の記録、`waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`、L1 stubs、`neutralize.fields`、`apiPattern`、L3 を有効にするか、`recordDetail`、`observe.*`、`neutralizeVueRouter` |
| `spider_mpa.py` | `--exclude` で破壊的リンク、cookie、depth/max、同一ドメインのフィルタリング |
| `extract_route_map.py` | `routeMap` / `routeLink` の正規表現、KEY の命名パターン |
| `build_perm_tree.py` | `userRouteAuth` の解析、`ROOTS`/`PREFIX_PARENT` の階層ヒューリスティック、stub の外層フィールド名 |
| `config.json` | 上記すべてのサイト固有パラメーターの統一的な入口 |

調整後のファイルはタスクの作業ディレクトリ（例：`recon/`）に置くことを推奨し、レポートには参考スクリプトからの具体的な変更点を明記します。

---

## A. 三つの関門の逆解析

### A1. レンダリングの関門 — 「ログイン済みをどう判定するか？」

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

チェーン `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))` を見つけ、**格納キー**、**コンテナ**（Cookie vs localStorage）、**エンコード**を特定します：

| エンコード | config での偽造方法 |
|---|---|
| 平文文字列 / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | 署名なし/`alg:none` の JWT、または bundle 内の鍵で署名 |
| 暗号化（SM2/AES/RSA） | ハードコードされた鍵を探す。レンダリングの関門はデコード可能な blob があれば forge できる。できなければ静的でフォールバック |

→ `cookies` / `localStorage` に書き込む。

### A2. インターセプターの関門 — 「何が `/login` への遷移を引き起こすか？」

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(未登录|请重新登录|登录已过期|unauthorized|登录失效|授权|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

特定する：**フィールド名**、**成功値**（通常 `0` または `200`）、**遷移を引き起こす失敗値**。junk session で検証：

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

→ `neutralize.fields` + `neutralize.success` に書き込む。

### A3. コンテンツの関門 — 「メニュー/権限はどこから来るか？」

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**二層のデータ**（企業向け管理画面でよくある構成）：

| API | 典型的な payload | 消費側 |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | ルートガード、ボタン単位の ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | サイドバーメニューのレンダリング |
| bundle 内の `userRouteAuth` | `{ CODE: { url, name? } }` | code → フロントエンドの path |
| bundle 内の `routeMap` | `{ KEY: { name, link } }` | エイリアス解決（webpack の `o.DASHBOARD`） |

消費側のコードを読んで確認する：`getResultTree(tree, permissions)` がどうフィルタリングするか、`v-if` / `hasAuth(code)` がどのフィールドをチェックするか。

**手作業の forge**（小規模サイト）：permissive な payload を構築 → `stubs`。

**完全な権限ツリーの復元**（大規模サイトで、サイドバー/サブモジュールがまだ空白）：**I 節**を参照。

---

## B. config.json テンプレート

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

フィールドの説明：
- `runtimeMode`：`depth`（Puppeteer）、`coverage`（browser MCP）、`both`
- `cookies[].value` のプレフィックス：`b64json:` → base64(JSON)、`json:` → そのままの JSON、プレフィックスなし → リテラル
- `forward: true` は実際のリクエストを転送しコードフィールドを書き換える。`false` は完全にオフラインで stub
- `mockTier`：coverage モードの preload で有効にする層。例：`L1+L2`、`L1+L2+L3`
- `routes` は `routes.txt` 由来。メニューを forge すると harness が自動的に `<a href>` を追加
- `captureResponses` / `recordWs` は depth モードでのみ有効
- `waitUntil`：大型 SPA では `domcontentloaded` を使い、`networkidle2` でのハングを避ける
- `routeTimeout`：単一ルートの `page.goto` のタイムアウト（ミリ秒）
- `proxy`：Puppeteer の `--proxy-server`。`HTTP_PROXY` / `HTTPS_PROXY` でも設定可

### B1. 二重 stub テンプレート（role_permissions + permissions/all）

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": 1,
          "children": [
            { "code": "MONITOR_ALERT", "position": 1, "children": [] }
          ]
        }
      ]
    }
  }
]
```

外層のフィールド名（`response_code` / `code` / `data`）は A2 のインターセプターの関門と一致させる。`permissions` は tree 内のすべての leaf code をカバーすること。

---

## C. coverage モード：preload の設定

`scripts/preload.js` 冒頭の `CONFIG` オブジェクトを編集するか、CDP で注入する前に差し替えます：

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* config.json の stubs と同じ */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

検証：`window.__API_RECON_PRELOAD__ === true` かつ pathname が安定していること。

記録結果をエクスポート：

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

---

## D. preload / runtime の Hook 機能

preload（coverage）と runtime_harvest（depth）に組み込まれた、ブラウザー Hook の機能とカバー範囲：

| Hook 機能 | API 発見における価値 | カバー状況 |
|---|---|---|
| Hook fetch / XHR.open | リクエストの URL/メソッドを記録 | ✅ `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | Authorization などのヘッダーを発見 | ✅ `observe.xhrHeaders` |
| Hook で localStorage/cookie の読み取り | セッションのキー名を確認 | ⚠️ 任意の `observe.storageReads/cookieReads` |
| Vue からルートを取得 | frontendRoutes を補完 | ✅ `__API_RECON_ROUTES__`（読み込み済みルート） |
| Vue のルートガード無効化 / ログイン遷移の阻止 | モジュールを押し広げて API を発火 | ✅ `neutralizeVueRouter` + ネイティブ遷移の無効化 |
| React からルートを取得 | ルートを補完 | ⚠️ 静的 + クリック。専用の Hook はなし |
| ページ遷移の阻止（ログイン path） | ページに留まって解析 | ⚠️ ログイン path のみ阻止し、業務ナビゲーションを妨げない |
| 暗号化ライブラリの Hook（CryptoJS/SM など） | 暗号化パラメーター → 平文の API body | ❌ 暗号化関数の入力引数を手作業で Hook する必要がある。結論は config に記載 |
| アンチデバッグの bypass | さもないと runtime が API を記録できない | ❌ 手作業で対処が必要。静的なら依然利用可 |

---

## E. Endpoint 抽出の正規表現（静的が少なすぎるとき）

`harvest_static.py` の `extract_endpoints` を緩めるか、手動で：

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

---

## F. トラブルシューティング

| 現象 | 原因 → 対処 |
|---|---|
| 静的 API が少ない | endpoint の方言が合わない → 正規表現を緩める（D 節） |
| chunk 数 ≪ manifest | CSS のみ、または未デプロイの chunk。404 はリトライ済み |
| runtime がまだログインページを表示する | レンダリングの関門の誤り → A1 を再確認：キー名、コンテナ、エンコード、domain |
| シェル進入したがモジュールが空白 | コンテンツの関門 → メニューを forge（A3）。`routes` の path が誤っている可能性 |
| 各ルートに bootstrap/locale のみ | 権限コードが不完全 → I 節の権限ツリー復元。`role_permissions` + `permissions/all` の二重 stub を確認 |
| サイドバーに項目はあるが子ページが空白 | tree に intermediate ノードが欠けている、または code が `userRouteAuth` と不整合 |
| すべての API がログインに遷移する | インターセプターの関門 → `neutralize` を確認。ネストしたフィールドは walk ロジックの拡張が必要 |
| WS フレームが 0 | ユーザー操作後に subscribe する。`perRouteMs` を長くする |
| レスポンスボディが空 | `forward: true` のときだけ実際のレスポンスが得られる |
| Chromium がない | chromium をインストールするか `config.chromium` / `CHROMIUM` を設定 |
| Mock が多くてもログインに戻る | Hook が遅すぎる、または `location.href` の setter がない → document-start + preload |
| リストが全部空 | L3 の空配列は正常。タブ/設定/詳細をクリックし続ける |
| Redux action を誤ってルートとみなす | get/set/change/clear/toggle/upload を含む内部 path を除外 |
| Vue がまだログインに遷移する | preload が document-start でない → 注入タイミングを変更。または `neutralizeVueRouter: false` のときはガードを手動で除去 |
| レスポンス内に URL があるが log に入らない | `extractUrlsFromResponse` を有効化。または `__API_RECON_DETAIL__` から手作業で抽出 |
| Authorization ヘッダー名が分からない | `observe.xhrHeaders` を有効化、または DevTools でリクエストヘッダーを確認 |
| runtime が極端に遅い / タイムアウト | `waitUntil: domcontentloaded` に変更。`routeTimeout` を下げる。`networkidle2` は使わない |
| プロキシ接続に失敗 | `proxy` / 環境変数を確認。Puppeteer と curl のプロキシポートを一致させる |

---

## G. hardened な対象

サーバー側が段階的にセッションを検証する（forge できない署名付き cookie、サーバー側でレンダリングされ stub できないメニュー）場合、runtime はシェルのところで止まります。想定される挙動：

- **静的で endpoint の列挙は十分できる** — モジュールの path はコード内にある
- 認可が許す場合は、**実際のセッション**で同じ harness を実行する：`forward: true`、neutralize 不要、実際の methods/params/responses を捕捉

---

## H. 一回のタスクのチェックリスト

1. 認可の範囲を確認
2. `scripts/harvest_static.py` を**読む** → 目標に合わせて調整 → 実行 → `api_static.txt`、`routes.txt` を精査
3. **Phase 1b**：path のアンカー拡窓 + バインディング層 → `param_candidates.json`（J 節）
4. A1/A2/A3 を逆解析 → サイト固有の `config.json` を書く
5. `runtime_harvest.js` / `preload.js` を**読んで調整してから**実行する
6. `runtimeMode=depth`：`npm install` → 調整後の harvest スクリプトを実行
7. `runtimeMode=coverage/both`：document-start で調整後の preload を注入 → browser MCP で動的列挙 + **パラメーター・トリガー行列**
8. モジュールがレンダリングされない → **I 節の権限ツリー復元** → stubs を patch → 再実行
9. パラメーターの複数サンプル diff + エラーからの逆推定 → `params_merged.json`
10. 統合 → `site_map.json` + `api_merged.txt`。カバレッジ、ギャップ、スクリプトの変更点を正直に明記

---

## I. 権限ツリーの復元（Phase 4 の深化）

単純な `menus: [{ path, show: true }]` の forge が効かず、サブモジュールがまだ mount されないときに使います。

### I1. auth モジュールの特定

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

記録する：**権限 API の path**、**レスポンスのフィールド名**、**消費する chunk のファイル名**。

### I2. routeMap の抽出

```bash
python3 scripts/extract_route_map.py recon/js recon/
# recon/route_map.json を産出
```

`[!] no routeMap pattern found` の場合：`extract_route_map.py` 内の正規表現を緩めるか、手作業で grep：

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

### I3. 権限ツリーの構築 + stub

```bash
python3 scripts/build_perm_tree.py recon/js recon/ --config recon/config.json
```

スクリプトのロジック：
1. `userRouteAuth={MONITOR:{url:...},...}` を解析（webpack エイリアス `He=o.DASHBOARD` を含む）
2. `route_map.json` で alias を解決 → 実際の path
3. code のプレフィックスから parent を推断（`MONITOR_ALERT` → `MONITOR`）
4. `permissions_tree.json`、`permissions_all_stub.json`、`role_permissions_stub.json` を出力
5. `--config` のときは `config.json` の `stubs` と拡張 `routes` を自動で書き込む

**目標に合わせて調整**（スクリプト冒頭）：
- `DEFAULT_ROOTS`：最上位モジュールの code のリスト
- `DEFAULT_PREFIX_PARENT`：`PREFIX_` → parent のマッピング
- `DEFAULT_EXTRA_PARENT`：プレフィックス関係にない orphan ノード

### I4. stub の整合性を検証

```bash
# permissions の数は userRouteAuth の項目数とほぼ一致するはず
wc -l recon/perm_codes_all.txt
# routes は route_map のすべての link をカバーするはず
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

### I5. runtime を再実行して比較

```bash
node recon/runtime_harvest.js recon/config.json
# forge 前後の runtime_api.json の件数を比較。/attack、/asset などでモジュール API が出るか確認
```

| forge 前 | forge 後（成功） |
|---|---|
| 各ルートで同じ 3–5 件の bootstrap | ルートごとに異なる module API を発火 |
| `/api/locale/language` のみ | `/api/web/...` のモジュール endpoint が出現 |
| `routes.txt` が 1 桁のルート | route_map 由来の `routes` が 80–110 以上 |

### I6. それでも失敗するとき

- **coverage モード**：サイドバー + タブをクリックする。権限の gating は操作後に初めてリクエストされることがある
- **stub のフィールド**：実際の API（curl + 実際の session）と stub の nesting を比較
- **追加のガード**：`hasPermission|checkRole|func.` などのボタン単位のチェックを grep し、`role_permissions.permissions` を拡張
- **静的フォールバック**：モジュールの API path は `api_static.txt` にある。runtime は METHOD/body を補うだけ。パラメーターは `param_candidates.json` + 記録済みサンプルを保持

---

## J. パラメーター逆引き（Phase 1b / 5b / 5c）

**方法論であり、汎用スクリプトではありません。** path を探すには正規表現を、パラメーターを探すにはアンカー拡窓 + UI バインディングのチェーン + 複数サンプルの diff + エラーからの逆推定を使います。

### J1. アンカー拡窓 — path からペイロード構築オブジェクトを探す

```bash
# Phase 1 で判明した path をアンカーにする
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

### J2. 包装層と伝送形態

```bash
# axios / 統一 request
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head

# GraphQL
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head

# FormData / multipart
grep -rhoaE 'FormData|\.append\(' js | head

# パスパラメーター
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

### J3. 検証の関門 — 必須 / 形式 / 列挙

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

### J4. バインディング層 — フォーム → API

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

runtime で補完：DevTools → Network → リクエスト → **イニシエーター**（call stack）を `fetch`/`send` から上へたどり、ペイロード構築関数を追う。

### J5. 暗号化パラメーター

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**暗号文からフィールドを推測しない** — 暗号化関数の**入力引数**を Hook し、暗号化前の plaintext payload を記録する。結論は `config.json` / `param_candidates.json` に記載。

### J6. パラメーター・トリガー行列（Phase 3 で必須）

各モジュールで操作ごとに 1 回ずつ記録し、リクエストの body/query を diff します：

| 操作 | 着目点 |
|---|---|
| リストの初期表示 | ページネーションのデフォルト値 |
| 検索 | keyword、filters |
| 高度な絞り込み | optional フィールド |
| 新規作成/編集 | 完全な entity |
| 一括/エクスポート | `ids[]`、`exportType` |
| ソート/ページ送り | `sortField`、`order` |

成果物 `param_samples.json`：`[{ "path", "method", "action": "search", "body", "query", "headers" }]`

### J7. 信頼度のルール

| 信頼度 | 条件 |
|---|---|
| **高** | 静的 callsite + runtime の 2 サンプル以上が一致 |
| **中** | 静的のみ、または runtime 1 回のみ |
| **低** | レスポンス/エラーからの逆推定で、再検証なし |
| **未トリガー** | 静的に判明したフィールドだが、UI/権限が到達していない |

### J8. シナリオ別クイック設定

| シナリオ | 順序 |
|---|---|
| REST のリストページ | J1 ペイロード構築オブジェクト → J6 で 4 回 diff → J3 rules |
| 新規作成/編集フォーム | J3 の Form name → J4 の submit チェーン → runtime で送信 + わざと空にして 400 を見る |
| GraphQL | J2 の variables 宣言 → runtime で各 operation の variables を記録 |
| 暗号化された body | J5 で入力引数を Hook → 暗号化前のフィールドがそのまま実際の params |

### J9. api-recon の段階との対応

| api-recon | パラメーター recon |
|---|---|
| Phase 1 静的 | J1 アンカー拡窓 |
| Phase 2 の A2 インターセプター | グローバル注入フィールド（tenantId、sign） |
| Phase 3 runtime | J6 トリガー行列 + `param_samples.json` |
| Phase 4 権限ツリー | モジュールごとにフォームが異なる → 権限が十分なときだけ全フィールドが発火 |
| Phase 5 統合 | `params_merged.json` + 信頼度。単一サンプルで必須を確定しない |

### J10. トラブルシューティング

| 現象 | 対処 |
|---|---|
| 静的にフィールド名はあるが runtime に一度も現れない | 「未トリガー」と注記。権限ツリーを補う / 高度な絞り込みをクリック / 連動 select の各 option |
| 同じ path で body の形が異なる | 正常 — `action` ごとに分けて記録し、schema を無理に統合しない |
| stub のレスポンスは偽物だが params を見たい | **outbound リクエスト**の body/headers を見る。stub のレスポンスから逆推定しない |
| 400 が nested field を報告 | 外層の包装 `data`/`bizData`/`variables` に注意 |
| GraphQL で operation 名しか見えない | `variables` の JSON を展開。静的に `$var: Type` を探す |

---
