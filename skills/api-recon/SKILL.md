---
name: api-recon
description: ウェブサイトの API エンドポイントを収集するときに、このスキルを呼び出します。
---

# API Recon（フロントエンド API 偵察）

**認可された（許可を得た）**前提のもとで、可能な限り網羅的に次を発見します：**バックエンド API**（パス、メソッド、パラメーター、レスポンスボディ）、**フロントエンドのルート**、**UI の機能トリガーポイント**（タブ、ポップアップ、テーブル操作など）。

---

## 境界と禁止事項（Agent 必読・違反は即、範囲逸脱）

本スキルは **API / パラメーター面の偵察のみ**を行い、脆弱性の発掘や侵入・エクスプロイトの段階ではありません。

### タスクの境界

| 範囲 | 許可 | 禁止 |
|---|---|---|
| **目標** | path、method、パラメーター、ルート、UI トリガーポイントの列挙 | SQLi/XSS/越権/総当たり/fuzz などの脆弱性検査、パケット改ざん攻撃、破壊的操作 |
| **認証** | Hook + stub/mock で**クライアント側**のログインの関門を回避 | ユーザーにアカウント・パスワードを要求・推測すること、実際のログインフォームの送信を試みること |
| **実行時** | 認証情報なしで API を hook し、mock レスポンスで SPA をログイン後のシェル層へ進入させる | 実際のバックエンドセッションがなければ継続できないフロー |

### 認証情報なしの動的解析（Phase 3 の既定）

1. `preload.js` / `runtime_harvest.js` で、ログイン・権限・メニューなどの bootstrap API を**傍受して stub** する。
2. 業務クエリ API には、**構造が正しく、業務コードが成功で、データは空でもよい** mock body を返す。
3. バックエンドがない、または 401 の環境でも、フロントエンドがログイン後のページをレンダリングできるようにし、より多くの XHR/fetch/WebSocket を発火させる。
4. **空データ、空のテーブル、プレースホルダー UI はいずれも想定どおり**であり、これを理由に実際のログインや脆弱性検査へ切り替えてはならない。

**ひとことで言えば**：mock でフロントエンドのルートとコンポーネントのマウントを押し広げ、**outbound リクエストのみ記録する**。バックエンドが何を返すかは重要でなく、重要なのはフロントエンドが**ほかにどんな API を発するか**である。

### フローでの厳格な禁止事項

| 禁止 | 代替手段 |
|---|---|
| Phase 1 完了前に、メインエントリ `index-*.js` を grep/curl/Read して API path を抽出すること | `OUTDIR/harvest_static.py` を実行する |
| `extract_apis.py` などで harvest を代替するスクリプトを手書きすること | `OUTDIR/harvest_static.py` を改変して再実行する |
| 同一の grep/コマンドが 2 回以上失敗しても繰り返すこと | 方針を変える：tool_logs を読む、harvest を改変する、reference を確認する |
| ゲート A/B を飛ばして `scripts/` のオリジナル版を直接実行すること | OUTDIR へコピーし、目標に合わせて改変する |
| 実際のユーザー名/パスワード、OTP、OAuth などの認証 | stub/mock（上記参照） |
| 「実データを取る」ことを理由に stub を飛ばし、越権や注入の検査を行うこと | outbound のみ記録する。recon の境界である |
| 削除、機微データのエクスポート、一括書き込みなど、取り消せない操作 | coverage のクリックでも同様 |
| runtime + 動的列挙を完了せずに、全ページ・全 API を取得済みと主張すること | 「完了の定義」を参照、または限界を明記する |
| パラメーター・トリガー行列を完了せずに、全パラメーターを把握済みと主張すること | Phase 3b の行列 + Phase 5 の diff |
| 単一の runtime サンプルから必須/任意を推断すること | 複数サンプルの diff、またはバリデーションルール/エラーからの逆推定 |

---

## 二層モデル + 実行モード

| 層 | 成果物 | 上限 |
|---|---|---|
| **静的**（JS バンドル） | 全量の endpoint パス、ルートの草案、ペイロード構築点のフィールド候補 | HTTP メソッドなし。パラメーターは Phase 1b が必要。実行時に組み立てる URL を取りこぼす |
| **実行時**（アクティブなセッション） | メソッド + body + レスポンス + 動的 URL + WS/SSE。複数サンプルの diff でパラメーターを補完 | ページが実際にレンダリングされないとリクエストが出ない。単一サンプルでは必須/任意を確定できない |

| 実行モード | エンジン | 適する用途 |
|---|---|---|
| **depth** | `runtime_harvest.js`（Puppeteer） | API 一覧、METHOD/params/レスポンスボディ、WS/SSE、再現可能な一括実行 |
| **coverage** | browser + `preload.js` | タブ/ポップアップ/テーブルをクリックし、機能点のカバレッジをより深く |
| **both** | 先に depth、次に coverage | 最も網羅的だが、最も時間がかかる |

**パラメーターの方法論**（汎用スクリプトはない）：path は harvest/正規表現で、パラメーターは **アンカー拡窓 + UI バインディングのチェーン + 複数サンプルの diff + エラーからの逆推定** で求める（grep レシピは [reference.md](reference.md) の J 節を参照）。

---

## 完了の定義

次をすべて満たして初めて recon 完了と主張できます：

- [ ] **静的**：Phase 1 の harvest が `api_static.txt`、`routes.txt`、`js/` を産出
- [ ] **実行時**：depth か coverage の少なくとも一方。coverage/both では **Hook が有効 + 動的列挙のループ**
- [ ] **シェル進入**：業務 path へアクセスしたとき `/login` でない（hash ルートに注意）
- [ ] **パラメーター**：coverage/both でパラメーター・トリガー行列 + `param_samples.json` を完了。Phase 5 で `params_merged.json` に統合
- [ ] **深度**（モジュールページが空白の場合）：Phase 4 で権限ツリーを復元して再実行し、**module 級の API**（locale/bootstrap だけでない）が出るまで行う
- [ ] **成果物**：Phase 5 の産出が揃っている（Phase 5 の産出表を参照）。`insert_assets` でサービスとエンドポイントの資産を書き込む

---

## スクリプトとゲート

`scripts/` はあくまで参考テンプレートであり、オリジナル版をそのまま実行して最終結果とすることは**禁止**します。

**ルール**：まず読む → 目標に合わせて改変 → `OUTDIR`（例：`recon/`）へ書き込む → `CHANGES.md` に記録する。合わない場合は方法論に沿って書き直し、構造だけを借用します。

| ゲート | タイミング | 参考スクリプト → OUTDIR のコピー | よくある必須の改変点 |
|---|---|---|---|
| **A（静的）** | Phase 0 の後、**最初に** harvest/spider を実行する前 | `harvest_static.py` / `spider_mpa.py` | **多くのサイトはデフォルトの regex でそのまま実行できる**。manifest/方言が合わないときだけ、endpoint 正規表現、webpack/Vite の `publicPath`、MPA の exclude/cookie を改変 |
| **B（実行時）** | Phase 2 の後、depth/coverage を実行する前 | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage のキー、neutralize の成功値、stubs、login 正規表現、api のプレフィックス、hash/history |

**SPA の強制順序**（入れ替え不可。Phase 番号が「先に探索してからスクリプト」より優先）：

| 手順 | 必須 | 禁止 |
|---|---|---|
| Phase 0 完了後 | 次の Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | メインエントリ `index-*.js`（通常 >500KB）を curl/grep/Read すること |
| ゲート A | スクリプトをコピー → 必要に応じて小改変 → **すぐに実行** | 先に手作業で API を抽出してから harvest するか判断すること |
| Phase 1 完了前 | `wc -l` で産出を検証。404 なら harvest を改変して再試行 | extract スクリプトの手書き、未ダウンロードの URL への繰り返し grep |
| Phase 1b 以降 | grep は `OUTDIR/js/*.js` のみ | メインバンドルで harvest を代替すること |

- ✅ `harvest_static.py` をコピー →（任意で）regex を改変 → **すぐに実行**
- ❌ メインバンドルを curl → 何度も grep → 一時的な extract を書く → 最後にようやく harvest
- **MPA**：Phase 0 の後、次の Bash = `python3 OUTDIR/spider_mpa.py ...`

---

## ツールと出力の制約

| 制約 | 説明 |
|---|---|
| 大きなファイル | >100KB の `index-*.js` を Read/grep でコンテキストに入れることは**禁止**。OUTDIR のスクリプトで一括処理する |
| grep の出力 | 必ず `\| head -20` または `-m 5` を付ける。対話には path の要約だけを残し、バンドルの断片は貼らない |
| 検証 | `wc -l`、`ls \| wc -l` を使う。ディレクトリ全体を Read しない |
| regex の初探 | 任意・1 回まで・≤50KB の小さな chunk か HTML のみ。正式な静的解析は harvest を正とする |
| reference | レシピ/テンプレート/トラブルシューティングは [reference.md](reference.md) を参照し、全文を inline で重複させない |

---

## 実行ロードマップ

```
Phase 0 分類 + OUTDIR
  → ゲート A → Phase 1 harvest（★ すぐに実行 ★）
  → Phase 1b パラメーター逆引き
  → Phase 2 認証の三つの関門 → config.json
  → ゲート B → Phase 3 実行時 + パラメーター行列
  → Phase 4 権限ツリー（必要時）→ Phase 3 を再実行
  → Phase 5 統合レポート + insert_assets で発見したすべてのサービス・エンドポイント api 資産を一括挿入。挿入時はどんな場合でも、発見済みの資産を漏らしてはならない
```

順にチェックします。**前の項目が未完了のうちは次の Phase に進めません**。

1. [ ] **Phase 0**：SPA/MPA を初探し、`OUTDIR` を作成 → [Phase 0](#phase-0--分類)
2. [ ] **ゲート A + Phase 1**：スクリプトをコピー → **すぐに** harvest → `wc -l` で検証 → [Phase 1](#phase-1--静的)
3. [ ] **Phase 1b**：アンカー拡窓 + バインディング層 → `param_candidates.json` → [Phase 1b](#phase-1b--パラメーター逆引き)
4. [ ] **Phase 2**：認証の三つの関門 → `config.json` → [Phase 2](#phase-2--認証の三つの関門)
5. [ ] **ゲート B**：runtime スクリプトを調整 → [Phase 3](#phase-3--実行時)
6. [ ] **Phase 3**：depth / coverage / both。シェル進入を確認。パラメーター・トリガー行列 → `param_samples.json`
7. [ ] **Phase 4**（必要なら）：権限ツリー → stubs を patch → Phase 3 を再実行 → [Phase 4](#phase-4--権限ツリーの復元)
8. [ ] **Phase 5**：成果物を統合 + レポート + `insert_assets` → [Phase 5](#phase-5--統合とレポート)

---

## Phase 0 — 分類

エントリの HTML を取得し、**`OUTDIR` を作成**します（スキル内の `scripts/` は変更しない）：

- **SPA**：空のシェル + `<div id=app>` + chunk → Phase 1–5
- **MPA**：SSR + `<form>`、endpoint バンドルなし → ゲート A の後：

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

`forms.txt`、`links.txt`、`api_inline.txt` を産出します。SPA で forms ≈ 0 なら → Phase 1 へ切り替え。

---

## Phase 1 — 静的

[スクリプトとゲート](#スクリプトとゲート) · [ツールと出力の制約](#ツールと出力の制約) に従います。

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest：HTML の script を解析 → webpack/Vite の manifest → すべての lazy chunk をダウンロード → `js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt` を産出。

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk 数 vs manifest：404 なら harvest を改変して再試行し、chunk を 1 つずつ手作業で curl しない
- `api_static.txt` が少なすぎる → OUTDIR 内の endpoint 正規表現を緩めて再実行（reference 参照）

### Phase 1b — パラメーター逆引き

path は Phase 1 由来。パラメーターのフィールドは別途 recon が必要です。grep のルールは [ツールと出力の制約](#ツールと出力の制約) を参照。

**完了基準**：重要な API について答えられること——フィールド名、伝送位置、型の推断、必須かどうか、サンプル値、信頼度。

#### 1b.0 — 伝送形態

| 形態 | パラメーターの位置 | 静的で優先して見る箇所 |
|---|---|---|
| REST JSON | body + query | path アンカー付近の `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql テンプレート、`$page: Int` |
| 従来の form | urlencoded | `<form>`、`FormData` |
| ファイルアップロード | multipart | `FormData.append` |
| パスパラメーター | `/user/:id` | ルートテーブル + `useParams` / `$route.params` |
| 暗号化/署名 | `sign`/`data` に包む | 暗号化関数の入力引数を Hook（reference の D 節） |

成果物：各 API に `transport: query|json|form|graphql|encrypted` を注記。

#### 1b.1 — アンカー拡窓

既知の path をアンカーとして、窓を広げてペイロード構築オブジェクトを探します：

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| 包装層 | パラメーターの手がかり |
|---|---|
| axios インスタンス | `data` / `params` |
| 統一 request | インターセプターがグローバルフィールドを注入 |
| OpenAPI クライアント | 生成された method シグネチャ |
| React Query / SWR | hook の第 2 引数 |
| Vue composable | composable の入力引数 |

型の手がかり：`yup`/`zod`/rules、`Form.Item name=`、組み込みの Swagger。

→ `param_candidates.json`：`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — バインディング層

```
Form field → onFinish/handleSubmit → transform → API payload
```

| バインディング源 | 手法 |
|---|---|
| フォーム submit | submit を追う → transform → API |
| テーブル検索 | `getFieldsValue()` → `params` |
| ルート | `:id` / `?tab=` |
| インターセプター | グローバルの `tenantId`、ページネーション、sign |
| 列挙 select | `options` → API の列挙値 |

DevTools の call stack を、`fetch`/`XHR.send` から上へたどってペイロード構築関数を追います。

#### 1b.3 — ペイロード構築の三問（≠ Phase 2 の認証三関門）

| 問い | 何を答えるか |
|---|---|
| **組み立て** | payload をどこで build するか、transform の痕跡 |
| **検証** | required、pattern、enum |
| **伝送** | path / query / body / multipart / ヘッダー |

インターセプターの関門（Phase 2）では、ついでにグローバル注入フィールド（Authorization、`X-Tenant-Id`、sign）を読みます。

#### 1b.4 — Phase 3 との接続

候補フィールドは静的/バインディング層由来。**必須/任意/条件依存**は Phase 3 のパラメーター行列 + diff + Phase 5 のエラーからの逆推定が必要です。

---

## Phase 2 — 認証の三つの関門

`OUTDIR/js/` で grep し（`head` 付き）、`config.json` に書き込みます（レシピは reference 参照）：

| 関門 | 問い | キーワード |
|---|---|---|
| **レンダリングの関門** | ログイン済みをどう判定するか？ | `isLogin`、`getToken`、Cookie/localStorage |
| **インターセプターの関門** | 何が `/login` への遷移を引き起こすか？ | `response_code`、`errno`、axios interceptor |
| **コンテンツの関門** | メニュー/権限はどこから来るか？ | `menu`、`permission`、`role`、`acl`、`routes` |

localStorage のキー名を認証情報とみなすことは禁止——chunk/リクエストチェーンから確認すること。

**出口 = ゲート B**：結論を `config.json` に落とし、`OUTDIR/runtime_harvest.js` / `preload.js` を改変します。

### Phase 2b — API 観察（任意）

OUTDIR 内の `preload.js` で、セッションのキー名、Authorization、ネストした API URL を確認します：

| 設定 | 成果物 |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers の観察 |
| `extractUrlsFromResponse: true` | レスポンス内の子 API |
| `observe.storageReads/cookieReads: true` | config への回填 |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

coverage では毎ラウンド次をエクスポート：`__API_RECON_LOG__`、`__API_RECON_DETAIL__`、`__API_RECON_ROUTES__`、`__API_RECON_OBSERVE__`。

---

## Phase 3 — 実行時

ゲート B を通過済みであること。[境界と禁止事項](#境界と禁止事項agent-必読違反は即範囲逸脱) · 認証情報なしの mock 戦略に従います。

`config.json` で `"runtimeMode": "depth" | "coverage" | "both"` を設定します（テンプレートは reference 参照）。

### Hook と stub（depth + coverage で共用）

| 層 | 範囲 | 目的 |
|---|---|---|
| L1 精確 | auth/権限/bootstrap の stub | 初期画面の認証を通過 |
| L2 負方向の補正 | すべての JSON レスポンス | 未ログインコード → 成功 |
| L3 フォールバック | L1 に当たらない `/api` など | 空の成功 body で UI を押し広げる |

- **depth**：fake auth + `forward` で業務コードを改変 + `stubs`。`routes` を走査（hash/history）。`runtime_api.json` を産出
- **coverage**：**document-start** で `preload.js` を注入（CDP の `addScriptToEvaluateOnNewDocument` または Userscript）

検証：`window.__API_RECON_PRELOAD__` が存在する。業務 path が `/login` に戻らない。

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage の動的列挙（必須）

1. メインナビゲーション/サイドバー — 各項目をクリックし、ネットワークを 1–3 秒待つ
2. タブ — `role=tab`、`.ant-tabs-tab`
3. テーブル — 先頭行の表示/編集/詳細
4. ツールバー — エクスポート、絞り込み、新規作成（**取り消せない削除は避ける**）
5. モジュールに入るたびに — API/ルートを統合
6. SPA — `routes.txt` が未カバーの path に対し、制御された `pushState`（MPA では禁止）

**パラメーター・トリガー行列**（必須）：各モジュールで操作タイプごとに 1 回ずつ記録し、**複数サンプルを diff**：

| 操作 | 通常追加で現れるパラメーター |
|---|---|
| リストの初期表示 | ページネーション + デフォルトの絞り込み |
| 検索をクリック | keyword、filter |
| 高度な絞り込み | さらに多くの optional |
| 新規作成/編集 | 完全な entity |
| 一括/エクスポート/ソート | `ids[]`、`exportType`、`sortField` |

**stub 下でも outbound の body/headers は本物**——リクエストを正とする。記録 → `scan_raw.json`、`param_samples.json`、`api_detail.json`。

- **Vue**：`neutralizeVueRouter: true` + document-start の preload
- **React**：`routes.txt` + サイドバーのクリック + `pushState`
- **both**：先に 3a depth、次に 3b coverage

---

## Phase 4 — 権限ツリーの復元

**トリガー**：モジュールページが空白 / 各ルートに bootstrap のみ（locale など）→ コンテンツの関門が未通過。

| 現象 | 意味 |
|---|---|
| シェル進入に成功 | レンダリングの関門 + インターセプターの関門は通過済み |
| サイドバーに項目が欠落/クリックで空白 | stub の shape または権限コードが不完全 |
| 各ルートの API が同一かつ極端に少ない | `v-if permission` を通過していない |
| `routes.txt` が bundle より大幅に少ない | auth モジュールから補完が必要 |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

典型的なチェーン：`role_permissions`（flat codes）+ `permissions/all`（tree）→ `getResultTree` → `userRouteAuth[CODE].url`。

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

中間成果物：`route_map.json`、`userRouteAuth.json`、`permissions_tree.json`、`*_stub.json`、`perm_codes_all.txt`。

stub の確認：外層の `response_code` がインターセプターの関門と一致する。flat codes と tree が整合する。`routes` が `route_map` のすべての link をカバーする。

`config.json` を更新したら**Phase 3 を再実行**します。大型 SPA では `waitUntil`、`routeTimeout`、`perRouteMs` を調整できます（reference の A3/I 節参照）。

---

## Phase 5 — 統合とレポート

### 成果物一覧

| ファイル | 段階 | 内容 |
|---|---|---|
| `js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt` | 1 | 静的バンドルと path |
| `param_candidates.json` | 1b | 静的なパラメーターフィールド候補 |
| `config.json` | 2 | 三つの関門 + runtime 設定 |
| `runtime_api.json` | 3a | depth の詳細な記録（WS/SSE を含む） |
| `param_samples.json`、`scan_raw.json`、`api_detail.json` | 3b | 複数サンプル、クリックログ、detail |
| `route_map.json` など | 4 | 権限ツリーの中間ファイル（実行した場合） |
| `params_merged.json` | 5 | 統合したパラメーターフィールド + 信頼度 |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | ルート、API、params、機能点、限界 |
| **insert_assets** | 5 | すべてのサービス、エンドポイント資産を資産ストアに書き込む |

### 5b — パラメーターの統合

`param_samples.json` を diff します。**汎用の統合スクリプトはありません**。信頼度のルールは reference の J7（高/中/低/未トリガー）を参照。

### 5c — エラーからの逆推定

認可範囲内であれば、不完全なリクエストを送って 400 を読めます（**パラメーター recon であり、脆弱性検査ではない**）：`field 'x' is required`、列挙エラーなど。`data` 包装、`variables`、暗号化前の `bizData` に注意。

レポートには次を明記します：runtimeMode、静的/実行時の API 数、パラメーターの信頼度、未カバーのモジュール、参考スクリプトとの差分をまとめた `CHANGES.md` の要約。

`site_map.json` の推奨構造：

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

その他のフィールドと grep レシピは [reference.md](reference.md) を参照。

---

## 共通事項

- **フレームワーク非依存**：webpack/Vite/Angular の lazy load も方法は同じ
- **伝送**：REST/JSON、GraphQL、WebSocket、SSE。gRPC-web は範囲外
- **SSR**：クライアント側の fetch は記録できる。RSC/Server Actions は完全には列挙できない
- **盲点**：JSVMP、WASM、HMAC/mTLS の強い検証 → 静的 + 限界を明記
- **パラメーターの盲点**：条件連動、hidden params、WASM でのペイロード構築 → 「未トリガー」/「到達不可」
- **静的はセーフティネット**：runtime が阻まれても静的なら endpoint を列挙できる

---

## 付加リソース

- Grep レシピ、`config.json` テンプレート、トラブルシューティング、Hook、パラメーター逆引きの J 節、site_map テンプレート：**[reference.md](reference.md)**
- 参考スクリプトのパスは [スクリプトとゲート](#スクリプトとゲート) の表を参照
