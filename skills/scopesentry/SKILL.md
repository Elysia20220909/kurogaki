---
name: scopesentry-mcp
description: ScopeSentry MCP を通じて、セキュリティスキャンプラットフォーム（プロジェクト、タスク、テンプレート、資産、ノード）を管理します。ユーザーが ScopeSentry、MCP、API Key、スキャンタスク、資産照会に言及したときに使用します。
---

# ScopeSentry MCP 利用ガイド

**ScopeSentry インスタンスをデプロイ済み**のユーザー向けです。Cursor（またはその他の MCP クライアント）でプラットフォームに接続し、ローカルのソースコードは不要です。

## 1. 準備

### 1.1 サービスへの到達性を確認

- デフォルトの Web 画面：`http://<ホスト>`
- MCP エンドポイント：`http://<ホスト>/mcp`（前段にリバースプロキシやフロントエンドプロキシがある場合は、実際の `/mcp` アドレスに従う）

### 1.2 API Key の作成

1. ブラウザーで ScopeSentry の Web 画面にログイン
2. **API Key** 管理ページに入り鍵を作成（または管理者が提供する API 経由で作成）
3. 返ってきた `ssk_...` 文字列を保存（**一度しか表示されない**）

### 1.3 Cursor MCP の設定

Cursor → Settings → MCP → サーバーを追加：

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<あなたのホスト>:8082/mcp",
      "headers": {
        "X-API-Key": "<SCOPESENTRY_API_KEY>"
      }
    }
  }
}
```

次も使用可：`Authorization: Bearer ssk_あなたの鍵`

設定後、MCP を再起動するか Cursor を再読み込みし、ツール一覧に `list_projects`、`list_assets` などが出ることを確認します。

---

## 2. ツール一覧


| ツール                     | 用途                |
| ---------------------- | ----------------- |
| `list_projects`        | タグでグループ化したプロジェクトツリー（プロジェクト ID を含む） |
| `list_projects_data`   | ページング形式のプロジェクト一覧。名前で検索可     |
| `get_project`          | プロジェクト詳細              |
| `create_project`       | プロジェクトの新規作成              |
| `list_tasks`           | スキャンタスク一覧            |
| `get_task`             | タスク詳細              |
| `list_scan_templates`  | スキャンテンプレート一覧            |
| `get_scan_template`    | テンプレート詳細              |
| `list_plugin_modules`  | スキャンパイプラインのモジュール名          |
| `list_plugins`         | 利用可能なプラグイン（hash、デフォルトパラメーターを含む） |
| `create_scan_template` | スキャンテンプレートの作成            |
| `create_scan_task`     | スキャンタスクの作成            |
| `list_assets`          | 各種資産を照会（ページング一覧）       |
| `count_assets`         | 資産数をカウント（`/api/assets/common/total`） |
| `get_asset_detail`     | 資産または脆弱性の詳細           |
| `add_asset_tag`        | 資産にタグを追加           |
| `list_nodes`           | スキャンノード一覧            |


各ツールのパラメーターは MCP ツールの説明（schema）を正とします。`list_assets` / `count_assets` の search、filter 構文は同一なので、資産を照会する前に `list_assets` の description を読んでおくとよいでしょう。

「全部で何件か」を知りたいときは `count_assets` を使います（Web のページング総数 API に対応）。総数を数えるために `list_assets` を何度もページ送りする必要はありません。

---

## 3. よく使うワークフロー

### 3.1 プロジェクト単位で資産を照会

ユーザーまたは文脈に**すでにプロジェクトの条件がある**ときは、優先的に `filter.project` を付けて範囲を絞り、プロジェクトをまたぐデータが多すぎてレスポンスが遅くなるのを避けます。明確なプロジェクトがなければ、プロジェクトの絞り込みを強制しなくてよいです。

1. `list_projects` または `list_projects_data` で対象プロジェクトの **ObjectID**（`id` / `children[].value`）を取得
2. `list_assets` に `filter.project` を渡す（**必ず ID。プロジェクトの表示名は書けない**）

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<プロジェクトObjectID>"]
  }
}
```

### 3.2 スキャンタスクの作成

1. `list_nodes` でオンラインのノード名を取得
2. `list_scan_templates` または `create_scan_template` でテンプレートの **ObjectID** を取得
3. `create_scan_task`：`name`、`node` は必須。`template` にはテンプレート ID を入れる（テンプレート名は不可）

**ターゲットの取得元 `targetSource`（Web 側と同一）：**

| targetSource | 説明 | 必須パラメーター |
| --- | --- | --- |
| `general` | 直接ターゲットを入力 | `target` |
| `project` | プロジェクトからターゲットを読む | `project`（プロジェクト ObjectID の配列） |
| `asset` | Web の資産ライブラリから検索 | `search`。任意で `project`、`filter`、`targetNumber` |
| `RootDomain` | ルートドメインライブラリから検索 | `search`。任意で `project`、`filter`、`targetNumber` |
| `subdomain` | サブドメインライブラリから検索 | `search`。任意で `project`、`filter`、`targetNumber` |
| `UrlScan` | URL スキャン結果から検索 | `search`。任意で `project`、`filter`、`targetNumber` |
| `*Source`（`subdomainSource` など） | 資産ページの「選択/検索」から作成 | `targetTp=search` のときは `search`、`targetTp=select` のときは `targetIds` |

**例 — ルートドメインを直接スキャン：**

```json
{
  "name": "example-サブドメイン収集",
  "node": ["node-1"],
  "template": "<テンプレートObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<プロジェクトObjectID>"]
}
```

**例 — サブドメインライブラリから継続スキャン（直前のタスク名で絞り込み）：**

```json
{
  "name": "example-ポートと脆弱性",
  "node": ["node-1"],
  "template": "<後続モジュールのテンプレートObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-サブドメイン収集\"",
  "project": ["<プロジェクトObjectID>"]
}
```

### 3.3 ルートドメインの完全な情報収集（二段階を推奨）

入力が**ルートドメイン**で、**完全な情報収集**を行う場合は、一度に全パイプラインを走らせず、2 回に分けてスキャンすることを推奨します。

**理由：** 分散タスクは**単一のターゲット**単位で分配されます。ルートドメインをターゲットにすると、あるノードがそのルートドメインを割り当てられた後、そのノードで発見したサブドメインも引き続き同じノードで後続モジュールを実行するため、負荷の偏り、速度低下、エラーを招きやすくなります。

**ベストプラクティス：**

1. **第一段階 — サブドメイン収集のみ**
   - `targetSource`: `general`
   - `target`: すべてのルートドメイン（複数行）
   - テンプレート：`SubdomainScan`、`SubdomainSecurity` のみ有効化（サブドメインスキャン + サブドメインテイクオーバー）
   - `get_task` でタスクの完了を待つ

2. **第二段階 — 後続モジュール**
   - `targetSource`: `subdomain`
   - `search`: `task=="<第一段階のタスク名>"`（タスク名を完全一致）
   - 任意で `project` で範囲を絞る
   - テンプレート：ポートスキャン、資産マッピング、脆弱性スキャンなど（`SubdomainScan` は含めなくてよい）
   - サブドメインが独立したターゲットとして各ノードに分配され、並列効率が高い

Web 画面の「サブドメイン」資産ページでタスク名により絞り込んだ後、「サブドメインからタスクを作成」を使っても同じ効果が得られます。

```mermaid
flowchart LR
  A[ルートドメイン一覧] --> B[段階1: general + SubdomainScan]
  B --> C[サブドメインを登録]
  C --> D[段階2: subdomain + task==段階1のタスク名]
  D --> E[ポート/資産/脆弱性などのモジュール]
```

### 3.4 スキャンテンプレートの作成

1. `list_plugin_modules` → モジュール名の一覧
2. `list_plugins`（`module` で絞り込み可）→ 各プラグインの `hash` とデフォルトの `parameter`
3. `create_scan_template`：`modules` で「モジュール → プラグイン hash の配列」を指定

---

## 4. 資産照会（`list_assets` / `count_assets`）

`count_assets` は `list_assets` と同じ `asset_type`、`search`、`filter` を使い、`{ "total": N }` を返します。Web 側の `/api/assets/common/total` に対応します。

```json
{
  "asset_type": "subdomain",
  "search": "task==\"対象タスク名\"",
  "filter": {"project": ["<プロジェクトObjectID>"]}
}
```

**パフォーマンスの推奨（`list_assets` / `count_assets` 共通）：** プロジェクトの条件があるときは優先的に `filter.project` で範囲を絞ります。`search` では、索引済みのフィールドに対しできるだけ `==`（完全一致）または `^`（前方一致）を使い（[4.3](#43-search-検索式) 参照）、広範囲の `=`（あいまい検索）でレスポンスが遅くなるのを避けます。プロジェクトの文脈がないときは、プロジェクトの絞り込みを強制しません。

`filter.project` をサポートするタイプは [4.4](#44-filter-精密フィルター) の表を参照。

### 4.1 資産タイプ `asset_type`

`asset`、`RootDomain`、`subdomain`、`app`、`mp`、`UrlScan`、`SensitiveResult`、`DirScanResult`、`crawler`、`vulnerability`、`PageMonitoring`、`IPAsset`、`SubdomainTakerResult`

エイリアスの例：`web`→asset、`vuln`→vulnerability、`ip`→IPAsset、`url`→UrlScan

### 4.2 パラメーター説明


| パラメーター                       | 説明                                      |
| ------------------------ | --------------------------------------- |
| `pageIndex` / `pageSize` | ページング、デフォルト 1 / 20                            |
| `search`                 | 検索式（次節参照）                              |
| `filter`                 | 精密フィルターの JSON（次節参照）                          |
| `sort`                   | UrlScan、DirScanResult のみ `length` でのソートに対応 |
| `sid`                    | SensitiveResult のみ：機微ルール名                |


`search` と `filter` は**併用できます**。

### 4.3 search 検索式

独自の DSL（**SQL ではありません**）：


| 演算子  | 意味   | 索引 | 例                          |
| ---- | ---- | ---- | --------------------------- |
| `=`  | あいまい一致（regex） | 索引を使わない | `domain=example`            |
| `==` | 完全一致（全等） | **索引を使う** | `port==443`                 |
| `!=` | 除外   | — | `port!="80"`                |
| `&&` | 論理積（AND）    | — | `domain==example.com && port==443` |
| `||` | 論理和（OR）    | — | `title=admin || body=login` |


**索引と演算子：** `domain`、`ip`、`port`、`title` などのフィールドは索引済みですが、索引を使えるのは **`==` 完全一致** または **値が `^` で始まる前方一致**（`domain=^example.com` など）のときだけです。**`=` は regex のあいまい一致に変換され、索引を使えない**ため、データ量が多いと遅くなりやすいです。

**全タイプ共通の search フィールド：** `tag`、`task`（タスク名）、`rootDomain`

**`project` は `search` 内に書けません**（無効になるか、`&&` と組み合わせるとエラーになります）。プロジェクトで絞るには `filter.project` を使ってください。

**各タイプでよく使う search フィールド：**


| asset_type           | フィールド                                                                                  |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search の例：**

- `domain==www.example.com && port==443`（完全一致、索引を使う）
- `domain=^example.com`（前方一致、索引を使う）
- `ip==192.168.1.1`
- `task=="対象タスク名"`
- `level==high`（vulnerability）
- `statuscode==200`（DirScanResult）

あいまいな包含が必要なときに `=` を使います。例：`title=admin`（索引を使わないため、プロジェクトなどの条件と併せて範囲を絞るのがよい）。

### 4.4 filter 精密フィルター

JSON オブジェクト：同じ key に複数の値を入れると **OR**、異なる key どうしは **AND** です。

**プロジェクトの条件があるときは優先的に `project` を：** ユーザーまたは文脈でプロジェクトが明確で、かつ `asset_type` が `project` をサポートするなら、範囲を絞るために付けるべきです。プロジェクト情報がなければ強制しません。


| filter key   | 意味       | 値の説明                                                     |
| ------------ | -------- | -------------------------------------------------------- |
| `project`    | 所属プロジェクト     | **ObjectID**。`list_projects` / `list_projects_data` で取得 |
| `task`       | 取得元タスク     | **タスク名**。`list_tasks` の `name`                         |
| `port`       | ポート       | `"443"` など                                                |
| `service`    | サービス/プロトコル    | `"https"` など                                              |
| `app`        | アプリケーションのフィンガープリント     | `"Nginx"` など                                             |
| `icon`       | アイコンの hash  |                                                          |
| `statuscode` | HTTP ステータスコード | 主に asset で使用                                               |
| `status`     | 状態       | UrlScan/DirScan の HTTP コード。脆弱性/機微情報の処理状態                       |
| `level`      | 脆弱性のレベル     | critical / high / medium / low / info                    |
| `type`       | タイプ       | サブドメインのレコードタイプ A、CNAME など                                         |
| `color`      | 機微ルールの色   | SensitiveResult                                          |
| `sname`      | 機微ルール名    | SensitiveResult                                          |
| `tags`       | タグ       |                                                          |


**各タイプで使える filter key：**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter の例：**

```json
{"project": ["<プロジェクトObjectID>"], "port": ["443"]}
```

**組み合わせ照会の例：**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<プロジェクトObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**注意：**

- プロジェクトの条件があるときは優先的に `filter.project` を付ける（サポートする場合）。プロジェクトの文脈がなければ強制しなくてよい
- `filter.project` にプロジェクトの表示名を入れない
- 既知の値には `==`、前方一致には `^` を使う。大きなテーブルに対して `=` のあいまい一致を乱用しない
- UrlScan の HTTP ステータスは `filter.status`。DirScanResult は `search` で `statuscode==200` が使える
- SensitiveResult はルール名で：`search` では `sname=ルール名`、または `filter.sname`

### 4.5 ソート sort

**UrlScan**、**DirScanResult** のみ対応：

```json
{"length": "ascending"}
```

その他のタイプは `sort` を無視し、時刻でのデフォルトソートになります。

---

## 5. スキャンテンプレートのモジュール名

`TargetHandler`、`SubdomainScan`、`SubdomainSecurity`、`PortScanPreparation`、`PortScan`、`PortFingerprint`、`AssetMapping`、`AssetHandle`、`URLScan`、`WebCrawler`、`URLSecurity`、`DirScan`、`VulnerabilityScan`、`PassiveScan`

---

## 6. トラブルシューティング


| 現象        | 対処                                                 |
| --------- | -------------------------------------------------- |
| MCP にツールがない   | URL、API Key、ScopeSentry が稼働しているか確認                    |
| 401 / 403 | API Key を再作成または交換                                    |
| 資産が見つからない     | `filter.project` が ObjectID か確認。`search` に project を書かない |
| テンプレート/タスクの作成に失敗 | `template` はテンプレートの ObjectID でなければならない。`node` にはオンラインのノード名を入れる            |
| 照会が遅い/固まる   | プロジェクトがあれば `filter.project` を付ける。`search` は索引済みフィールドに `==` か `^` 前方一致を使い、`=` を減らす。`pageSize` を小さくする |


---
