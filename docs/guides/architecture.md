# システムアーキテクチャ

> 日本語 · [English](architecture-en.md)
>
> Liminwall（土台となるプロジェクト）の仕組みの説明です。全体の紹介は、リポジトリの [README](../../README.md) にあります。

Liminwall は、**LLM マルチエージェントが駆動する、自律型の侵入システム**です。Go の単一バックエンド（Next.js のフロントエンドを内蔵）に PostgreSQL を使い、エージェントの機能は [`norma`](https://github.com/Autumn-27/norma) SDK が提供します。核心は、**二重グラフ構造**と、それを取り巻く2つの自律性の仕組み（worker 間の過程単位の情報交換、planner の複数ラウンドの共有 todolist）です。

## 全体の階層

```mermaid
flowchart TB
  subgraph FE["フロントエンド Next.js (go:embed でシングルバイナリに内蔵)"]
    UI["ダッシュボード · タスク · 資産 · カバレッジグラフ · トラフィック · ワークスペース · システム設定"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*　JWT 認証　SSE"]
    ENG["engine スケジューリングループ"]
    MGR["Manager　タスク/エンジン/store のライフサイクル"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals　目標の分解 + 範囲の抽出"]
    PL["planner　計画者 (意図の唯一の生成者)"]
    WK["worker　実行者 ×N"]
    MA["mainagent　人の介入"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["資産グラフ　assets / companies / task_scope"]
    EGRAPH["探索グラフ　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["サポートのサブシステム"]
    PROXY["トラフィック記録プロキシ　MITM + CA の記録"]
    GUARD["guard / intercept　ツール承認ゲート"]
    ENR["enrich　DNS / HTTP の非同期補強"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP の全過程を記録"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

- **フロントエンド**：Next.js の静的ビルドを `go:embed` で単一のバイナリに内蔵します。タスク・資産・探索チェーン・カバレッジグラフを可視化し、人が介入する対話を提供します。
- **server**：`net/http` のルーティングと JWT 認証、SSE を担当し、`Manager` がタスク・エンジン・DB store のライフサイクルを管理します。
- **engine**：タスクごとに `plannerLoop` を1つと、worker の goroutine を N 個動かし、意図の割り当てと、タイムアウト・一時停止・ドレインを処理します。
- **agent**：goals / planner / worker / mainagent に分かれ、`ToolSet` が二重グラフを LLM のツールとして公開します。
- **db**：二重グラフを PostgreSQL（pgx）に保存し、`go:embed` で組み込まれたスキーマが、起動のたびに冪等にテーブルを作ります。
- **サポート**：記録型の MITM プロキシ、承認ゲート、非同期の補強、MCP・スキル・メモリー・レポート。

## 二重グラフ構造：探索グラフ + 資産グラフ

システムは、「対象が何か」と「どこまでテストしたか」を、互いに独立しつつアンカーでつながる、2つのグラフに分けます。

- **資産グラフ（Asset Graph、グローバル共有）**：タスクをまたいで共有する、資産の真実の保管庫です。ノードは `root_domain / subdomain / ip / service / app / endpoint` で、会社に帰属します。ドメイン→サブドメイン→サービス→エンドポイントの親子関係と、重複排除のキーは、すべてプログラムが計算し、エージェントは元の情報だけを提出します。
- **探索グラフ（Exploration Graph、タスクごとに独立）**：ひとつのタスクの「思考と進行」の過程です。ノードは `goal（目標） / intent（意図） / fact（事実） / finding（脆弱性） / hint（ヒント）` で、`spawns / derived_from / yields / proves` のような辺で、系譜のチェーンを成します。
- **2つのグラフは、アンカーでつながります。**`exploration_anchors(node_id, asset_id)` が、意図・事実・脆弱性を、具体的な資産に固定します。おかげで、探索の方向から、それがどの資産を狙ったのかを、逆に、ある資産がこのタスクで、どんな意図でテストされ、どんな事実を出したのかを、双方向に照会できます。

```mermaid
flowchart LR
  subgraph EG["探索グラフ (タスクごとに独立 · 進行チェーン)"]
    direction TB
    G["goal 目標"]
    I1["intent 意図 A"]
    F1["fact 事実"]
    I2["intent 意図 B"]
    FD["finding 脆弱性"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["資産グラフ (グローバル共有 · 真実の保管庫)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> 役割分担：**planner** は、探索グラフの状況を読んで目標を判定し、まだカバーできていない新しい方向があるときだけ、**意図**を frontier に送ります。**worker** は、**意図をひとつ**受け持って、実際のツールで実行し、新しい資産・事実・脆弱性を、2つのグラフに書き込んだあと、停止します。資産グラフは共有の事実であり、探索グラフは、タスクごとの進行のチェーンです。

## エンジンと意図のライフサイクル（一回の探索の閉曲線）

エンジンは、**イベント駆動**の閉曲線です。グラフが変わると planner を起こし、planner が意図を送ると、worker がその意図を受け持って実行し、結果を書き込み、その書き込みが、また次のラウンドを引き起こします。この循環は、目標が証明されるまで（`prove_goal`）続きます。

```mermaid
sequenceDiagram
  autonumber
  participant EV as グラフ変更の debounce
  participant P as planner
  participant FR as frontier 意図キュー
  participant W as worker
  participant PX as 記録プロキシ
  participant DB as 二重グラフ + activity

  EV-->>P: 起こす
  P->>DB: 状況の読み取り(graph_overview の先取り + coverage/scope)
  P->>FR: 意図を 0..N 個割り当て(asset_ids を含む)
  Note over P,FR: ほとんどの起床は 0 個の割り当て(新しい方向がなければ終了)
  W->>FR: claimNext で意図をひとつ受け取る
  W->>DB: 意図の asset_ids の元の資産を、初期情報として取得
  W->>PX: 実際のツールの実行(Kali / Bash / HTTP)
  PX-->>W: 応答(全過程の記録 + CA の検証)
  W->>DB: fact / asset / finding + 段階ごとの activity を記録
  DB-->>EV: グラフ変更
  EV-->>P: 再び起こす(閉曲線)
```

## worker 間の過程単位の情報交換

深い探索では、価値のある観察（あるエラー、ある応答の断片、隠れたパラメーター）が、ひとつの worker の**実行の過程**から出てくるのに、正式な fact としては記録されない場合が多くあります。重複した作業を避け、後続の worker が、先行する観察の上に立てるように、worker は、**ほかの work の過程を検索する**能力を持ちます。

- `search_all_worker_traces(q)`：同じタスクの、ほかの work の実行過程を、キーワードで検索します（自分の意図の段階は自動で除外）。ヒットした項目には、`intent_id` が付きます。
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：どの work が動いたかをまず見て、特定の work の何段階かだけを、全内容で取得して、詳細をやり取りします。

こうして、探索グラフにまだ対応する fact がなくても、後続の worker が、他人の過程にある観察を再利用します。情報は、worker の間を「実行過程」の単位で流れますが、境界はそのままです（各 worker は、依然として、自分が受け持った意図をひとつだけ実行します）。

```mermaid
flowchart LR
  WA["worker A (意図 #12)"] -->|"段階ごとの activity"| ACT[("探索グラフ · activity 過程ライブラリ")]
  WB["worker B (意図 #34)"] -->|"段階ごとの activity"| ACT
  WC["worker C (意図 #56)"] ==>|"① search_all_worker_traces(q)"| ACT
  ACT ==>|"② A/B の段階がヒット (自分を除く)"| WC
  WC ==>|"③ get_worker_trace(intent_id, step_ids)"| ACT
  ACT ==>|"④ 過程の全内容を返す"| WC
```

## planner の複数ラウンドの共有 todolist → 安定した攻撃チェーン

実際の攻撃チェーンは、前後に依存する複数の段階の順序（例：注入点の発見 → 認証情報の取得 → 横展開 → 権限昇格）であることが多く、これを一度に並列で下ろすと、混線します。そのため planner は、**タスクごとに保存され、起床をまたいで共有される、計画の todo リスト（todolist）**を持ちます。

- planner はイベント駆動なので、グラフが変わるたびに起きますが、**起床のたびに新しいセッション**です。共有 todolist は、直列の攻撃チェーンを**一度だけ記録**しておき、その後の複数のラウンドにわたって、**依存関係の順に、一段階ずつ**意図を割り当てさせます（1ラウンドで、チェーン全体を前倒しして広げることはしません）。
- 毎ラウンド、「先行する段階が終わっていて、その段階が依存する fact がすでに存在する」次の段階にだけ、意図を割り当て、進行に応じてリストを更新します（fact で満たされた段階を、完了と表示）。

```mermaid
flowchart TB
  subgraph TODO["共有 todolist (タスクごとに保存 · 起床をまたいで常駐)"]
    direction LR
    T1["1 注入点の発見　[完了]"]
    T2["2 認証情報の取得　[進行中]"]
    T3["3 横展開　[先行待ち]"]
    T4["4 権限昇格　[先行待ち]"]
    T1 -. 先行を満たす .-> T2 -.-> T3 -.-> T4
  end
  R1["1 ラウンドの起床　意図① を割り当て"] --> T1
  R2["2 ラウンド (①が fact を出力)　意図② を割り当て"] --> T2
  R3["3 ラウンド (②が fact を出力)　意図③ を割り当て"] --> T3
```

これにより、攻撃チェーンは、「イベント駆動 + ステートレスなセッション」の環境でも、安定して進み、重複せず、順序が狂いません。これが、Liminwall が複数段階の攻撃チェーンを、自律で完走する核心です。
