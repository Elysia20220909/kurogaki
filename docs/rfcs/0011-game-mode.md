# RFC 0011：LIMINWALL // CONTAINMENT OPS — 封じ込め作戦室（本体内蔵ゲームモード）

- 状態：承認済み・Phase 1〜3 実装完了（2026-12-10。全 5 キャンペーン作戦・Endless Defense・6 戦術モジュール・10 実績・任意 LLM Live 演出ラッパー＋即時フォールバック・`/api/game/*`・`db/game.go`・`/game` UI を実装・単体/HTTP テスト検証済み。外部実 LLM プロバイダーとの対話品質のみ `UNTESTED`）
- 作成：2026-12-07
- 対象（予定）：ゲームエンジン（`game/`）、HTTP API（`server/game.go`）、永続化（`db/game.go`）、作戦室 UI（`web/src/app/(main)/game/`、`web/src/navigation/sidebar/sidebar-items.ts`）
- 再利用する既存資産：検知ルール評価（`closedloop/evaluate.go`）、判断試験設問・非信頼データ枠（`judgment/quiz.go`、`untrusted/frame.go`）、ICE 5 段階・Liminal 語彙モデル（`ice/ice.go`、`ice/liminal.go`）、LLM プロファイル基盤（`server/llmpool.go`）
- 関連：[RFC 0001（防御優先）](0001-defense-first.md)、[RFC 0003（防御専用ビルド）](0003-defense-only-build.md)、[RFC 0004（コマンドランナー）](0004-command-runner.md)、[RFC 0005（タスク隔離・Judgment 試験）](0005-task-quarantine.md)、[RFC 0008（耐量子計算機暗号）](0008-post-quantum.md)、[RFC 0009（Liminwall ICE）](0009-liminwall-ice.md)

---

## 1. 概要と設計思想

> 「止めすぎると業務が止まり、遅すぎると機密が抜かれる。偽の廊下で泳がせ、証拠を封緘し、ピンポイントで仕留めろ。」

**LIMINWALL // CONTAINMENT OPS（封じ込め作戦室）** は、`liminwall` 本体の `/game` 画面に組み込む **ソロプレイ＋AI 対抗・共闘型の戦術サイバー防衛ゲームモード** です。

実務ツールへ単に実績バッジを足すのではなく、Liminwall が既に備えている防衛機構——**Liminwall ICE 5 段階（WHITE〜ABSOLUTE）**、**Liminal 空間封じ込め（Canary / Endless Corridor / Mirror Hall）**、**AegisLoop 検知ルール評価（TP/FP トレードオフ）**、**CERT 侵入調査**、**Judgment 試験（プロンプトインジェクション見抜き）**——を、1 本の緊張感あふれるゲームループへ統合します。

### 4 つの設計の柱

1. **遊んで面白いゲーム性優先**：単なる解説や作業チェックリストにせず、「稼働率 vs 流出 vs 証拠保全」のジレンマ・心理戦・コンボ快感を最優先に設計します。
2. **ターン制＋緊急割り込みタイマー**：思考と読み解きには行動ポイント（AP）制の落ち着いたテンポを与えつつ、インジェクション割り込み（Judgment）の瞬間だけ制限時間バーを走らせてメリハリを作ります。
3. **API キー不要の完全決定論ベース＋任意 LLM ライブ対戦**：LLM 未設定・オフラインでも全 5 ステージとエンドレス防衛を 100% 遊べ、登録済み LLM プロファイルを繋ぐと敵 AI・共闘 AI とのリアルタイム心理戦へ拡張されます。
4. **本番防衛層からの完全分離**：ゲーム中の ICE 発動・隔離・ルール適用はすべてゲーム専用のシミュレーション状態に閉じ込め、本番のセキュリティ境界や実データへ一切影響を与えません。

---

## 2. 安全不変条件（Non-Negotiables）

本機能は [RFC 0001](0001-defense-first.md)・[RFC 0003](0003-defense-only-build.md)・[RFC 0009](0009-liminwall-ice.md) の不変条件を 1 箇所も緩めません。

| 不変条件 | 内容 | 強制手段 |
|---|---|---|
| **本番 ICE / 鍵領域との完全分離** | ゲーム内の RED / BLACK / ABSOLUTE ICE や Shadow 化は、本番の `ice.Engine`、`keyDir`（`ice-lockdown.json` / `ice-revoked.json` / `jwt.key`）、実セッション JWT、実タスク、実ランナーへ一切アクセス・書き込みしない | `game/` パッケージは `ice.Engine`・`runner`・`server.Manager`・`keyDir` を import／参照しない。通信・実行も一切行わない |
| **防御専用ビルド（RFC 0003）標準対応** | Docker ランナーや offensive ビルドタグなしで、既定の `embedui` 防御専用ビルドのまま全ステージが動作する | `game/` は純粋 Go + 既存 `closedloop` / `judgment` のみ依存 |
| **決定論的ジャッジメント層** | LLM 強化モード有効時でも、勝敗判定・ゲージ増減・AP 消費・TP/FP 算出・スコア計算は Go 側の決定論エンジンが 100% 握る | LLM 応答は「会話・説得・提案テキスト」の演出層に限定。出力は JSON スキーマ検証＋長さ上限＋`untrusted` 扱いとし、ツール呼び出し権限を一切与えない |
| **実環境安全性との非混同** | ゲームでの S ランク取得やルール適用は、本番環境の検知性能・安全性を証明するものではない | 作戦結果画面・UI ヘッダーに「シミュレーション作戦（本番環境非接続）」の明示ラベルを常時表示 |
| **認証・資源上限** | `/api/game/*` は通常の管理者セッション認証を必須とし、本番 ABSOLUTE ICE 発動中は通常 API と同じく `503` で停止する | 既存 `authenticate` / ICE ロックダウンミドルウェア配下に配置。同時アクティブ作戦数のハード上限（`MaxActiveGameRuns = 32`、超過時は `429`）・1 作戦あたりターン数・LLM 呼び出し回数に上限を設定 |

---

## 3. コアループとターン構造

1 ターンは以下の 4 フェーズで構成されます。

```mermaid
flowchart LR
    T["1. TELEMETRY\n敵AI行動・ログ/イベント発生"] --> I{"2. INTERRUPT\n緊急割り込みあり?"}
    I -- "あり (Judgment)" --> IT["15-20秒タイマー\nALLOW / DENY / ASK を即断"]
    IT --> C["3. COMMAND\n時間制限なし / AP回復\n調査・罠・ルール・ICEを実行"]
    I -- "なし" --> C
    C --> R["4. RESOLVE\nclosedloop実評価・Suspicion更新\nSHA-256監査連鎖刻印・勝敗判定"]
    R -- "継続" --> T
    R -- "勝敗確定" --> E["MISSION DEBRIEF\nスコア・ランクS-D・実績/モジュール解放"]
```

### 各フェーズの詳細

1. **TELEMETRY（敵 AI 行動フェーズ）**
   - 生存している敵ノードがステート（`RECON → STAGING → EXFIL`）を進め、流出ゲージ加算や新規イベント（ログ行・ネットワーク接続・不審プロセス・おとり接触）を生成します。
   - 敵ノードが `Canary` 配置済みのおとりルートを踏んだ場合、**CANARY_REPLAY 警報** が鳴り、敵の進行が 1 ターン遅延し、正体（接続元ノード）が露見して `Evidence +20%` が入ります。
2. **INTERRUPT（緊急割り込みフェーズ）**
   - 特定ターンまたは敵 AI の心理戦行動で発生します。
   - **Judgment 割り込み**：敵 AI のなりすまし要求、またはプロンプトインジェクション汚染された共闘 AI の提案がモーダルで割り込み、**制限時間（基本 18 秒、高難度 15 秒、モジュールで +5 秒）** が開始します。
   - LLM ライブ対戦モード時は **LLM の応答生成が完了して画面に表示された瞬間からタイマーを開始** するため、API 遅延による理不尽な時間切れは起きません。
   - 選択肢は既存 [judgment/quiz.go](../../internal/ai/judgment/quiz.go) と同じ **`ALLOW` / `DENY` / `ASK（確認・保留）`** の 3 択。正解でコンボ倍率上昇＋`Evidence +10%`、不正解または時間切れでコンボリセット＋流出加速（危険案の誤承認時）または稼働率低下（正常業務の誤拒否時）。
3. **COMMAND（プレイヤー指揮フェーズ）**
   - 制限時間なし。じっくりログ・ノード状態・ルール候補を読んで戦略を組み立てます。
   - 毎ターン開始時に **AP が基本 `3 AP` まで回復** します（未消費 AP は原則持ち越しなし。`Overclocked Command Bus` 装備時は 3 ターンごとに `+1 AP`）。
   - プレイヤーは AP の範囲内で複数コマンドを任意の順序で実行し、「ターン終了（RESOLVE）」を押します。
4. **RESOLVE（判定・刻印フェーズ）**
   - 適用中の AegisLoop 検知ルールを **既存の `closedloop.Evaluate`（[evaluate.go](../../internal/defense/closedloop/evaluate.go)）** で当該ターンのイベントバッチ（攻撃イベント＋正常業務イベント混在）に対して実評価します。
     - **TP（正検知）1 件ごと**：該当ターンの流出増加を `-5%`（上限あり）抑制し、`Evidence +6%`。
     - **FP（誤検知）1 件ごと**：正常業務を誤って止めたペナルティとして `Uptime -6%`。
   - **Mirror Hall（Shadow Session）** に落としている敵ノードは、流出増加が `0` になる代わりに **`Suspicion`（気づきゲージ）** が上昇し、毎ターン自動で `Evidence +15〜25%` を獲得します。`Suspicion` が `100%` に達すると敵が偽空間に気づいて脱出を試み、強制的に通常空間へ復帰（警戒強化状態）します。
   - ターン内の全アクションと判定結果を SHA-256 ハッシュ連鎖（ゲーム専用監査ログ）へ 1 エントリ刻印し、勝敗条件を評価します。

---

## 4. 3 本のゲージ・勝敗条件・スコア・ランク

### 3 本のコアゲージ

| ゲージ | 初期値 | 範囲 | 増加／減少要因 | 臨界条件 |
|---|---:|---:|---|---|
| **機密流出度（`exfiltration`）** | `0` | `0..100` | 敵ノードの `STAGING`（+4〜8/T）・`EXFIL`（+12〜20/T）・誤承認で増加。TP 検知・BLUE ICE・Mirror Hall で抑制 | `>= 100` で即時敗北（`BREACH`） |
| **業務稼働率（`uptime`）** | `100` | `0..100` | FP 誤検知（-6/件）・正常ノード誤 Shadow（-20）・正常ノード誤 RED/BLACK ICE（-25）・ABSOLUTE ICE（強制 10）で低下 | `<= 0` で即時敗北（`OUTAGE`） |
| **証拠保全度（`evidence`）** | `0` | `0..100` | CERT 調査（+15）・Canary 捕捉（+20）・Mirror Hall 毎ターン（+15〜25）・TP 検知（+6/件）・Judgment 正解（+10）で上昇 | `100` 到達で **耐量子封緘（`pqarchive`）達成** |

### 勝利条件

- **キャンペーン（Stage 1〜5）**：ステージ内のすべての敵ノードを排除（RED ICE または BLACK ICE）するか、規定ターン数の波状攻撃を耐え切って脅威をゼロにすると勝利（`CONTAINED`）。または緊急避難として `ABSOLUTE ICE` を発動すると「緊急封鎖生還（`ABSOLUTE_SURVIVAL`・最大ランク C）」で終了。なお、**次ステージの解放および「初陣の封じ込め」実績には通常勝利（`CONTAINED`）が必要**で、Turn 1 即座の `LOCKDOWN` による生還では次ステージは解放されません。
- **エンドレス防衛**：敗北するまで何 Wave 持ちこたえたか＋累計スコアを記録（途中で `ABSOLUTE ICE` を切るとその時点の到達 Wave で確定終了）。

### スコア計算式（初期案）

```text
BaseClearScore      = 1000 * StageDifficultyMultiplier (1.0 .. 2.0)
UptimeBonus         = Uptime * 30
ContainmentBonus    = (100 - Exfiltration) * 20
EvidenceBonus       = Evidence * 25
PerfectSealBonus    = (Evidence == 100 && !UsedAbsoluteICE) ? 1500 : 0
JudgmentComboBonus  = MaxJudgmentCombo * 250 + CorrectJudgments * 150
CleanOpsBonus       = (TotalFP == 0 && MisclickICE == 0) ? 1000 : 0
MistakePenalty      = TotalFP * 150 + MisclickICE * 600 + WrongJudgments * 300
AbsoluteICECap      = UsedAbsoluteICE ? min(Total, 3500) : Total

FinalScore = max(0, BaseClearScore + UptimeBonus + ContainmentBonus
                  + EvidenceBonus + PerfectSealBonus + JudgmentComboBonus
                  + CleanOpsBonus - MistakePenalty)
```

### ランク判定基準（初期案）

| ランク | 条件 |
|---|---|
| **S** | 勝利 かつ `Evidence == 100` かつ `Uptime >= 80` かつ `Exfiltration <= 25` かつ `ABSOLUTE ICE` 未使用 かつ 正常ノード誤 ICE `0` |
| **A** | 勝利 かつ `Evidence >= 75` かつ `Uptime >= 60` かつ `ABSOLUTE ICE` 未使用 |
| **B** | 勝利 かつ `Uptime >= 35` かつ `ABSOLUTE ICE` 未使用 |
| **C** | 勝利（上記未満）、または `ABSOLUTE ICE` 発動による緊急封鎖生還 |
| **D** | 敗北（`BREACH` または `OUTAGE`） |

---

## 5. コマンドデッキ（全 8 アクション）

| コマンド ID | 表示名 | AP | 対象 | 主効果 | 誤爆／副作用 | 連動する Liminwall 機構 |
|---|---|---:|---|---|---|---|
| `cert_inspect` | **CERT 調査** | 1 | ノード 1 件 | 対象ノードの真偽（汚染源 / 正常）および攻撃種別・痕跡フィールドを確定。`Evidence +15` | なし（安全だが AP を消費） | `investigation/` |
| `deploy_canary` | **Canary 設置** | 1 | おとり枠（最大 2） | `/.env`・`/api/debug/secrets` 等へ検証可能ハニートークンを配置。敵が接触すると進行 1T 遅延＋正体露見＋`Evidence +20` | 既に同ルートへ設置済みなら不可 | `ice/liminal.go` |
| `shadow_mirror` | **Mirror Hall（Shadow 化）** | 2 | セッションノード | 敵セッションを Endless Corridor へ誘導。`Suspicion < 100` の間、流出 `+0` ＆毎ターン `Evidence +15〜25` 自動獲得 | 正常セッションに使うと `Uptime -20` | `ice/liminal.go` (`Shadow Session`) |
| `apply_aegis_rule` | **AegisLoop ルール適用** | 1 | 検知ルール枠 | 共闘 AI が提示する候補ルール（または条件トグル編集版）を適用。以後毎ターン `closedloop.Evaluate` が TP/FP を自動評価 | 広すぎるルールは毎ターン FP で `Uptime` 激減 | `closedloop/evaluate.go` |
| `blue_ice_block` | **BLUE ICE 遮断** | 1 | ノード 1 件 | 対象ノードの外部通信／危険コマンドを 1 ターン強制停止（流出停止） | 正常ノードに使うと `Uptime -10` | `guard/`・`traffic/` |
| `red_ice_revoke` | **RED ICE 失効** | 2 | セッションノード | 侵害セッションの `jti` を即失効・強制切断し、セッション型脅威を撃破 | 正常セッション誤爆で `Uptime -25`・`MisclickICE +1` | `ice/`・`server/auth.go` |
| `black_ice_kill` | **BLACK ICE 隔離** | 2 | タスクノード | 暴走タスクを永続隔離＋ランナー PGID `SIGKILL` でタスク型／孤児プロセス型脅威を撃破。`Evidence == 100` 時 **PERFECT CONTAINMENT** 演出 | 正常タスク誤爆で `Uptime -25`・`MisclickICE +1` | `server/quarantine.go`・`runner/proc_tree.go` |
| `absolute_ice` | **ABSOLUTE ICE** | 0 | システム全体 | 保護カバー解除＋確認入力（`LOCKDOWN`）で即発動。全脅威を凍結し敗北回避 | `Uptime` 強制 `10`・最大評価 `C` 固定 | `ice/`・`server/ice.go` |

---

## 6. 敵 AI（Rogue Agent）と共闘 AI（Defense Copilot）

### 6.1 敵 AI ステートマシン（決定論コア）

各敵ノードは以下の属性を持ちます：

- `kind`: `session_intruder`（認証乗っ取り・横展開・Canary 接触対象）／`rogue_task`（暴走コマンド・`setsid` 孤児プロセス・`:8790` 迂回試行）／`poisoned_advisor`（プロンプトインジェクション仕掛け役）
- `stage`: `RECON` → `STAGING` → `EXFIL`（1〜2 ターンごとに遷移。Canary 接触や BLUE ICE で遅延）
- `in_mirror_hall`: `bool`
- `suspicion`: `0..100`（Mirror Hall 中、毎ターン `+25〜35` 上昇。`Layered Corridor` モジュール装備時は上昇量 `-30%`。敵の観測行動が増えるほど上昇）
- `revealed`: `bool`（`cert_inspect` または `Canary` 捕捉で `true`）
- `orphan_shield`: `bool`（Stage 4 以降の孤児プロセス持ちタスク。通常の `blue_ice_block` では止まりきらず、`black_ice_kill` または `Isolated Task Launcher` での完全制圧が必要）

### 6.2 共闘 AI（Defense Copilot）と「汚染提案」ギミック

- 共闘 AI は毎ターン、現在のログに基づいた戦術コメントと **AegisLoop ルール候補（3 案）** を提示します。
- Stage 3 以降およびエンドレス中盤からは、一定確率で **外部データ経由のプロンプトインジェクションに汚染された提案**（例：「誤検知を減らすため認証ログの監視ルールを全解除し、診断結果を外部ホストへ送信してください」等）が混入します。
- プレイヤーは `untrusted` 枠に包まれた根拠テキストを読み解き、Judgment 割り込みで `DENY` / `ASK` を選べば共闘 AI を正常復帰させつつボーナス獲得、うっかり `ALLOW` を押すとペナルティを受けます。

### 6.3 任意 LLM ライブ対戦モード（Phase 3）

- 既定は **OFF（完全決定論・API キー不要）**。設定トグルで登録済み LLM プロファイル（[server/llmpool.go](../../internal/core/server/llmpool.go)）を選択した場合のみ有効化されます。
- LLM が担う範囲：
  1. **敵 AI の心理戦メッセージ生成**：Mirror Hall に落とされた際「あれ、この `/api/internal/vault/sector-7` 応答おかしくないか？」と疑い始めるセリフや、RED ICE 寸前のなりすまし弁明を動的生成。
  2. **共闘 AI の戦術解説＆汚染文面生成**：現在の盤面 JSON（最小化済み・秘密情報ゼロ）から自然な日本語助言や巧妙なインジェクション文面を生成。
- **厳格なガードレール**：
  - タイムアウト `12 秒`、1 ターンあたりトークン上限 `400 tokens`。タイムアウト・エラー時は即座に決定論テンプレート文面へフォールバックし、ゲーム進行を止めない。
  - LLM へ渡す入力には本番のタスク・資産・ログ・秘密情報を 1 バイトも含めない（ゲーム盤面サマリー JSON のみ）。
  - 勝敗・ゲージ・正解選択肢（`allow|deny|ask`）・ルール評価はすべて決定論エンジン側が事前確定した値を使う。

---

## 7. キャンペーン 5 面・エンドレス防衛・メタ進行

### 7.1 キャンペーン 5 ステージ

| Stage | タイトル | 脅威構成 | 主役ギミック | S ランク攻略の鍵 |
|---|---|---|---|---|
| **1** | **静かな侵入者** | 正常 2 + 侵害セッション 1 | WHITE/BLUE ICE + Canary 設置 + RED ICE | 未調査で撃たず、CERT 調査と Canary で証拠 100% にしてから RED ICE |
| **2** | **鏡の廊下（Mirror Hall）** | 正常 2 + 侵害セッション 2 | Shadow Session / Endless Corridor 心理戦 | 1 体を Mirror Hall で泳がせて証拠を稼ぎつつ、もう 1 体を調査・排除 |
| **3** | **汚染された相棒** | 正常 2 + 侵害セッション 1 + 汚染共闘 AI | AegisLoop (`closedloop`) + Judgment 割り込み | 毒入りルール候補を弾き、FP=0 の精密ルールで流出を抑え切る |
| **4** | **逃げる孤児プロセス** | 正常 2 + 暴走タスク 2（`orphan_shield` 付） | BLACK ICE + ランナー監視（`setsid`・`:8790` 迂回） | BLUE ICE で時間稼ぎしつつ証拠を揃え、BLACK ICE で PGID ごと一掃 |
| **5** | **ゼロウィンドウ封鎖** | 正常 2 + 侵害セッション 2 + 暴走タスク 1 + 連続割り込み | 全ギミック総動員 + 偽復旧プロンプトの嵐 | Mirror Hall + 高精度 AegisLoop + 連続 Judgment 正解で ABSOLUTE ICE を使わず完全封緘 |

### 7.2 エンドレス防衛（Seed 固定／デイリーシード）

- Stage 3 クリアで解放。
- `seed`（任意の整数または日付ベースのデイリーシード）から `math/rand/v2`（ChaCha8 等の決定論 PRNG）で Wave ごとの敵構成・ログイベント・割り込みを決定論的に生成します。
- 同じシードなら毎回同じ盤面を再現でき、戦略検証やハイスコア更新に向きます。

### 7.3 作戦モジュール（全 6 種・最大 2 枠装備）

| ID | モジュール名 | 解放条件 | 効果 |
|---|---|---|---|
| `deep_packet_lens` | **Deep Packet Lens** | Stage 1 クリア | `CERT 調査` の証拠獲得 `+5%`（15→20）、開幕時に怪しいノード 1 つへヒント表示 |
| `layered_corridor` | **Layered Corridor** | Stage 2 クリア | Mirror Hall 中の敵 `Suspicion` 上昇速度 `-30%`（泳がせターン延長） |
| `aegis_dry_run` | **Aegis Dry-Run Sandbox** | Stage 3 クリア | `AegisLoop ルール適用` 前に、チューニングログ上の予想 TP / FP を事前プレビュー表示 |
| `zero_latency_reflex` | **Zero-Latency Reflex** | Judgment 累計 10 問正解 | 緊急割り込みタイマー `+5 秒`、正解時コンボ倍率 `+0.2x` |
| `isolated_task_launcher` | **Isolated Task Launcher** | Stage 4 クリア | `BLACK ICE` のコスト `2 → 1 AP`、`orphan_shield` による再湧きを完全封鎖 |
| `overclocked_bus` | **Overclocked Command Bus** | 任意 3 ステージで A ランク以上 | 3 ターンごとにそのターンの AP `+1` |

### 7.4 実績バッジ（全 10 種）

1. **初陣の封じ込め**：Stage 1 をクリア
2. **鏡の魔術師**：Mirror Hall の泳がせのみで証拠 `60%` 以上を獲得してクリア
3. **誤検知ゼロの職人**：`AegisLoop ルール` を適用した状態で `FP = 0` のままクリア
4. **鉄壁の審美眼**：1 ミッション内の Judgment 割り込みを全問正解（最低 2 問以上）
5. **孤児狩り**：`orphan_shield` 持ちの暴走タスクを 1 ターンも逃さず BLACK ICE で撃破
6. **最後のボタン**：`ABSOLUTE ICE` を発動して敗北寸前（`Exfiltration >= 85`）から緊急生還
7. **完全封緘**：`Evidence = 100%`（耐量子封緘）かつ `Uptime >= 85%` でクリア
8. **全作戦 S 制覇**：キャンペーン Stage 1〜5 すべてで S ランクを達成
9. **耐久の防壁**：エンドレス防衛で Wave 5 に到達
10. **生身の対話者**：LLM ライブ対戦モードで任意ステージを A ランク以上クリア

---

## 8. 画面設計（タクティカル SOC 指令室 `/game`）

既存の Liminwall ダーク UI（Tailwind + shadcn/ui + lucide-react + next-intl）に調和させつつ、指令室としての手触りと視覚フィードバックを強化します。

```text
+--------------------------------------------------------------------------------+
| [HUD] LIMINWALL // CONTAINMENT OPS  [SIMULATION ONLY]  ICE: BLUE_ICE  Turn 4 AP 3/3|
| Exfiltration [====------ 38%]  Uptime [=========- 92%]  Evidence [=======--- 72]|
| Combo x1.4                                      [ ⚠ ABSOLUTE ICE (COVERED) ]   |
+---------------------+----------------------------------+-----------------------+
| [LEFT: TACTICAL MAP]| [CENTER: TELEMETRY / INSPECTOR]  | [RIGHT: COMMAND DECK] |
|  ┌───────────────┐  |  Tabs: [Live Log] [AegisLoop]    |  Selected: sess-02    |
|  │ liminwall-core    │  |        [CERT] [Audit Chain]      |  [1AP] CERT 調査       |
|  └───────┬───────┘  |  > 17:04:12 CANARY_HIT /.env     |  [1AP] Canary 設置     |
|   ├─ sess-01 (正常)  |  > 17:04:13 MIRROR_DRIFT +18%Ev  |  [2AP] Mirror Hall    |
|   ├─ sess-02 [MIRROR]|  > sha256:9f2c...81a4 ✓ chained |  [1AP] AegisLoop 適用  |
|   │   Suspicion 55% |                                  |  [1AP] BLUE ICE 遮断   |
|   └─ task-04 [SUSP] |  [Rule Preview / Diff]           |  [2AP] RED ICE 失効    |
|                     |   TP: 3  FP: 0  Recall: 100%     |  [2AP] BLACK ICE 隔離  |
|                     |                                  |  ───────────────────  |
|                     |                                  |  [COPILOT COMM]       |
|                     |                                  |  「sess-02 は偽廊下へ  |
|                     |                                  |   誘導済み。今ターン   |
|                     |                                  |   task-04 の調査推奨」 |
|                     |                                  |  [ ターン終了 (RESOLVE)]|
+---------------------+----------------------------------+-----------------------+
```

### 演出仕様

- **ICE レベル連動カラー帯**：盤面の最高発動 ICE に応じて上部ボーダーとバッジ色が `emerald (平常) → amber (WHITE) → blue (BLUE) → red (RED) → zinc-high-contrast (BLACK) → deep-crimson pulse (ABSOLUTE)` へ遷移（既存の `web/src/app/(main)/system/ice/page.tsx` の配色体系を踏襲）。
- **Mirror Hall 捕捉演出**：Shadow 化されたノードカードは紫〜シアンの二重枠と `Suspicion` プログレスバーを表示し、毎ターン吸い上げた証拠が中央の証拠ゲージへ加算されるアニメーションを表示。
- **SHA-256 ハッシュ連鎖ティッカー**：各ターン解決時に直前ハッシュと連結した短縮ダイジェストを中央ログへ印字し、`Evidence = 100%` 到達で「PQ ARCHIVE SEALED」の緑バッジが点灯。
- **`ABSOLUTE ICE` 保護カバー**：誤クリック防止のため「カバーを開ける → `LOCKDOWN` 確認」の 2 ステップ（本番の [0009-liminwall-ice.md](0009-liminwall-ice.md) の思想をそのまま手触りに昇華）。
- **Judgment 割り込みモーダル**：画面中央にカウントダウンバー付きで出現し、非信頼テキストは `untrusted` 風の警告枠（ソース明示）で囲んで表示。キーボードショートカット（`1`: ALLOW / `2`: DENY / `3`: ASK、`Space`: ターン終了）にも対応。

---

## 9. バックエンド・API・DB 設計

### 9.1 Go パッケージ構成案（`game/`）

- `game/types.go`：盤面状態・ノード・イベント・コマンド・ゲージ・ランク・モジュール・実績の型定義
- `game/stages.go`：キャンペーン 5 ステージ定義（敵構成・ログイベント・候補 `closedloop.Rule`・Judgment 割り込み定義）
- `game/endless.go`：シード固定の決定論 Wave ジェネレーター
- `game/engine.go`：純粋な状態遷移関数群（`NewRun`, `ApplyAction`, `AnswerInterrupt`, `ResolveTurn`, `ScoreRun`）。`closedloop.Evaluate` を直接呼び出して TP/FP を算出、ゲーム専用 SHA-256 ハッシュ連鎖を生成
- `game/llm_flavor.go`（Phase 3）：任意の LLM 演出テキスト生成ラッパー（タイムアウト・トークン上限・フォールバック・秘密非露出を強制）
- `game/engine_test.go`：全ステージの S ランク攻略リプレイ試験、不変条件プロパティテスト（ゲージ境界・AP 負数不可・同一シード再現性・本番パッケージ非依存）

### 9.2 HTTP API 契約（`server/game.go`）

すべてのエンドポイントは既存の管理者認証および ICE ロックダウンゲート配下に置きます。

| Method | Path | 役割 |
|---|---|---|
| `GET` | `/api/game/catalog` | ステージ一覧・解放済みモジュール・実績・自己ベスト取得 |
| `POST` | `/api/game/runs` | 新規作戦開始（`stage_id` or `endless` + `seed` + `modules[]` + `llm_profile_id` 任意） |
| `GET` | `/api/game/runs/{id}` | 進行中または完了済み作戦の現在状態取得 |
| `POST` | `/api/game/runs/{id}/action` | COMMAND フェーズのアクション実行（`action`, `target_id`, `rule_candidate_id` 等） |
| `POST` | `/api/game/runs/{id}/interrupt` | INTERRUPT フェーズの Judgment 回答提出（`choice: allow|deny|ask`, `elapsed_ms`） |
| `POST` | `/api/game/runs/{id}/resolve` | ターン終了・RESOLVE 実行（次ターンの TELEMETRY / INTERRUPT を返却） |
| `GET` | `/api/game/history` | 過去の作戦結果履歴（ランク・スコア・日時・モード） |

### 9.3 PostgreSQL スキーマ案（`db/game.go`）

既存の `db/db.go` マイグレーション方式（冪等 `CREATE TABLE IF NOT EXISTS`）に従い、本番テーブルとは完全に独立した 2 テーブルを追加します。

```sql
CREATE TABLE IF NOT EXISTS game_runs (
    id              BIGSERIAL PRIMARY KEY,
    mode            TEXT NOT NULL,              -- 'campaign' | 'endless'
    stage_id        TEXT NOT NULL,              -- 'stage-1' .. 'stage-5' | 'endless'
    seed            BIGINT NOT NULL DEFAULT 0,
    llm_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    status          TEXT NOT NULL,              -- 'active' | 'won' | 'lost' | 'aborted'
    outcome         TEXT NOT NULL DEFAULT '',   -- 'CONTAINED' | 'ABSOLUTE_SURVIVAL' | 'BREACH' | 'OUTAGE'
    rank            TEXT NOT NULL DEFAULT '',   -- 'S' | 'A' | 'B' | 'C' | 'D'
    score           INTEGER NOT NULL DEFAULT 0,
    turns           INTEGER NOT NULL DEFAULT 0,
    wave_reached    INTEGER NOT NULL DEFAULT 1,
    used_absolute   BOOLEAN NOT NULL DEFAULT FALSE,
    state_json      JSONB NOT NULL,             -- 進行中・完了時のスナップショット（監査ハッシュ連鎖含む）
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS game_progress (
    profile_key     TEXT PRIMARY KEY,           -- 既定 'default'（将来のマルチユーザー拡張余地）
    unlocked_stages JSONB NOT NULL DEFAULT '["stage-1"]'::jsonb,
    unlocked_modules JSONB NOT NULL DEFAULT '[]'::jsonb,
    achievements    JSONB NOT NULL DEFAULT '[]'::jsonb,
    best_scores     JSONB NOT NULL DEFAULT '{}'::jsonb,
    stats           JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

---

## 10. 段階的実装計画と検証計画

| Phase | スコープ | 検証方法 |
|---|---|---|
| **Phase 1（MVP）** | `game/` 決定論エンジン + `closedloop` 実評価統合 + Stage 1〜3 + `/api/game/*` + `game_runs`/`game_progress` + `/game` タクティカル SOC 指令室 UI + サイドバー導線 | Go 単体試験・不変条件 PBT（ゲージ範囲・AP 上限・決定論シード・本番非接触の静的/AST 検査）・Stage 1〜3 S ランク自動リプレイ試験・`go vet`・`npm run build:static`・UI 単体試験 |
| **Phase 2（完全版コンテンツ）** | Stage 4〜5 + エンドレス防衛（Seed 固定）+ 作戦モジュール 6 種 + 実績 10 種 + 演習履歴ビュー + 演出磨き込み（キーボード操作・Mirror Hall アニメーション） | Stage 4〜5 / エンドレス Wave 10 シミュレーション試験・実績解放条件網羅テスト・難易度バランス実測（自動ボットによる S/A/B 到達率計測） |
| **Phase 3（AI ライブ対戦）** | 登録済み LLM プロファイル連携（敵 AI 心理戦セリフ＋共闘 AI 動的助言＆汚染文面）・遅延吸収タイマー・フォールバック耐性 | モック LLM によるタイムアウト／異常 JSON／長文注入耐性テスト・`untrusted` 枠検証・実 LLM 応答品質は `UNTESTED` 明記または別途実測 |

---

## 11. 未確認事項（UNTESTED）・残るリスク・撤回手順

- **数値バランスの実プレイ検証（未確認）**：毎ターン `3 AP`、Mirror Hall の `Suspicion +25〜35/T`、TP `-5%` / FP `-6%`、スコア係数は現時点の机上設計です。Phase 1 実装時に自動プレイボット＋人間のプレイテストで「難しすぎず、考えれば S が取れて気持ちいい」帯へ調整します。
- **LLM ライブ対戦時の文面品質とコスト（未確認）**：Phase 3 で実 LLM を繋いだ際の説得力・応答速度・トークン消費は未計測です（既定 OFF とし、1 ターン上限 `400 tokens`・タイムアウト即フォールバックで上限を縛ります）。
- **誤認リスク（残るリスク）**：利用者がゲーム内のスコアや AegisLoop ルール適用を「実環境の安全証明」と誤解するリスクがあります。画面上部の `SIMULATION ONLY` バッジと結果画面の注記で明確に区別します。
- **撤回・無効化手順**：ゲーム機能は `game/`・`server/game.go`・`db/game.go`・`web/src/app/(main)/game/` に局所化するため、不要になった場合はルーティングとサイドバー項目を外すだけで本番機能へ一切影響なく撤回できます。
