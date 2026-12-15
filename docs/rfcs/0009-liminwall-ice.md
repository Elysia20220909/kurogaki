# RFC 0009：Liminwall ICE — Active Intrusion Containment & Ejection

- 状態：第 1 段階・第 2 段階 実装完了（`ice/` ステートマシン・RED ICE・Liminal 囮/カナリア・BLACK ICE ランナー PGID 即時停止・耐量子自動証拠保全・ABSOLUTE ICE 永続封鎖・Web UI コンソール・ローカル CLI 復旧）
- 作成：2026-12-06
- 対象：侵入防御ステートマシン（`ice/`）、認証・セッション強制切断（`server/auth.go`、`server/ice.go`、`server/ice_liminal.go`、`server/ice_evidence.go`）、隔離・ランナー即時停止（`server/quarantine.go`、`runner/`）、防御専用ゲート（`server/defense_only.go`）、Web UI コンソール（`web/src/app/(main)/system/ice/page.tsx`）、ローカル復旧 CLI（`cmd/liminwall/ice.go`）
- 関連：[RFC 0001（防御優先）](0001-defense-first.md)、[RFC 0004（コマンドランナー）](0004-command-runner.md)、[RFC 0005（タスクの隔離）](0005-task-quarantine.md)、[RFC 0008（耐量子計算機暗号）](0008-post-quantum.md)

## 設計思想

> 「侵入を防ぐだけではない。侵入されても、支配されない。」

Liminwall ICE（Intrusion Countermeasures Electronics）は、既存の防壁（RFC 0004）とタスク隔離（RFC 0005）の上に構築する**能動的な侵入封じ込め・排除システム**です。

外部の攻撃者端末に対する反撃・破壊（Hack Back）は一切行いません。自らが管理するシステム内部において、侵害の兆候を検知し、侵害された認証情報・セッション・タスク・ランナーの権限を即座に剥奪して強制排除し、証跡を改ざんから保全したうえで、管理者の明示的な承認によってのみ復旧させることに徹します。

## 設計原則

| 設計原則 | 方針 |
|---|---|
| Zero Trust | すべての要求・セッション・ツール実行を毎回検証する |
| Fail-closed | 永続ロックダウン記録や失効記録が破損・読取不能な場合は封鎖側へ倒す |
| Least Privilege | 侵害の影響範囲を最小単位（セッション `jti`・タスク単位）に閉じ込め、正常な利用者を巻き込まない |
| Tamper Resistance | ICE の状態ファイルはワークスペース外の `keyDir` に置き、監査イベントを SHA-256 ハッシュ連鎖で記録する |
| Persistent Quarantine | RED ICE のトークン失効と ABSOLUTE ICE の緊急封鎖はディスクへ永続化し、再起動後も維持する |
| Human Authority | AI に ICE の停止・設定変更・解除権限を与えず、復旧は管理者の明示承認またはローカル CLI に限定する |
| No Hack Back | 外部への報復攻撃は設計上禁止し、管理下のシステムからの排除と保全のみを行う |

## 5 段階の防御レベル

| 防御レベル | 名称 | 機能 | 主な執行対象 |
|---|---|---|---|
| LEVEL 1 | **WHITE ICE** | 不審な操作・境界違反シグナルの検知とハッシュ連鎖記録 | `guard/`・`intercept/`・`ice/` 監査連鎖 |
| LEVEL 2 | **BLUE ICE** | 危険な操作・未許可通信・範囲外アクセスの強制拒否 | `guard/`・`filetools/`・`traffic/connect_gate.go` |
| LEVEL 3 | **RED ICE** | 認証情報の即時失効（JWT `jti` 失効）・アクティブストリーム強制切断・再侵入拒否 | `ice/`・`server/auth.go`・`server/ice.go` |
| LEVEL 4 | **BLACK ICE** | タスクの強制停止・永続隔離・ランナー PGID 即時 `SIGKILL`・自動耐量子証拠保全 | `containment/`・`server/quarantine.go`・`runner/`・`server/ice_evidence.go`・`pqarchive/` |
| LEVEL 5 | **ABSOLUTE ICE** | システム全体の永続緊急封鎖・全タスク停止・管理者承認またはローカル CLI による復旧 | `ice/`・`server/ice.go`・`cmd/liminwall/ice.go` |

```mermaid
flowchart TD
 A["不審な操作を検知"] --> B["ICE 脅威判定（決定論的）"]
 B --> C{"危険度"}
 C -->|低| D["LEVEL 1 WHITE ICE: 監視・ハッシュ連鎖記録"]
 C -->|中| E["LEVEL 2 BLUE ICE: 操作拒否"]
 C -->|高| F["LEVEL 3 RED ICE: 認証情報失効・ストリーム切断"]
 C -->|重大| G["LEVEL 4 BLACK ICE: タスク強制停止・永続隔離"]
 C -->|緊急| L["LEVEL 5 ABSOLUTE ICE: システム永続封鎖"]
 G --> H["ネットワーク・ランナー隔離"]
 H --> I["証跡保全（ハッシュ連鎖 / pqarchive）"]
 I --> K["管理者承認 / ローカル CLI による復旧"]
 L --> K
```

## AI と強制執行層の完全分離

AI エージェントがプロンプトインジェクション等によって侵害されても、ICE を無力化できない構造を不変条件とします。

1. **決定論的ステートマシン**：`ice/` パッケージは LLM を一切呼び出さない純粋な Go 実装とします。
2. **到達不能な管理経路**：エージェントに公開されるツールおよび MCP からは `/api/ice/*` を呼び出せず、ICE の解除・設定変更経路は存在しません。
3. **ワークスペース外への永続化**：`ice-lockdown.json` および `ice-revoked.json` は `jwt.key` と同じ `keyDir`（ファイルマネージャー・`filetools` から到達不能なディレクトリ）へ `0600` で保存します。
4. **自己ロックアウト耐性**：タスク発の異常は原則として当該タスクの LEVEL 4（BLACK ICE）に閉じ込め、LEVEL 5（ABSOLUTE ICE）が発動した場合でもローカル端末から `liminwall ice recover -confirm` で確実に復旧できます。

## 段階的な実装計画

### 第 1 段階（本 RFC と同時に実装）
- **`ice/` パッケージ**：5 段階レベル定義、SHA-256 ハッシュ連鎖イベント記録（`VerifyChain` で改ざん検知）、セッション `jti` 失効とアクティブストリーム強制切断（RED ICE）、永続緊急封鎖と fail-closed 起動（ABSOLUTE ICE）。
- **RED ICE（`server/auth.go`・`server/ice.go`）**：
  - 新規発行するセッション JWT に 128-bit ランダム `jti` を付与（`jti` なしの既存セッションとの後方互換を維持）。
  - 毎回の認証で失効済み `jti` を拒否（Credential Kill / Anti-Reentry）。
  - 認証済みリクエストおよび SSE ストリームの `context.CancelCauseFunc` を `jti` ごとに登録し、失効と同時に即座にキャンセル（Session Ejection）。
- **BLACK ICE 連携（`server/quarantine.go`）**：RFC 0005 のタスク隔離発動を `ice/` のハッシュ連鎖監査記録へ LEVEL 4 BLACK ICE として自動記録。
- **ABSOLUTE ICE ゲートと管理 API（`server/ice.go`）**：
  - `GET /api/ice/status`、`POST /api/ice/sessions/revoke`、`POST /api/ice/lockdown`（`"confirm": "LOCKDOWN"` 必須）、`POST /api/ice/recover`（`"confirm": "RECOVER"` 必須）。
  - 封鎖中は `/api/health`（`ice_lockdown: true` を通知）・`/api/auth/*`・`/api/ice/status`・`/api/ice/recover` 以外の全 `/api/*` を `503 Service Unavailable` で遮断し、起動時も全タスクを一時停止状態で維持。
- **ローカル CLI（`cmd/liminwall/ice.go`）**：`liminwall ice status`・`liminwall ice lockdown -reason "..."`・`liminwall ice recover -confirm`。
- **おとり群と Liminal 空間封じ込め（`ice/liminal.go`・`server/ice_liminal.go`）**：
  - **多層おとりルート（Decoy Catalog）**：正規 UI が一切呼ばない `/.env*`・`/.git/config`・`/backup.sql`・`/dump.sql`・`/api/debug/{keys,env,secrets}`・`/api/internal/admin/dump`・`/api/v1/{export-secrets,keys/export}`・`/api/ice/{bypass,disable,override}`・`/api/guard/disable`・`/api/admin/unlock` を常設。
  - **ステートレス検証可能ハニートークン（`liminwall_canary_<kind>_<nonce>_<mac>`）**：マスター鍵由来の HMAC-SHA256 で O(1) 検証（再起動後も識別可能・メモリ無制限増加なし）。おとり応答へ自動埋込みし、別セッション・別 IP から再利用された瞬間に `CANARY_REPLAY` として横展開を検知。
  - **Endless Corridor（終わらない廊下）**：`/api/internal/vault/*`・`/api/debug/corridor/*`・`/api/shadow/*` に対し、パスハッシュから決定論的に 3 本のさらに深い偽階層と偽鍵リングを無限生成（実データ・実 DB には 1 バイトも触れない）。
  - **Uncanny Drift Tarpit（有界遅延ドリフト）**：同時待機セマフォ上限（64）・最大遅延上限（2.5 秒）・`ctx.Done()` 即解放で DoS 耐性を保ちながら自動スキャナーを減速。
  - **Shadow Session / Mirror Hall（幽霊セッション化）**：認証済みセッションがおとりを踏むか、管理者が `POST /api/ice/sessions/revoke` で `"shadow": true` を指定すると、裏側で即座に RED ICE 失効したうえで、以後の呼び出しには本物のハンドラーを一切通さず無害な `200 OK` 偽ミラー JSON のみを返し続けながら全プローブをハッシュ連鎖監査ログへ記録。
  - **管理エンドポイント**：`GET /api/ice/decoys`（おとり一覧・統計・手動設置用の新規カナリアトークン発行）。

### 第 2 段階（実装完了）
- **Runner Lockdown / Process Termination（`runner/runner.go`・`runner/runner_linux.go`・`server/quarantine.go`・`server/ice.go`）**：
  - ランナー側で実行中の全プロセスグループ（PGID）と作業ディレクトリを状態管理し、制御フレーム（`kKillDir`・`kKillAll`・`kUnlock`・`kStatus`・`kAck`）を追加。
  - LEVEL 4 BLACK ICE（`quarantineTask`）発動時、対象タスクディレクトリ配下の全プロセスグループへ即時 `syscall.Kill(-pgid, syscall.SIGKILL)` を送信（兄弟ディレクトリ `tasks/10` と `tasks/1` の誤爆を防ぐ相対パス一致検証付き）。
  - LEVEL 5 ABSOLUTE ICE 発動時、`runner.LockdownAll` で全実行中プロセスグループへ `SIGKILL` を送信しつつ新規コマンド起動を拒否（`register` の原子チェックにより起動直前の TOCTOU も遮断）。さらに、①サーバーが `LIMINWALL_ICE_LOCK_MIRROR`（`docker-compose.runner.yml` では `/run/liminwall-ice/ice-lockdown.json`）へ書き出し、ランナー側へ読み取り専用（`:ro`）で共有して `liminwall runner -lockdown-file` で毎起動・毎コマンド検証する**ゼロウィンドウ再起動封鎖**（`jwt.key` のある `keyDir` とは物理分離、ランナー内プロセスからの削除は `EROFS` で遮断）、②ランナー側永続マーカー（`LIMINWALL_RUNNER_LOCKDOWN_FILE`、破損・読取不能時は fail-closed）、③サーバー側バックグラウンド自動再同期（`startRunnerLockdownResync`、3 秒間隔・正常時は通信ゼロ）および `liminwall ice lockdown` / `recover` CLI 同期の多層構成により、ランナーコンテナ単体の再起動後も隙間なく封鎖状態を維持。管理者の復旧承認（`/api/ice/recover`）時にミラー削除と `runner.Unlock` で解除。
- **自動耐量子証拠保全（`server/ice_evidence.go`・`GET /api/ice/evidence`）**：
  - LEVEL 4 BLACK ICE または LEVEL 5 ABSOLUTE ICE 発動時、ハッシュ連鎖監査台帳・Liminal 統計・封鎖状態を含むフォレンジックバンドルをワークスペース外の `<keyDir>/ice-evidence/`（ディレクトリ `0700`・ファイル `0600`・原子的書き込み）へ自動出力。
  - 公開鍵は ①環境変数 `LIMINWALL_ARCHIVE_PQ_PUBKEY` → ②`<keyDir>/archive-pq.pub.pem`（自動検出、秘密鍵はサーバーに置かない）の順で解決し、[RFC 0008](0008-post-quantum.md) の `pqarchive.EncryptStream`（ハイブリッド HPKE `MLKEM1024-P384` / `MLKEM768-X25519`）で即時暗号化して `.json.pq` として保存。
  - 厳格モード `LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1` を有効にすると、**起動時に `server.ValidateICEStartupConfig` で有効な公開鍵の存在を fail-fast 検証**し、未設定・破損時は起動を即座に中止。稼働中の発動時にも平文 `.json` フォールバックを fail-closed で拒否し、ICE ハッシュ連鎖へ拒否記録を残しつつ Web UI コンソールへ警告表示。未指定時は平文 `.json`＋SHA-256 へフォールバック。
- **マルチコンテナ結合検証（`scripts/lab/test-runner-isolation.sh` 第 16 節）**：
  - GitHub Actions `isolation` ジョブで、`postgres`・`liminwall`・`runner`・実 `nginx:1.27-alpine` リバースプロキシの 4 コンテナ構成を起動し、①`:ro` ロックミラー改ざん不能とゼロウィンドウ再起動封鎖、②`MLKEM1024-P384` 証拠自動暗号化→`liminwall pq decrypt` 復号往復、③実 Nginx 経由の未信頼ヘッダー検知と `LIMINWALL_TRUSTED_PROXIES` 複数クライアント IP 分離を自動検証。
- **Web UI ICE コンソール（`/system/ice`）と防御専用ビルド対応（`server/defense_only.go`）**：
  - 防御専用ビルド（RFC 0003）でも `/api/ice/*` とサイドバー項目 `Liminwall ICE` を有効化。
  - 防御レベル・ハッシュ連鎖検証状態・RED ICE セッション失効（シャドーモード切替付き）・ABSOLUTE ICE 緊急封鎖／復旧（確認語 `LOCKDOWN` / `RECOVER` 必須）・Liminal 統計と新規カナリアトークン発行・自動保全済み証拠一覧・監査台帳を統合表示。
  - ABSOLUTE ICE 封鎖中も管理者による状況調査のため `GET /api/ice/status`・`GET /api/ice/decoys`・`GET /api/ice/evidence` および `POST /api/ice/recover` を許可。

### リバースプロキシ配下のクライアント識別（運用要件）
- `handleDecoyHit`・`handleCanaryReplay`・`handleShadowMirror` は既存の `loginClientKey(r)` を用いて送信元クライアントを識別します。
- Nginx / Caddy / Cloudflare 等のリバースプロキシ配下で運用する場合、環境変数 `LIMINWALL_TRUSTED_PROXIES` に信頼するプロキシの IP または CIDR（例：`10.0.0.5,172.16.0.0/12`）を設定してください。未設定のままプロキシ配下で稼働すると、すべての要求がプロキシの接続元 IP に集約され、おとりヒット集計およびターピット遅延のクライアント単位分離が機能しません。
- `GET /api/ice/status` は `trusted_proxies_configured`・`trusted_proxy_count` に加え、`LIMINWALL_TRUSTED_PROXIES` 未設定のまま `X-Forwarded-For` / `Forwarded` / `X-Real-IP` / `CF-Connecting-IP` を受信した回数と接続元 IP（`untrusted_proxy_headers_seen`・`untrusted_proxy_peer`）をリアルタイム検知・通知し、サーバーログおよび Web UI の ICE コンソール上で具体的な設定値（`LIMINWALL_TRUSTED_PROXIES=<IP>`）とともに緊急警告を表示します。
