# 変更履歴

日本語 · [English](docs/project/CHANGELOG.en.md)

この文書は **Liminwall**（旧称 Kurogaki）の変更履歴を記録します。形式は [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) を参考にしています。派生元プロジェクト（`Autumn-27/artex`・`jiwoochris/artex-ko`）の帰属と改変告知は [`NOTICE`](NOTICE) と [`LICENSE`](LICENSE) を参照してください。

## [Unreleased]

### 追加（AI Studio・OSS ドキュメント）

- **AI Studio バックエンド API（Playground / Anthropic Message Batches / Agent SDK バンドル）を追加：** `internal/core/server/ai_studio.go` に `POST /api/llm/playground`（暗号化済みプロファイル対応の単発ツールレス推論、`norma/llm.Provider` 直結）、`POST /api/llm/batches`・`GET /api/llm/batches`・`GET /api/llm/batches/{id}/poll`（Findings/Logs/Custom からの JSONL 生成・`dry_run`・Anthropic Batches `/v1/messages/batches` 送信・同一オリジン結果取得・リダイレクト遮断）、および `GET /api/llm/agent-sdk/bundle`（Python / TypeScript Claude Agent SDK & MCP 接続スニペット生成、環境変数プレースホルダーのみ使用）を追加しました。すべての経路が認証ゲート（`requireAuth`）および Defense-Only 許可境界（`/api/llm/*`）の内側で動作し、API キーをレスポンスやジョブ履歴へ残しません。
- **日英ドキュメント・メンテナーガバナンスの拡充：** `MAINTAINERS.md` / `docs/project/MAINTAINERS.en.md`、`docs/rfcs/README.md` / `docs/rfcs/README.en.md`、`docs/guides/USER_GUIDE.en.md`、`docs/guides/local-development.en.md`、`docs/guides/release.en.md`、`docs/security/aegisloop.en.md` を追加し、相互リンクとリンク検査（`check-doc-links.py`）を通しました。
- **RFC 0012 を追加：** Windows 端末を観測の対象に加える第 1 段の設計です（[`docs/rfcs/0012-windows-endpoint-sensor.md`](docs/rfcs/0012-windows-endpoint-sensor.md)）。おとりファイルへのアクセスを Windows 標準の監査ログ（イベント 4663）から取り出し、通常権限の変換で最小化して、既存のファイル取り込みに渡します。観測のみで、遮断、新しい HTTP の入口、クラウドへの送信は含みません。
- **`liminwall sensor convert` を追加（RFC 0012 の第 1 段）：** 人が取り出した Windows のセキュリティログ（XML）から、一覧にあるおとりファイルへのアクセス（イベント 4663）だけを取り出し、既存の独立案件のファイル取り込みに渡せる JSONL に変えます（`internal/defense/winsensor/`、`cmd/liminwall/sensor.go`）。出力は 10 項目の許可リストで作り、コマンドライン、アカウント名、SID、通信先は出しません。利用者のフォルダーは `%USERPROFILE%` に置き換えます。自己確認用のおとりで、記録の欠落（監査の停止、ログの上書き）を見分け、欠けていれば終了コード 3 で知らせます。変換はファイルからファイルへの処理で、通常権限で動き、ネットワークを使いません。サーバーの API と既定の動作は変わりません。実際の Windows が出すイベントでの確認は、まだです（`UNTESTED`）。

### 変更（改名・高速化）

- **プロジェクト全体を `Liminwall` へ改名：** Go モジュール（`github.com/Elysia20220909/liminwall`）、CLI バイナリ（`cmd/liminwall`）、Rust SIMD クレート（`rust/liminwall-accel`）、Web UI（`liminwall-web`）、環境変数プレフィックス（`LIMINWALL_*`）、認証 Cookie（`liminwall_token`）、カナリア接頭辞（`liminwall_canary_`）、コンテナ・検知ルール・ドキュメント一式を `Liminwall` へ統一しました。耐量子暗号ドメインは `LIMWPQ01` / `liminwall/secretbox/v1..v2` / `liminwall-release-v1` へ分離しつつ、オフライン ML-DSA-87 署名鍵の読込では旧 `KUROGAKI ML-DSA-87` / `ARTEX ML-DSA-87` PEM ヘッダーも引き続き受理します。

### セキュリティ

- **`release.yml` に GitHub 環境 `production` の承認ゲートと保護検査を追加：** `v*` タグでのリリースビルド前に所有者承認を必須化し、[`scripts/tests/test_release_environment.py`](scripts/tests/test_release_environment.py) でリリース公開・来歴証明ジョブの `environment: production` 設定とタグトリガー時他ジョブの書き込み禁止を検証します。あわせて `v*` タグの作成を管理者のみに制限するタグ Ruleset `protect-release-tags-create` を追加し、[`docs/guides/release.md`](docs/guides/release.md) および [`docs/project/MAINTAINING.md`](docs/project/MAINTAINING.md) 9.1 節（`.github/release-signers.asc` 併記を含む）を更新しました。

## [0.1.1] - 2026-12-12

### セキュリティ

- **Go と `golang.org/x/net` を、脆弱性を直した版へ更新（PR #5）：** リリースのビルドに使う Go を 1.26.11 から 1.26.12 へ（`go.mod` の `toolchain`）、ソースからのコンテナビルドに使う Go イメージを 1.27.4 から 1.27.5 へ（`deploy/docker/Dockerfile.local`、ダイジェスト固定）、`golang.org/x/net` を v0.63.0 から v0.65.0 へ上げました。x/net に合わせて、`golang.org/x/crypto` が v0.61.0、`golang.org/x/sys` が v0.51.0、`golang.org/x/text` が v0.45.0 に上がります。DNS で使える名前の扱いは変わりません。IDNA で写す名前のうち、Punycode 変換・復号の対象（非 ASCII または `xn--` で始まるラベル）が 256 Unicode コードポイント（文字）を超えるものや、中身のない `xn--` ラベルを含むものは、更新した `golang.org/x/net/idna` が誤りを返すため、不正な名前として扱われます（純粋な ASCII のラベル長は `idna.Lookup.ToASCII` では制限しません）。Tor の宛先の判定は、この誤りのときも .onion で終わる名前を止めます（試験を追加）。
  - GO-2026-7037（CVE-2026-97048）：メディアタイプの解析での過大なメモリ確保。`Request.ParseMultipartForm`・`Request.FormFile` などから届き、Kurogaki はファイルのアップロードの受け付けでこれらを使います。
  - GO-2026-7039（CVE-2026-97049）：`mime/multipart` で、短い項目名が大きな Content-Disposition ヘッダーをメモリに留め続ける。GO-2026-7037 と同じく、ファイルのアップロードの受け付けから届きます。
  - GO-2026-7049（CVE-2026-97053）：`net/http` で、HTTPS プロキシを通した HTTP/2 接続が、宛先の名前で接続プールに入る。
  - GO-2026-7051（CVE-2026-97044）：IDNA の処理での過大な CPU 消費。標準ライブラリの `net/http` に加えて `golang.org/x/net/idna` も対象で、Kurogaki はホスト名の正規化（Tor の宛先の判定、会社の範囲、対象の所有確認、資産の照合）に x/net/idna を使います。
  - GO-2026-7052（CVE-2026-97047）：多数のトレーラーを転送するときの過大な CPU 消費。標準ライブラリの `net/http`（HTTP/2 のサーバー）と `ReverseProxy` に加えて `golang.org/x/net/http2` も対象で、Kurogaki では HTTPS の中継に使う go-mitmproxy が x/net/http2 を取り込んでいます。
  - GO-2026-7038（CVE-2026-97050）：`encoding/json` の `Unmarshal`・`Decoder.Decode` と、`encoding/json/v2` の `Marshal`・`Unmarshal` などでの過大なメモリ消費。Go 1.27.0〜1.27.4 だけが対象で、ソースからのコンテナビルドが当たります。リリースのビルド（1.26 系）は対象外です。
- **手元で動かしている場合（PR #5）：** ソースを v0.1.1 に更新して、標準の入口の `./scripts/dev/local-start.sh` を実行し直すと、コンテナを Go 1.27.5 のイメージでビルドし直します。`install.sh`・`update.sh` などで手元の Go を使ってソースからビルドする場合は、Go 1.26.12 以上（1.27 系なら 1.27.5 以上）を使ってください。手元の Go が `go.mod` の版より新しいときや、`GOTOOLCHAIN=local` のときは、手元の Go がそのまま使われます。
- **修正より古い版へ戻すと落ちる検査を追加（PR #5）：** `scripts/tests/test_supply_chain.py` が、Go がビルドに使う版（`go.mod` の `go` 行と `toolchain` 行のうち新しいほう）と、リポジトリのすべての Dockerfile の `FROM` の Go イメージが修正版以上であること、その Go イメージがダイジェストで固定されていること、CI とリリースの `actions/setup-go` が `go.mod` から Go の版を読み、ワークフロー・ビルド/CI スクリプト・Dockerfile が `GOTOOLCHAIN` や `go.work`（`GOWORK` を含む）で版や依存を差し替えていないこと、`go.mod` がルートのみに存在し `golang.org/x/net` を v0.64.0 以上で要求して `replace` で差し替えていないことを確かめます。ビルド引数で差し替える `FROM` は、版を検査できないので受け付けません。
- **リリースの検証を強化（PR #4）：** `scripts/release/verify-release-tag.sh` は、OpenPGP の署名が期限切れのときと、署名鍵が期限切れまたは失効しているときも、タグを拒むようになりました。あわせて、`.github/release-signers.asc` の鍵が 90 日以内に期限を迎えないことを確かめる検査と、公開したリリースの 5 環境の ZIP を各 OS の実機で SHA256SUMS とビルド来歴の証明に照らし、起動まで試す `release-smoke` ワークフローを足しました。

## [0.1.0] - 2026-12-10

### 新機能・強化（v0.1.0 正式リリース）

- **RFC 0006 保存時暗号化と鍵ローテーションの完結（PR #1）：** `llm_profiles.proxy` およびカスタム HTTP ツール（`tools.exec` の `headers` / `proxy`）の保存時暗号化・DTO マスク・宛先変更時ガード、セッション JWT 署名鍵の HKDF-SHA3-512 分離（旧生鍵フォールバック互換）、全 7 暗号化ストアの一括原子的ローテーション（`DB.RotateMasterKey` およびオフライン CLI `kurogaki secrets rotate-key`）を実装しました。
- **RFC 0011 KUROGAKI // CONTAINMENT OPS Phase 2 & Phase 3 完結（PR #2）：** キャンペーン Stage 4「逃げる孤児プロセス」・Stage 5「ゼロウィンドウ封鎖」、シード固定 ChaCha8 Wave 生成の Endless Defense（デイリーシード対応）、6 種の戦術モジュール（`closedloop.Evaluate` による実 Dry-Run 試算を含む）、10 実績バッジ、および既定 OFF の任意 LLM Live 演出モード（`PublicView` 限定・12 秒上限・400 トークン上限・制御タグ除去・即時決定論フォールバック）を実装しました。
- **RFC 0005 5d Phase 2・供給網署名検証・テスト安定化（PR #3）：** Linux `SECCOMP_RET_USER_NOTIF` による短命 `connect`/`listen` リアルタイム観測（非対応環境での `/proc` 自動フォールバック）、`.github/release-signers.asc`（OpenPGP 公開鍵）＋OpenSSH 両対応の署名タグ検証、プロキシテストのポート競合／NIC 選択安定化、および文書・リリース定義の資産名整合（`SHA256SUMS.mldsa87.sig`）を完了しました。

### Kurogaki 独立プロジェクトとしての初回構成（2026-12-10）

- **防御中心の独立プロジェクト `Kurogaki — 黒柿（黒垣）` として全面再構成しました。** Go モジュール（`github.com/Elysia20220909/kurogaki`）、CLI バイナリ（`cmd/kurogaki`）、環境変数（`KUROGAKI_*`）、認証 Cookie（`kurogaki_token`）、コンテナ構成・イメージ・ラベル、検知ルール・指標（`detections/`）、暗号ヘッダー（`KUROPQ01` / `KUROGAKI ML-DSA-87`）、Web UI ブランドおよびロゴ一式を `Kurogaki` に統一しました。
- **役割・種類別のリポジトリ構成へ整理**：ルート直下に並んでいた Go パッケージ・Compose/Docker 定義・スクリプト・文書を `internal/{core,defense,containment,ai,security}/`、`deploy/{compose,docker,nftables,seccomp}/`、`scripts/{ci,dev,release,lab,ops,tests}/`、`docs/{guides,security,lab,project,rfcs,examples,evidence}/` へ分類し、ルートの標準入口（`README.md`、`docker-compose.yml`、`Dockerfile`、`go.mod` など）を保ったまま見通しを整えました。
- **Kurogaki 専用のオフラインリリース署名鍵を固定**：`internal/security/selfupdate/signature.go` に Kurogaki 専用の Ed25519 + NIST FIPS 204 ML-DSA-87 公開鍵（主鍵・予備鍵）をピン留めし、旧 ARTEX 鍵との分離を回帰テストで検証するようにしました。一方、`secretbox`（HKDF ドメイン `kurogaki/secretbox/v1/`・`v2/`）および `pqarchive`（マジック `KUROPQ01`・HPKE info `kurogaki/pqarchive/v1`・PEM ヘッダー `KUROGAKI PQ ARCHIVE ...`）は独立プロジェクトとしてドメインを分離しているため、旧 ARTEX 環境で暗号化された保存データ・アーカイブ・アーカイブ鍵のインプレース移行は対象外です（復号時はフェイルクローズで拒否されます。新規データベースで運用を開始してください）。
- **AGPL-3.0 準拠の帰属表示**：ルートに [`NOTICE`](NOTICE) を新設し、[`LICENSE`](LICENSE)（GNU AGPL-3.0）、`internal/ai/webfetch/LICENSE-APACHE-2.0`・`internal/ai/filetools/LICENSE-APACHE-2.0`（Apache-2.0）、および `web/LICENSE`（MIT）とあわせて上流プロジェクトと改変日を明記しました。

### 主要なセキュリティ・防御機能ベースライン（RFC 0001〜0011）

- **防御中心の構成と既定の防御専用ビルド（RFC 0001 / 0003）**：引数なしの `./scripts/dev/local-start.sh` は防御専用ビルドとして起動し、攻撃シミュレーション API は `404` を返します。侵害調査（Defensive）とオフライン検知ルール評価（Closed-loop）を既定で利用できます。
- **許可された対象への閉じ込めと所有確認（RFC 0002）**：全機能ビルド（`KUROGAKI_OFFENSIVE=1`）では、所有確認済みの対象および許可ルール外への接続を記録プロキシと接続ゲートで遮断し、Tor / `.onion` を固定床で拒否します。
- **コマンドランナー隔離・タスク別コンテナ・専用ブラウザーランナー認証（RFC 0004）**：エージェントのコマンドを独立した読み取り専用ルート（`read_only: true` + `tmpfs`）の `runner` コンテナで実行し、外部通信を記録プロキシのみに限定します。任意で `KUROGAKI_RUNNER_RUNTIME`（`runsc` など）やタスク別コンテナ（`KUROGAKI_TASK_CONTAINERS=1`）、専用トークン必須のブラウザーランナー（`KUROGAKI_BROWSER_RUNNER=1`）を併用できます。ファイル操作ツールは `os.Root` により作業範囲外へのシンボリックリンク脱出を防ぎ、プロセスグループを抜けた子孫プロセスも subreaper + `SIGSTOP` で停止します。
- **段階的タスク隔離と封じ込め（RFC 0005）**：禁止操作を試みたタスクの即時隔離と、拒否が続くタスクの段階的冷却・隔離を実装しています。
- **保存時暗号化と Argon2id 認証（RFC 0006 / 0007）**：API キー・通知設定・出口プロキシのパスワード・MCP 環境変数/ヘッダーを認証付き暗号で保護し、管理者パスワードは Argon2id でハッシュ化します。信頼するリバースプロキシ（`KUROGAKI_TRUSTED_PROXIES`）では `0.0.0.0/0`・`::/0` を起動時に拒否します。
- **耐量子計算機暗号（RFC 0008）**：アーカイブ暗号化に RFC 9180 ハイブリッド HPKE（`MLKEM1024-P384` / `MLKEM768-X25519`、ワイヤ形式 `KUROPQ01`）、リリース検証に Ed25519 + NIST FIPS 204 ML-DSA-87 ハイブリッド二重署名を採用しています。
- **Kurogaki ICE — 5 段階能動封じ込め（RFC 0009）**：ハニーポット・カナリア検知からプロセス停止・ネットワーク遮断・全面ロックダウン（BLACK / ABSOLUTE ICE）まで 5 段階の封じ込めを統合しています。
- **供給網の備え（RFC 0010）**：全 GitHub Actions の 40 桁 SHA 固定、リリースワークフローでのビルドキャッシュ無効化、Go/Web SBOM 生成、ビルド来歴証明、署名付きタグ検証を整備しています。
- **KUROGAKI // CONTAINMENT OPS（RFC 0011）**：本番環境・ICE 状態から完全に隔離された、ターン制の戦術防衛シミュレーション訓練モードを内蔵しています。
- **法令告知（日本法・米国連邦法）とホワイトハット方針**：README に日本の関連法令と米国連邦法（CFAA 18 U.S.C. § 1030、§ 2511、§ 2701、Van Buren 判決）の要旨および [`docs/security/whitehat-policy.md`](docs/security/whitehat-policy.md) を整備しています。
