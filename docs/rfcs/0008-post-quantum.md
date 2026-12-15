# RFC 0008：耐量子計算機暗号（Post-Quantum Cryptography）アップグレード

- 状態：実装済み（#299・ML-DSA-87 公開鍵ピン留め有効化済み）
- 作成：2026-12-06
- 対象：TLS 鍵交換（`cmd/liminwall/listen.go`、`server/tls_pq.go`）、保存時暗号化（`secretbox`）、セッション JWT（`server/auth.go`）、リリース署名検証（`selfupdate/signature.go`、`scripts/release/sign-release.sh`）、アーカイブ／証跡のオフライン公開鍵暗号化（`pqarchive`、`cmd/liminwall/pq.go`、`server/pq_archive.go`）
- 関連：[RFC 0006（保存時の秘密の暗号化）](0006-secrets-at-rest.md)、[RFC 0007（管理者パスワードのハッシュ）](0007-password-hashing.md)、[通信の暗号](../security/transport-encryption.md)

## 概要

Liminwall が扱う暗号処理の全体について、将来の大規模量子コンピューター（CRQC）による脅威を見据えた **耐量子計算機暗号（Post-Quantum Cryptography, PQC）** へのアップグレード方針と実装仕様を定めます。

> 注：「量子暗号」のうち物理光回線と専用装置を用いる **量子鍵配送（QKD）** は本プロジェクトの対象外です。本 RFC は、標準のソフトウェア実装で利用できる **NIST 標準 PQC（FIPS 203 ML-KEM、FIPS 204 ML-DSA、RFC 9180 HPKE）および対称暗号・ハッシュの NIST Category 5 相当化** を扱います。

## 脅威モデルと現状の棚卸し

量子コンピューターによる脅威は大きく 2 つに分かれます。

1. **Shor のアルゴリズムによる非対称暗号の破綻**
   - 楕円曲線鍵交換（X25519 / P-256）および楕円曲線署名（ECDSA / Ed25519）を多項式時間で解読できます。
   - とくに暗号化通信やオフライン保存アーカイブは、いま傍受・取得して将来解読する **Harvest Now, Decrypt Later（HNDL）** のリスクが既に存在します。
2. **Grover のアルゴリズム・BHT 衝突探索による対称暗号・ハッシュの安全性半減**
   - 鍵長 $n$ ビットの対称暗号はおおよそ $n/2$ ビット安全性に、出力長 $m$ ビットのハッシュの衝突探索はおおよそ $m/3$ ビット安全性に低下します。
   - 長期運用での安全余裕（NIST Category 5 相当）を確保するため、対称鍵とマスターエントロピーは 256 ビット以上、KDF・MAC・ハッシュは 512 ビット出力（SHA3-512 / SHA-512）へ引き上げます。

### 各層のアップグレード前後

| 層 | 従来 | アップグレード後（本 RFC） | 互換性 |
|---|---|---|---|
| TLS 鍵交換（Go 1.26） | 既定 `X25519MLKEM768` 検証・`tlsmlkem` 禁止 | Go 1.26 の 3 種ハイブリッド KEM（`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`）検証 + `tlssecpmlkem` 禁止 + オプトイン厳格モード（`-tls-pq-only` / `LIMINWALL_TLS_PQ_ONLY=1`） | 既定は従来どおりフォールバック可 |
| 保存時暗号化（`secretbox`） | `enc:v1:`（HKDF-SHA256 + AES-256-GCM） | `enc:v2:`（**HKDF-SHA3-512** + AES-256-GCM）を既定出力、`enc:v1:` の透過復号を維持 | 無停止・完全後方互換 |
| マスター鍵（`jwt.key`） | 新規生成 32 文字（約 190.5 bit） | 新規生成 **64 文字（約 381 bit）**、既存の 32 文字以上はそのまま受理 | 無停止・完全後方互換 |
| セッション JWT（`server/auth.go`） | `HS256` + `HMAC-SHA256` パスワード指紋 | 新規発行 **`HS512`** + `HMAC-SHA512` パスワード指紋、既存 `HS256` セッションも期限切れまで検証受理 | 無停止・既存セッション維持 |
| リリース署名（`selfupdate`） | Ed25519（`SHA256SUMS.sig`）のみ | **ハイブリッド署名（Ed25519 + FIPS 204 ML-DSA-87 `SHA256SUMS.mldsa87.sig`）**、ML-DSA-87 公開鍵ピン設定後は二重検証を必須化（fail-closed） | 公開鍵ピン前も既存リリース検証を継続 |
| アーカイブ／証跡のオフライン暗号化 | なし（平文 `.tar.zst`） | Go 1.26 標準 `crypto/hpke` による **ストリーミングハイブリッド暗号化（`MLKEM1024-P384` / `MLKEM768-X25519` + AES-256-GCM）**、`liminwall pq` CLI および `POST /api/task-archives/{id}/export-pq` | 新規追加（既存アーカイブ互換） |

## 各層の設計詳細

### 1. TLS 鍵交換の強化（`cmd/liminwall/listen.go`、`server/tls_pq.go`）

- Go 1.26 の `crypto/tls` は既定で `X25519MLKEM768`、`SecP256r1MLKEM768`、`SecP384r1MLKEM1024` の 3 種類のハイブリッド PQC 鍵交換をサポートします。
- コードベース全体で `CurvePreferences`・`tlsmlkem`・`tlssecpmlkem` を設定しないことを [tls_policy_test.go](../../internal/core/server/tls_policy_test.go) で強制します。
- 厳格な環境向けに `-tls-pq-only`（環境変数 `LIMINWALL_TLS_PQ_ONLY=1`）を追加します。`CurvePreferences` を固定せず `tls.Config.VerifyConnection` で交渉済み `CurveID` を検査することで、将来の Go で追加されるハイブリッド KEM を自動的に受け入れつつ、古典のみのクライアント（`X25519` や `P-256` 等）を HTTP 要求到達前に fail-closed で拒否します。

### 2. 保存時暗号化とセッション JWT の NIST Category 5 相当化

#### `secretbox`（`enc:v2:`）
- 形式：`"enc:v2:" + base64url-nopad( nonce[12] || ciphertext || tag[16] )`
- 鍵導出：Go 1.26 標準 `crypto/hkdf` + `crypto/sha3.New512`、info = `"liminwall/secretbox/v2/" + purpose`、32 バイト AES-256 鍵。
- 復号：`Open` は `enc:v2:` と従来の `enc:v1:`（HKDF-SHA256）の双方を識別して復号します。バージョン間の鍵はドメイン分離されており、`enc:v1:` の暗号文に `enc:v2:` 接頭辞を付け替えても復号できません。
- `IsSealed` は `enc:v2:` と `enc:v1:` の双方で `true` を返し、`NeedsReencrypt` は `enc:v1:` に対して `true` を返します。

#### `jwt.key` とセッション JWT（`HS512`）
- 新規に生成する `jwt.key` は 64 文字の英数字（$\log_2(62^{64}) \approx 381$ bit、Grover 後も約 190 bit）とします。既存の 32 文字以上の鍵ファイルはそのまま読み込めます。
- 新規発行するセッション JWT は `HS512` とし、パスワード変更無効化用の指紋 `pwf` は `HMAC-SHA512(key, "liminwall-session-v2\x00" + hash)` を使います。
- 検証時は `HS512`（v2 指紋）と従来の `HS256`（v1 指紋）の双方を受け入れ、アルゴリズムと指紋バージョンの不一致や `none` / `RS256` / `HS384` 等を拒否します。

### 3. リリース署名のハイブリッド耐量子化（Ed25519 + ML-DSA-87）

- `github.com/cloudflare/circl/sign/mldsa/mldsa87`（NIST FIPS 204 ML-DSA-87、NIST Category 5）を採用します。
- 署名対象：`SHA256SUMS` バイト列に対し、コンテキスト文字列 `"liminwall-release-v1"` 付きで ML-DSA-87 署名を作成し、`SHA256SUMS.mldsa87.sig`（標準 base64）としてリリースに添付します。
- 検証ポリシー：
  - Ed25519（`SHA256SUMS.sig`）は常に必須です。
  - `selfupdate.releasePQKeys` に 1 本以上の ML-DSA-87 公開鍵がピン留めされている場合、`SHA256SUMS.mldsa87.sig` の存在と検証成功の両方を **必須（AND 条件・fail-closed）** とします。どちらか片方でも失敗すれば更新を拒否します。
  - 鍵生成・署名は `liminwall pq sign-keygen` / `liminwall pq sign` および `scripts/release/sign-release.sh` でオフライン実行できます。

### 4. アーカイブ／証跡のオフライン耐量子暗号化（`pqarchive`）

- 外部依存ゼロの Go 1.26 標準 `crypto/hpke`（RFC 9180）を使用します。
- 対応スイート：
  - `mlkem1024-p384`（既定・NIST Category 5）：`MLKEM1024-P384` + `HKDF-SHA512` + `AES-256-GCM`
  - `mlkem768-x25519`（NIST Category 3）：`MLKEM768-X25519` + `HKDF-SHA256` + `AES-256-GCM`
- ストリーミング形式（マジック `LIMWPQ01`）：
  - 固定ヘッダー（マジック 8B + バージョン 1B + スイート 1B + チャンク長 4B + HPKE 鍵カプセル長 2B + `enc`）に続き、各チャンクを HPKE コンテキストの連番ノンスで暗号化します。
  - 各チャンクの AAD に `header || chunkIndex(uint64 BE) || isFinal(uint8)` を束縛し、チャンクの順序入れ替え・複製・途中切り詰め（`isFinal=1` 不在）・末尾ゴミ追記をすべて fail-closed で拒否します。
  - サーバーには公開鍵のみを渡し（`POST /api/task-archives/{id}/export-pq` または環境変数 `LIMINWALL_ARCHIVE_PQ_PUBKEY`）、復号用の秘密鍵はサーバーに一切置きません。

## 対象外（明示的な非目標）

- **ブラウザ向け X.509 証明書の ML-DSA 化**：主要ブラウザの X.509 ML-DSA 証明書サポートが標準化・普及するまでは、`-tls-auto` の自己署名証明書は引き続き ECDSA P-256 とします（鍵交換は TLS 1.3 ハイブリッド ML-KEM で保護済み）。
- **量子鍵配送（QKD）**：専用物理回線・ハードウェアを要するため対象外です。
