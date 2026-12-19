# RFC インデックス (0001–0012)

日本語 · [English](README.en.md)

Liminwall の主要なセキュリティ基盤・アーキテクチャ仕様は各 RFC に定義されています（本文は日本語、英語版サマリーは [README.en.md](README.en.md) を参照してください）。

| RFC | タイトル | 主な内容 | 文書 |
|---|---|---|---|
| RFC 0001 | Defense-First | 防御中心の設計方針と既定挙動 | [0001-defense-first.md](0001-defense-first.md) |
| RFC 0002 | Abuse Resistance | 対象所有確認・許可リスト強制・Tor/`.onion` 遮断 | [0002-abuse-resistance.md](0002-abuse-resistance.md) |
| RFC 0003 | Defense-Only Build | 既定ビルドでの攻撃 API 無効化（`404` 固定） | [0003-defense-only-build.md](0003-defense-only-build.md) |
| RFC 0004 | Command Runner | 隔離コンテナランナーと記録プロキシ経由の実行制御 | [0004-command-runner.md](0004-command-runner.md) |
| RFC 0005 | Task Quarantine | 禁止呼出・連続拒否に対する段階的タスク隔離と復旧 | [0005-task-quarantine.md](0005-task-quarantine.md) |
| RFC 0006 | Secrets at Rest | LLM キー・プロキシ・設定値の保存時暗号化と鍵ローテーション | [0006-secrets-at-rest.md](0006-secrets-at-rest.md) |
| RFC 0007 | Password Hashing | Argon2id による認証とセッション JWT 鍵分離 | [0007-password-hashing.md](0007-password-hashing.md) |
| RFC 0008 | Post-Quantum Cryptography | HPKE（ML-KEM）アーカイブ暗号化と ML-DSA-87 署名検証 | [0008-post-quantum.md](0008-post-quantum.md) |
| RFC 0009 | Liminwall ICE | 5 段階能動封じ込め・Liminal 欺瞞デコイ・改ざん検知ハッシュ連鎖 | [0009-liminwall-ice.md](0009-liminwall-ice.md) |
| RFC 0010 | Supply Chain | 40 桁アクション SHA 固定・SBOM・ビルド来歴・署名付きタグ検証 | [0010-supply-chain.md](0010-supply-chain.md) |
| RFC 0011 | Containment Ops Game Mode | 本番状態から完全隔離されたターン制防衛訓練シミュレーション | [0011-game-mode.md](0011-game-mode.md) |
| RFC 0012 | Windows Endpoint Sensor（第 1 段の変換を実装） | おとりファイルと標準の監査ログによる Windows 端末の観測（第 1 段、観測のみ） | [0012-windows-endpoint-sensor.md](0012-windows-endpoint-sensor.md) |
