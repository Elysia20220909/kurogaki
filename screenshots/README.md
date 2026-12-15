# スクリーンショットの案内 (Screenshots)

日本語 · [English below](#english)

このフォルダーには、現在の Liminwall の日本語 UI を Mock プレビューで撮影した画面キャプチャを収めています。

- **`ja/`**: 現在の日本語 UI のキャプチャ（幅 1440 × 高さ 900、Mock プレビュー）。メイン文書 [`../README.md`](../README.md) と [`../README.en.md`](../README.en.md) が参照します。
  - `overview.png`・`defensive.png`・`closed-loop.png`（2026-12-10）：既定のビルド（防御専用）の画面。`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 npx next build` の静的出力（`web/out`）を配信して取得。保存した案件や評価の記録がない初期状態です。
  - `dashboard.png`・`findings.png`・`chat.png`（2026-12-10）：攻撃シミュレーションを含む全機能ビルドの画面。`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 NEXT_PUBLIC_OFFENSIVE=1 npx next build` の静的出力（`web/out`）を配信して取得したデモデータ（RFC 2606 の予約ドメイン `example.com`、RFC 5737 の文書用予約アドレス `203.0.113.0/24`・`198.51.100.20`、およびプライベート帯域）です。

---

## English

This folder holds mock-preview captures of the current Liminwall Japanese UI.

- **`ja/`**: Captures of the current Japanese UI (1440 × 900, mock preview), referenced by [`../README.md`](../README.md) and [`../README.en.md`](../README.en.md).
  - `overview.png`, `defensive.png`, `closed-loop.png` (2026-12-10): Default (defense-only) build screens captured from the static export (`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 npx next build`), showing the initial empty state.
  - `dashboard.png`, `findings.png`, `chat.png` (2026-12-10): Full (attack-simulation) build screens captured from the static export (`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 NEXT_PUBLIC_OFFENSIVE=1 npx next build`) using RFC 2606 `example.com`, RFC 5737 documentation addresses (`203.0.113.0/24`, `198.51.100.20`), and private-range demo data.
