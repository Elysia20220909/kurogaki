# スクリーンショットの案内 (Screenshots)

日本語 · [English below](#english)

このフォルダーには、Kurogaki への改称直前に Mock プレビューで撮影した日本語 UI の画面キャプチャを収めています（画像内には旧ロゴ・旧名称 `ARTEX` が写っていますが、現在のビルドでは Kurogaki ブランドへ切り替わっています）。

- **`ja/`**: 現在の日本語 UI のキャプチャ（幅 1440 × 高さ 900、Mock プレビュー）。メイン文書 [`../README.md`](../README.md) と [`../README.en.md`](../README.en.md) が参照します。
  - `overview.png`・`defensive.png`・`closed-loop.png`（2026-12-09）：既定のビルド（防御専用）の画面。`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 npx next build` の静的出力（`web/out`）を配信して取得。保存した案件や評価の記録がない初期状態です。
  - `dashboard.png`・`findings.png`・`chat.png`（2026-11-29）：攻撃シミュレーションを含む全機能ビルドの画面。`cd web && NEXT_PUBLIC_MOCK=1 NEXT_PUBLIC_OFFENSIVE=1 npm run dev` のデモデータ（架空の `acme.com` とプライベート帯域）です。

---

## English

This folder holds Japanese UI mock-preview captures taken immediately before the Kurogaki rebrand (the legacy `ARTEX` logo and label still appear in these images; the current build renders the Kurogaki branding and emblem).

- **`ja/`**: Captures of the current Japanese UI (1440 × 900, mock preview), referenced by [`../README.md`](../README.md) and [`../README.en.md`](../README.en.md).
  - `overview.png`, `defensive.png`, `closed-loop.png` (2026-12-09): Default (defense-only) build screens captured from the static export (`cd web && NEXT_EXPORT=1 NEXT_PUBLIC_MOCK=1 npx next build`), showing the initial empty state.
  - `dashboard.png`, `findings.png`, `chat.png` (2026-11-29): Full (attack-simulation) build screens captured from the mock preview (`cd web && NEXT_PUBLIC_MOCK=1 NEXT_PUBLIC_OFFENSIVE=1 npm run dev`) using fictional `acme.com` and private-range demo data.
