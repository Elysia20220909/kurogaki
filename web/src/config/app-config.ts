import { resolveLocale } from "@/i18n/config";

import packageJson from "../../package.json";

// 既定のビルドは防御専用（RFC 0003）。攻撃シミュレーションの導線は、バックエンドを
// -tags offensive でビルドするときに、NEXT_PUBLIC_OFFENSIVE=1 を付けてビルドして出す。
export const OFFENSIVE = process.env.NEXT_PUBLIC_OFFENSIVE === "1";

const currentYear = new Date().getFullYear();

// ブラウザタブの題名と検索エンジン向けの説明。layout.tsx の静的 metadata に入り、
// すべてのページの <title> と <meta name="description"> に描かれる。有効な locale に合わせて
// 文言を選ぶ（いまは日本語だけ）。
// ja の題名はエムダッシュではなくコロンで「製品名: 説明」の形にする。
const META_BY_LOCALE = {
  ja: {
    title: "Liminwall: 防御中心セキュリティ運用",
    description: "防御中心の侵害調査・検知ルール検証（AegisLoop）・5段階能動封じ込め（ICE）プラットフォーム",
  },
} as const;

export const APP_CONFIG = {
  name: "Liminwall",
  version: packageJson.version,
  copyright: `© ${currentYear}, Liminwall Contributors.`,
  meta: META_BY_LOCALE[resolveLocale()],
};
