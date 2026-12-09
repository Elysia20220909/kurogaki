import { getRequestConfig } from "next-intl/server";

import { type Locale, resolveLocale } from "./config";

// ロケール別のメッセージローダ。明示的な import マップにして、バンドラが messages/ 全体を
// context モジュールとして引き込まないようにする（extract:i18n がローカルに作る zh.json・zh.sources.json は除く）。
const loaders: Record<Locale, () => Promise<{ default: Record<string, unknown> }>> = {
  ja: () => import("../../messages/ja.json"),
};

// next-intl のリクエスト設定。i18n のパスルーティング（セグメント・ミドルウェア）を使わない構成なので、
// locale はここで直接決める。requestLocale は参照しないため動的レンダリングを起こさず、
// 画面の文言は messages/ja.json に置く。
export default getRequestConfig(async () => {
  const locale = resolveLocale();
  const messages = (await loaders[locale]()).default;
  return { locale, messages };
});
