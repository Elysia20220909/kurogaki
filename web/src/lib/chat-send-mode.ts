"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";

// セッション入力欄の送信／改行キーの組み合わせ。純粋なフロントの環境設定なので localStorage にだけ
// 保存し、サーバーには保存せず、アカウントとも同期しない。そのためブラウザを変えると
// 設定し直す。issue #39 を参照: 0.3.2 が Ctrl+Enter 送信を Enter 送信に変え、
// ここで以前のキー組み合わせを選択肢として戻す。
export type ChatSendMode = "enter" | "ctrl-enter";

export const CHAT_SEND_MODE_KEY = "liminwall_chat_send_mode";
export const DEFAULT_CHAT_SEND_MODE: ChatSendMode = "enter";

// 設定画面の送信方式ドロップダウンに使う選択肢。ラベルはロケールで変わるので、モジュール
// 定数ではなくフックで返す（純粋モジュールに韓国語をハードコードすると、別のロケールが韓国語のまま
// 壊れる）。value は安定した識別子なので、localStorage のキーと動作判定にそのまま使う。
export function useChatSendModeOptions(): { value: ChatSendMode; label: string }[] {
  const t = useTranslations("chatSendMode.option");
  return [
    { value: "enter", label: t("enter") },
    { value: "ctrl-enter", label: t("ctrlEnter") },
  ];
}

function parseMode(raw: string | null): ChatSendMode {
  return raw === "ctrl-enter" || raw === "enter" ? raw : DEFAULT_CHAT_SEND_MODE;
}

// 同じタブ内の購読者集合。localStorage の storage イベントは「別の」タブでしか起きないので、
// 現在のタブで設定を変えたあとは emit で同じタブの入力欄に知らせる。そうしないと
// 再読み込みするまで反映されない。
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
  };
}

// 文字列リテラルを返すので、Object.is が値で比較し、useSyncExternalStore が無限
// ループに入らない。
function getSnapshot(): ChatSendMode {
  return parseMode(getLocalStorageValue(CHAT_SEND_MODE_KEY));
}

// サーバーには localStorage がないので、まず既定値を描画し、hydrate 後に getSnapshot が
// 値を正す。
function getServerSnapshot(): ChatSendMode {
  return DEFAULT_CHAT_SEND_MODE;
}

export function useChatSendMode(): ChatSendMode {
  return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

export function setChatSendMode(mode: ChatSendMode) {
  setLocalStorageValue(CHAT_SEND_MODE_KEY, mode);
  for (const listener of listeners) listener();
}

// shouldSubmitOnKey は、1 回のキー入力が送信に当たるかを判断する。
// isComposing / keyCode 229 は韓国語・中国語などの IME が文字を変換中の状態なので
// 必ず通す。そうしないと、Enter で文字を確定するときに誤って送信される。
// enter モードは Shift だけを除き、0.3.2 の動作と一字一句同じに保つ（設定を
// 変えていないユーザーの操作感は変わらない）。ctrl-enter モードは Ctrl と Cmd（macOS）を
// どちらも受ける。
export function shouldSubmitOnKey(e: React.KeyboardEvent, mode: ChatSendMode): boolean {
  if (e.key !== "Enter") return false;
  if (e.nativeEvent.isComposing || e.nativeEvent.keyCode === 229) return false;
  if (mode === "ctrl-enter") return e.ctrlKey || e.metaKey;
  return !e.shiftKey;
}
