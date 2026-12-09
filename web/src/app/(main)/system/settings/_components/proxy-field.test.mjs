// 設定画面の出口プロキシの欄（検索用・グローバル）を、DOM なしで確かめる（RFC 0006 第 3 段階）。
// 実行: `node --test "src/**/*.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import test from "node:test";

import { proxyFieldFromSettings, proxyForSave, proxyStatus } from "./proxy-field.ts";

const masked = "http://t-user:__masked__@proxy.example:3128";

// サーバーはパスワードを伏せた URL を返す。欄にはそれをそのまま入れ、何も変えずに保存すると
// 同じ値を送り返す。サーバーは、それを「保存済みのパスワードを使う」と読む。
test("a masked proxy is shown as is and sent back unchanged", () => {
  const field = proxyFieldFromSettings(masked, false);
  assert.equal(field.input, masked);
  assert.equal(field.passwordMasked, true);
  assert.equal(proxyForSave(` ${field.input} `), masked);
  assert.equal(proxyStatus(field.input, false), "configured");
});

test("a proxy without a password is not marked as masked", () => {
  const field = proxyFieldFromSettings("http://proxy.example:3128", false);
  assert.equal(field.passwordMasked, false);
  assert.equal(proxyStatus(field.input, false), "configured");
  assert.equal(proxyStatus(proxyFieldFromSettings(undefined, undefined).input, false), "notConfigured");
});

// 保存済みのプロキシを復号できないとき、サーバーは空の値と印を返す。欄は空で開き、
// 「直接接続」ではなく「復号できない」と出す（サーバーは、そのプロキシを使わずに止めている）。
test("an unreadable proxy opens empty and says so instead of 'direct'", () => {
  const field = proxyFieldFromSettings("", true);
  assert.equal(field.input, "");
  assert.equal(field.unreadable, true);
  assert.equal(proxyStatus(field.input, field.unreadable), "unreadable");
  // Entering a new proxy is a normal save again.
  const entered = "http://t-user:fake-entered@proxy.example:3128";
  assert.equal(proxyStatus(entered, field.unreadable), "configured");
  assert.equal(proxyForSave(entered), entered);
});
