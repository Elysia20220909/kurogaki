import { PASSWORD_MIN_CHARS, passwordTooShort } from "./password-policy.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("the minimum length matches the server's", () => {
  assert.equal(PASSWORD_MIN_CHARS, 8);
});

test("a password is counted in code points, as the server counts runes", () => {
  // 絵文字は 1 文字で UTF-16 の 2 単位。4 つでは、サーバーの数え方で 4 文字しかない。
  assert.equal(passwordTooShort("😀😀😀😀"), true);
  assert.equal(passwordTooShort("😀😀😀😀😀😀😀"), true);
  assert.equal(passwordTooShort("😀😀😀😀😀😀😀😀"), false);
  assert.equal(passwordTooShort("abcdefg"), true);
  assert.equal(passwordTooShort("abcdefgh"), false);
  assert.equal(passwordTooShort("パスワード長い"), true);
  assert.equal(passwordTooShort("パスワードは長い"), false);
  assert.equal(passwordTooShort(""), true);
});
