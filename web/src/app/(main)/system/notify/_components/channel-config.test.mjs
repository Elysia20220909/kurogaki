// 編集ドロワーで保存するときに送る config を、DOM なしで確かめる。
// 実行: `node --test "src/**/*.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import test from "node:test";

import { channelConfigForUpdate, formFromChannel } from "./channel-fields.ts";

function channel(overrides) {
  return {
    id: 1,
    name: "alerts",
    kind: "dingtalk",
    enabled: true,
    mode: "realtime",
    config: {},
    filter: {},
    rate_per_min: 20,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    secret_keys: ["secret"],
    ...overrides,
  };
}

// 保存済みの設定を復号できないチャネル（RFC 0006）は、設定欄が空のまま開く。
// 名前だけ変えて保存するとき、空の設定を送ると、サーバーはそれで置き換えようとして
// 必須の項目の検査で断る。config を送らなければ、サーバーは保存値に触れない。
test("renaming a channel whose stored config cannot be read sends no config", () => {
  for (const kind of ["dingtalk", "feishu", "wecom", "webhook", "telegram", "email"]) {
    const editing = channel({ kind, config: {}, config_unreadable: true });
    const form = { ...formFromChannel(editing), name: "renamed", enabled: false };
    assert.equal(channelConfigForUpdate(form, editing), undefined, kind);
  }
});

test("entering new settings for an unreadable channel sends them", () => {
  const editing = channel({ config: {}, config_unreadable: true });
  const form = formFromChannel(editing);
  form.config = { ...form.config, webhook: " https://example.com/hook/fake " };
  assert.deepEqual(channelConfigForUpdate(form, editing), { webhook: "https://example.com/hook/fake", secret: "" });

  // A switch turned on is an entry too: the server then checks the whole new config.
  const email = channel({ kind: "email", config: {}, config_unreadable: true });
  const emailForm = formFromChannel(email);
  emailForm.config = { ...emailForm.config, tls: true };
  assert.equal(channelConfigForUpdate(emailForm, email)?.tls, true);
});

test("switching the kind of an unreadable channel sends the new kind's config", () => {
  const editing = channel({ config: {}, config_unreadable: true });
  const form = { ...formFromChannel(editing), kind: "wecom" };
  assert.deepEqual(channelConfigForUpdate(form, editing), { webhook: "" });

  // feishu has the same fields as dingtalk, so the empty config built for it equals
  // the one the drawer opened with. Only the change of kind tells them apart.
  const sameShape = { ...formFromChannel(editing), kind: "feishu" };
  assert.deepEqual(channelConfigForUpdate(sameShape, editing), { webhook: "", secret: "" });
});

// A channel the server can read keeps the existing rule: every field is sent, and a
// masked value sent back unchanged tells the server to keep the stored value.
test("a readable channel still sends its whole config, masked values included", () => {
  const editing = channel({ config: { webhook: "https://example.com/hook/fake", secret: "__masked__abcd" } });
  const form = { ...formFromChannel(editing), name: "renamed" };
  assert.deepEqual(channelConfigForUpdate(form, editing), {
    webhook: "https://example.com/hook/fake",
    secret: "__masked__abcd",
  });
});
