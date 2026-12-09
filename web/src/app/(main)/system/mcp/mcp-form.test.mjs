// MCP の編集画面が保存するときに送る内容を、DOM なしで確かめる（RFC 0006 第 3 段階）。
// 実行: `node --test "src/**/*.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import test from "node:test";

import { formFromServer, serverPayload, togglePayload } from "./mcp-form.ts";

function server(overrides) {
  return {
    id: 7,
    name: "fake-mcp",
    transport: "stdio",
    command: "npx",
    args: ["-y", "fake-pkg"],
    env: { FAKE_TOKEN: "__masked__:…fakeab", FAKE_EMPTY: "" },
    enabled: true,
    insecure: false,
    ...overrides,
  };
}

// サーバーは値を伏せ字で返す。触らずに保存すると、伏せ字をそのまま送り、サーバーが保存値を使う。
test("saving an untouched form sends the masked values back as they are", () => {
  const editing = server();
  const payload = serverPayload(formFromServer(editing), editing);
  assert.deepEqual(payload.env, { FAKE_TOKEN: "__masked__:…fakeab", FAKE_EMPTY: "" });
  assert.equal(payload.id, 7);
  assert.equal(payload.command, "npx");
  assert.deepEqual(payload.args, ["-y", "fake-pkg"]);
});

test("a value typed over the mask is sent, and a removed line is not", () => {
  const editing = server();
  const form = { ...formFromServer(editing), env: "FAKE_TOKEN=fake-entered" };
  assert.deepEqual(serverPayload(form, editing).env, { FAKE_TOKEN: "fake-entered" });
});

// 保存済みの値を復号できないサーバーは、欄が空のまま開く。空のまま保存するときは env を送らない。
// 送らなければ、サーバーは保存値に触れない（元の jwt.key を戻せば読める）。
test("an unreadable server saved with an empty env box sends no env", () => {
  const editing = server({ env: {}, env_unreadable: true });
  const form = formFromServer(editing);
  assert.equal(form.env, "");
  const payload = serverPayload({ ...form, name: "renamed" }, editing);
  assert.equal("env" in payload, false);
  assert.equal(payload.name, "renamed");
});

test("values entered for an unreadable server are sent", () => {
  const editing = server({ env: {}, env_unreadable: true });
  const form = { ...formFromServer(editing), env: "FAKE_TOKEN=fake-entered\n" };
  assert.deepEqual(serverPayload(form, editing).env, { FAKE_TOKEN: "fake-entered" });
});

test("a new server sends the env it was given", () => {
  const form = { ...formFromServer(server()), env: "FAKE_TOKEN=fake-new" };
  const payload = serverPayload(form, null);
  assert.equal("id" in payload, false);
  assert.equal(payload.enabled, true);
  assert.deepEqual(payload.env, { FAKE_TOKEN: "fake-new" });
});

test("a remote server sends its headers as env and no command", () => {
  const editing = server({
    transport: "http",
    command: "",
    args: [],
    url: "https://example.com/mcp",
    env: { Authorization: "__masked__:…fakecd" },
  });
  const payload = serverPayload(formFromServer(editing), editing);
  assert.equal(payload.url, "https://example.com/mcp");
  assert.equal(payload.command, "");
  assert.deepEqual(payload.args, []);
  assert.deepEqual(payload.env, { Authorization: "__masked__:…fakecd" });
});

// #236: 空白を含む引数を持つ stdio サーバーを触らずに保存しても、引数が分割されない。
test("saving an untouched stdio server preserves arguments containing spaces (#236)", () => {
  const editing = server({
    args: ["--header", "A B", "/path/with spaces/dir"],
  });
  const form = formFromServer(editing);
  assert.equal(form.args, "--header\nA B\n/path/with spaces/dir");
  const payload = serverPayload(form, editing);
  assert.deepEqual(payload.args, ["--header", "A B", "/path/with spaces/dir"]);
});

// #236: 1行に1つの引数として編集した場合も、各行内の空白はそのまま保たれる。
test("editing stdio args line-by-line preserves spaces within each argument (#236)", () => {
  const editing = server({ args: ["-y", "fake-pkg"] });
  const form = { ...formFromServer(editing), args: "-y\n--flag value with spaces\n\n/opt/my dir\n" };
  const payload = serverPayload(form, editing);
  assert.deepEqual(payload.args, ["-y", "--flag value with spaces", "/opt/my dir"]);
});

// #236: 既存の args を持つ http / sse サーバーを触らずに保存しても、args を空配列で上書きしない。
test("saving an untouched http/sse server preserves its stored args (#236)", () => {
  for (const transport of ["http", "sse"]) {
    const editing = server({
      transport,
      command: "",
      args: ["--legacy", "a b"],
      url: "https://example.com/mcp",
      env: { Authorization: "__masked__:…fakecd" },
    });
    const payload = serverPayload(formFromServer(editing), editing);
    assert.deepEqual(payload.args, ["--legacy", "a b"]);
  }
});

// #236: stdio から http へトランスポートを変えた場合は古い stdio 引数を引き継がない。
test("switching transport from stdio to http clears stale stdio args (#236)", () => {
  const editing = server({ transport: "stdio", args: ["-y", "fake-pkg"] });
  const form = { ...formFromServer(editing), transport: "http", url: "https://example.com/mcp" };
  const payload = serverPayload(form, editing);
  assert.deepEqual(payload.args, []);
});

// 有効・無効の切り替えは env を送らない。読めるサーバーでも読めないサーバーでも、保存値はそのまま。
test("the switch sends no env", () => {
  for (const s of [server(), server({ env: {}, env_unreadable: true })]) {
    const payload = togglePayload(s);
    assert.equal("env" in payload, false);
    assert.equal("env_unreadable" in payload, false);
    assert.equal(payload.enabled, !s.enabled);
    assert.equal(payload.id, s.id);
    assert.equal(payload.command, s.command);
  }
});
