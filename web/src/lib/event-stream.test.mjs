import assert from "node:assert/strict";
import test from "node:test";
import { connectEventStream } from "./event-stream.ts";

const streamResponse = (body) =>
  new Response(body, { headers: { "Content-Type": "text/event-stream" } });

test("same-origin streams use cookies and keep non-authentication query parameters", { timeout: 2000 }, async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => streamResponse("data: log-line\n\n"));
  const source = connectEventStream("/api/logs/stream?since=0&token=legacy", "", "https://liminwall.example", () => "fixture");
  t.after(() => source.close());
  const message = await new Promise((resolve) => {
    source.onmessage = (event) => {
      source.close();
      resolve(event.data);
    };
  });
  assert.equal(message, "log-line");
  assert.equal(fetch.mock.callCount(), 1);
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(String(url), "https://liminwall.example/api/logs/stream?since=0");
  assert.equal(options.credentials, "same-origin");
  assert.equal(options.headers.has("Authorization"), false);
});

test("cross-origin reconnect uses a fresh header and the last event ID", { timeout: 3000 }, async (t) => {
  let attempt = 0;
  let token = "first-fixture";
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    ++attempt === 1
      ? streamResponse("retry: 1\nid: 7\nevent: snapshot\ndata: first\n\n")
      : streamResponse("id: 8\nevent: snapshot\ndata: second\n\nevent: cleared\ndata: done\n\n"),
  );
  const source = connectEventStream(
    "/api/side-questions/1/events",
    "http://localhost:8787",
    "http://localhost:5173",
    () => token,
  );
  t.after(() => source.close());
  const snapshots = [];
  source.addEventListener("snapshot", (event) => {
    snapshots.push(event.data);
    token = "second-fixture";
  });
  // eventsource 5 は Node で再接続の待ちタイマーを unref() する。fetch をモックしたこのテストでは、
  // 再接続を待つ間にイベントループを生かすものがほかになく、Node 22 のテストランナーは
  // 再接続より先にテストを打ち切る。参照を持つ見張りのタイマーでループを生かし、
  // 再接続が来なければ、打ち切りではなく失敗として報告する。
  let watchdog;
  await new Promise((resolve, reject) => {
    watchdog = setTimeout(() => reject(new Error("the stream did not reconnect")), 2500);
    source.addEventListener("cleared", () => {
      source.close();
      resolve();
    });
  }).finally(() => clearTimeout(watchdog));
  assert.deepEqual(snapshots, ["first", "second"]);
  assert.equal(fetch.mock.callCount(), 2);
  const [initial, resumed] = fetch.mock.calls.map(({ arguments: args }) => {
    assert.equal(String(args[0]), "http://localhost:8787/api/side-questions/1/events");
    assert.equal(args[1].credentials, "omit");
    assert.equal(args[1].redirect, "error");
    return args[1].headers;
  });
  assert.equal(initial.get("Authorization"), "Bearer first-fixture");
  assert.equal(initial.has("Last-Event-ID"), false);
  assert.equal(resumed.get("Authorization"), "Bearer second-fixture");
  assert.equal(resumed.get("Last-Event-ID"), "7");
});
