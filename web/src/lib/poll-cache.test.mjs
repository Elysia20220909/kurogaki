import assert from "node:assert/strict";
import test from "node:test";
import { PollCache } from "./poll-cache.ts";

test("a first poll is unconditional and a 200 with an ETag is remembered", () => {
  const cache = new PollCache();
  assert.equal(cache.lookup("/exploration/graph?task=1", "fixture"), undefined);
  const body = { nodes: [], edges: [] };
  cache.remember("/exploration/graph?task=1", "fixture", 'W/"a1"', body);
  const entry = cache.lookup("/exploration/graph?task=1", "fixture");
  assert.equal(entry?.etag, 'W/"a1"');
  assert.equal(entry?.value, body);
});

test("an entry is never revalidated under another token", () => {
  const cache = new PollCache();
  cache.remember("/exploration/tokens", "first-fixture", 'W/"a1"', { total: 1 });
  assert.equal(cache.lookup("/exploration/tokens", "second-fixture"), undefined);
  assert.equal(cache.lookup("/exploration/tokens", null), undefined);
});

test("a response without an ETag forgets the previous body", () => {
  const cache = new PollCache();
  cache.remember("/exploration/findings?task=1", "fixture", 'W/"a1"', ["old"]);
  cache.remember("/exploration/findings?task=1", "fixture", null, ["new"]);
  assert.equal(cache.lookup("/exploration/findings?task=1", "fixture"), undefined);
  assert.equal(cache.size, 0);
});

test("a newer 200 replaces the remembered body and validator", () => {
  const cache = new PollCache();
  cache.remember("/exploration/intents?task=1", "fixture", 'W/"a1"', ["old"]);
  cache.remember("/exploration/intents?task=1", "fixture", 'W/"b2"', ["new"]);
  const entry = cache.lookup("/exploration/intents?task=1", "fixture");
  assert.equal(entry?.etag, 'W/"b2"');
  assert.deepEqual(entry?.value, ["new"]);
});

test("the least recently used key is evicted past the limit", () => {
  const cache = new PollCache(2);
  cache.remember("a", "fixture", 'W/"1"', 1);
  cache.remember("b", "fixture", 'W/"2"', 2);
  cache.lookup("a", "fixture");
  cache.remember("c", "fixture", 'W/"3"', 3);
  assert.equal(cache.size, 2);
  assert.equal(cache.lookup("b", "fixture"), undefined);
  assert.equal(cache.lookup("a", "fixture")?.value, 1);
  assert.equal(cache.lookup("c", "fixture")?.value, 3);
});
