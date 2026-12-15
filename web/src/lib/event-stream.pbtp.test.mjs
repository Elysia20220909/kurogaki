import assert from "node:assert/strict";
import fs from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import test from "node:test";
import url from "node:url";
import vm from "node:vm";

function makeLCG(seed) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(1664525, s) + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

function randInt(rng, n) {
  return Math.floor(rng() * n);
}

function randIdent(rng, minLen, maxLen) {
  const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_-";
  const len = minLen + randInt(rng, maxLen - minLen + 1);
  let out = "";
  for (let i = 0; i < len; i++) out += alpha[randInt(rng, alpha.length)];
  return out;
}

// Load connectEventStream from ./event-stream.ts. Uses the real module when
// node_modules/eventsource is installed; otherwise executes the real TS source
// via stripTypeScriptTypes + vm with a minimal EventSource wrapper so tests
// run without npm install in clean worktrees or git archives.
async function loadConnectEventStream() {
  try {
    const mod = await import("./event-stream.ts");
    return { connectEventStream: mod.connectEventStream, realEventSource: true };
  } catch (err) {
    if (err?.code !== "ERR_MODULE_NOT_FOUND") throw err;
  }
  const srcPath = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), "event-stream.ts");
  const js = stripTypeScriptTypes(fs.readFileSync(srcPath, "utf8"))
    .replace(/import\s*\{\s*EventSource\s*\}\s*from\s*["']eventsource["'];?/, "")
    .replace(/export\s+function\s+connectEventStream/, "module.exports = function connectEventStream");

  class StubEventSource {
    constructor(targetUrl, opts) {
      this.closed = false;
      queueMicrotask(async () => {
        try {
          const res = await opts.fetch(targetUrl, { headers: {} });
          const text = await res.text();
          if (!this.closed && this.onmessage) {
            this.onmessage({ data: text });
          }
        } catch (e) {
          if (!this.closed && this.onerror) this.onerror(e);
        }
      });
    }
    close() {
      this.closed = true;
    }
  }

  const mod = { exports: null };
  const ctx = vm.createContext({
    module: mod,
    EventSource: StubEventSource,
    URL,
    Headers,
    globalThis,
  });
  vm.runInContext(js, ctx, { filename: srcPath });
  return { connectEventStream: mod.exports, realEventSource: false };
}

test("PBTP #18: connectEventStream always strips query token and matches origin auth rules", { timeout: 10000 }, async () => {
  const { connectEventStream } = await loadConnectEventStream();
  const rng = makeLCG(1805601);
  const paths = [
    "/api/logs/stream",
    "/api/update/stream",
    "/api/exploration/activity/stream",
    "/api/side-questions/req-42/events",
  ];
  const origins = [
    "http://localhost:5173",
    "http://127.0.0.1:8787",
    "https://liminwall.example",
  ];
  const bases = ["", "http://localhost:8787", "http://127.0.0.1:8787", "https://api.liminwall.example/"];

  for (let trial = 0; trial < 40; trial++) {
    const basePath = paths[trial % paths.length];
    const origin = origins[randInt(rng, origins.length)];
    const base = bases[randInt(rng, bases.length)];
    const token = rng() < 0.2 ? null : `tok_${randIdent(rng, 8, 24)}`;

    const params = new URLSearchParams();
    const extraCount = randInt(rng, 3);
    const expectedExtra = [];
    for (let i = 0; i < extraCount; i++) {
      const k = `p${i}_${randIdent(rng, 2, 5)}`;
      const v = randIdent(rng, 1, 8);
      params.append(k, v);
      expectedExtra.push([k, v]);
    }
    if (rng() < 0.8) {
      params.append("token", `leaked_${randIdent(rng, 6, 16)}`);
    }
    const qs = params.toString();
    const pathArg = qs ? `${basePath}?${qs}` : basePath;

    let captured = null;
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (input, init) => {
      captured = { url: new URL(String(input)), init };
      return new Response("data: ok\n\n", {
        headers: { "Content-Type": "text/event-stream" },
      });
    };

    let source;
    try {
      source = connectEventStream(pathArg, base, origin, () => token);
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`trial ${trial}: timed out`)), 2000);
        source.onmessage = () => {
          clearTimeout(timer);
          source.close();
          resolve();
        };
        source.onerror = (err) => {
          clearTimeout(timer);
          source.close();
          reject(err);
        };
      });
    } finally {
      source?.close();
      globalThis.fetch = origFetch;
    }

    assert.ok(captured, `trial ${trial}: fetch was not called`);
    assert.equal(captured.url.searchParams.has("token"), false, `trial ${trial}: token leaked into URL ${captured.url}`);
    for (const [k, v] of expectedExtra) {
      assert.equal(captured.url.searchParams.get(k), v, `trial ${trial}: lost param ${k}`);
    }

    const expectedOrigin = new URL(`${base.replace(/\/$/, "")}${basePath}`, origin).origin;
    const sameOrigin = expectedOrigin === origin;
    const headers = new Headers(captured.init.headers);
    if (sameOrigin) {
      assert.equal(captured.init.credentials, "same-origin", `trial ${trial}: same-origin credentials`);
      assert.equal(headers.has("Authorization"), false, `trial ${trial}: same-origin must not send Authorization`);
    } else {
      assert.equal(captured.init.credentials, "omit", `trial ${trial}: cross-origin credentials`);
      assert.equal(captured.init.redirect, "error", `trial ${trial}: cross-origin redirect`);
      if (token) {
        assert.equal(headers.get("Authorization"), `Bearer ${token}`, `trial ${trial}: cross-origin Bearer`);
      } else {
        assert.equal(headers.has("Authorization"), false, `trial ${trial}: empty token should not set Authorization`);
      }
    }
  }
});
