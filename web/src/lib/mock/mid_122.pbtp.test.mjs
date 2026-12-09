// #122: 一覧を包むオブジェクトで返す AegisLoop 系 GET API（パスが s で終わる）は、
// 任意のクエリ文字列でも読み取りフォールバックの [] にならず、包むキーが配列のオブジェクトを返す。
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
function pbtp122SourceFile(specifier, parentURL) {
  if (specifier.startsWith("@/")) return path.join(src, specifier.slice(2));
  if (specifier.startsWith(".") && parentURL?.startsWith("file:") && !path.extname(specifier))
    return path.resolve(path.dirname(fileURLToPath(parentURL)), specifier);
  return null;
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const file = pbtp122SourceFile(specifier, context.parentURL);
    if (file !== null && existsSync(`${file}.ts`)) return nextResolve(pathToFileURL(`${file}.ts`).href, context);
    return nextResolve(specifier, context);
  },
});

const { mockHandle } = await import("./handler.ts");

function pbtp122Rng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function pbtp122RandQuery(rng) {
  const keys = ["limit", "offset", "page", "q", "status", "source"];
  const n = Math.floor(rng() * 4);
  if (n === 0) return "";
  const sp = new URLSearchParams();
  for (let i = 0; i < n; i++) {
    const k = keys[Math.floor(rng() * keys.length)];
    sp.set(k, String(Math.floor(rng() * 200)));
  }
  return `?${sp.toString()}`;
}

test("PBTP #122: wrapped-list AegisLoop GET endpoints always return wrapper objects (never [] fallback) across random queries", async () => {
  const rng = pbtp122Rng(12201);
  const endpoints = [
    { path: "/closed-loop/iterations", key: "iterations" },
    { path: "/closed-loop/live-cycles", key: "cycles" },
    {
      path: "/defensive/cases",
      key: "cases",
      checkExtra: (res, full) => assert.equal(typeof res.total, "number", `${full}: total must be number`),
    },
  ];

  const tasks = [];
  for (const ep of endpoints) {
    assert.ok(ep.path.endsWith("s"), `${ep.path} ends with 's'`);
    for (let trial = 0; trial < 20; trial++) {
      const q = trial === 0 ? "" : pbtp122RandQuery(rng);
      const full = `${ep.path}${q}`;
      tasks.push(mockHandle("GET", full).then((res) => ({ ep, full, res })));
    }
  }

  const results = await Promise.all(tasks);
  for (const { ep, full, res } of results) {
    assert.ok(
      res !== null && typeof res === "object" && !Array.isArray(res),
      `${full}: expected wrapper object, got ${Array.isArray(res) ? "Array" : typeof res}`,
    );
    assert.ok(Array.isArray(res[ep.key]), `${full}: res.${ep.key} must be array, got ${JSON.stringify(res)}`);
    ep.checkExtra?.(res, full);
  }
});

test(
  "PBTP #122 counterexample: sibling s-ending wrapper-list endpoints (purpleApi.replays, defensiveAgentApi.list) still hit [] fallback",
  {
    todo: "counterexample: GET /exploration/findings/f-1/defense/replays (purpleApi.replays expects {runs:[]}) and GET /defensive/cases/1/runs (defensiveAgentApi.list expects {runs:[]}) end with 's' and fall through to [] in web/src/lib/mock/handler.ts:2991",
  },
  async () => {
    const [replays, runs] = await Promise.all([
      mockHandle("GET", "/exploration/findings/f-1/defense/replays"),
      mockHandle("GET", "/defensive/cases/1/runs"),
    ]);
    assert.ok(!Array.isArray(replays) && Array.isArray(replays.runs));
    assert.ok(!Array.isArray(runs) && Array.isArray(runs.runs));
  },
);
