// #159: 画面が応答の中身を読む AegisLoop / Defensive の POST 経路は、
// 任意の JSON 本文やクエリにかかわらず、書き込みフォールバックの { ok: true } を返さず
// エラー（デモ非対応）で返す。
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
function pbtp159SourceFile(specifier, parentURL) {
  if (specifier.startsWith("@/")) return path.join(src, specifier.slice(2));
  if (specifier.startsWith(".") && parentURL?.startsWith("file:") && !path.extname(specifier))
    return path.resolve(path.dirname(fileURLToPath(parentURL)), specifier);
  return null;
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const file = pbtp159SourceFile(specifier, context.parentURL);
    if (file !== null && existsSync(`${file}.ts`)) return nextResolve(pathToFileURL(`${file}.ts`).href, context);
    return nextResolve(specifier, context);
  },
});

const { mockHandle } = await import("./handler.ts");

function pbtp159Rng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function pbtp159RandToken(rng, len) {
  const alpha = "abcdefghijklmnopqrstuvwxyz0123456789-_";
  let out = "";
  for (let i = 0; i < len; i++) out += alpha[Math.floor(rng() * alpha.length)];
  return out;
}

function pbtp159RandJSON(rng, depth = 0) {
  if (depth >= 2) {
    const pick = Math.floor(rng() * 4);
    if (pick === 0) return pbtp159RandToken(rng, 6);
    if (pick === 1) return Math.floor(rng() * 1000) - 500;
    if (pick === 2) return rng() < 0.5;
    return null;
  }
  const kind = Math.floor(rng() * 3);
  if (kind === 0) {
    const obj = {};
    const count = Math.floor(rng() * 5);
    for (let i = 0; i < count; i++) {
      obj[pbtp159RandToken(rng, 4)] = pbtp159RandJSON(rng, depth + 1);
    }
    return obj;
  }
  if (kind === 1) {
    return Array.from({ length: Math.floor(rng() * 4) }, () => pbtp159RandJSON(rng, depth + 1));
  }
  return pbtp159RandJSON(rng, 2);
}

const POST_ROUTES = [
  "/closed-loop/suggest",
  "/closed-loop/evaluate",
  "/closed-loop/iterations",
  "/defensive/cases",
  "/defensive/cases/preview",
];

test("PBTP #159: AegisLoop/Defensive POST routes reject (never return {ok:true}) regardless of random JSON body or query", async () => {
  const rng = pbtp159Rng(15901);
  const calls = [];

  for (const apiPath of POST_ROUTES) {
    for (let trial = 0; trial < 12; trial++) {
      const body =
        trial === 0
          ? null
          : trial === 1
            ? "{}"
            : trial === 2
              ? "not-json"
              : JSON.stringify(pbtp159RandJSON(rng));
      const query = trial % 3 === 0 ? `?run=${pbtp159RandToken(rng, 4)}` : "";
      const fullPath = `${apiPath}${query}`;
      calls.push(
        mockHandle("POST", fullPath, body).then(
          (val) => ({ fullPath, trial, resolved: true, val }),
          (err) => ({ fullPath, trial, resolved: false, err }),
        ),
      );
    }
  }

  const outcomes = await Promise.all(calls);
  for (const o of outcomes) {
    assert.equal(
      o.resolved,
      false,
      `${o.fullPath} trial ${o.trial}: must reject instead of resolving to ${JSON.stringify(o.val)}`,
    );
    assert.ok(o.err instanceof Error, `${o.fullPath}: rejection must be Error`);
    assert.match(o.err.message, /デモモード/, `${o.fullPath}: unexpected error ${o.err.message}`);
  }
});

test(
  "PBTP #159 counterexample: sibling AegisLoop/Purple POST routes that callers read fields from still return {ok:true} fallback",
  {
    todo: "counterexample: POST /closed-loop/live-cycles (liveLoopApi.create expects {cycle,execution,retest}) and POST /exploration/findings/f-1/defense/validations (purpleApi.recordValidation expects FindingDefense) resolve to {ok:true} via web/src/lib/mock/handler.ts:2988",
  },
  async () => {
    for (const apiPath of [
      "/closed-loop/live-cycles",
      "/exploration/findings/f-1/defense/validations",
      "/exploration/findings/f-1/defense/replays",
      "/defensive/cases/1/runs",
    ]) {
      const outcome = await mockHandle("POST", apiPath, "{}").then(
        (val) => ({ resolved: true, val }),
        () => ({ resolved: false }),
      );
      if (outcome.resolved) {
        assert.notDeepEqual(outcome.val, { ok: true }, `${apiPath} fell through to {ok:true}`);
      }
    }
  },
);
