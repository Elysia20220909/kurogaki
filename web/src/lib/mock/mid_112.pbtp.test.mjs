// #112: Mock のプレビューが /aegis/overview・/purple/overview・/exploration/findings/{id}/defense・/notify/meta
// について、任意のクエリや finding ID でも画面が読む構造（必要なキーを持つオブジェクト。{} や [] ではない）と
// 既知の defense state を返すことを乱数で確かめる。
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
function pbtp112SourceFile(specifier, parentURL) {
  if (specifier.startsWith("@/")) return path.join(src, specifier.slice(2));
  if (specifier.startsWith(".") && parentURL?.startsWith("file:") && !path.extname(specifier))
    return path.resolve(path.dirname(fileURLToPath(parentURL)), specifier);
  return null;
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const file = pbtp112SourceFile(specifier, context.parentURL);
    if (file !== null && existsSync(`${file}.ts`)) return nextResolve(pathToFileURL(`${file}.ts`).href, context);
    return nextResolve(specifier, context);
  },
});

const { mockHandle } = await import("./handler.ts");

function pbtp112Rng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function pbtp112RandInt(rng, min, max) {
  return min + Math.floor(rng() * (max - min + 1));
}

function pbtp112RandToken(rng, len) {
  const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
  let out = "";
  for (let i = 0; i < len; i++) out += alpha[Math.floor(rng() * alpha.length)];
  return out;
}

function pbtp112IsPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

const KNOWN_DEFENSE_STATES = new Set(["unplanned", "untested", "current", "stale"]);
const PURPLE_STAT_KEYS = [
  "total_findings",
  "planned",
  "validated",
  "needs_revalidation",
  "detected",
  "missed",
  "blocked",
  "replayed",
  "replay_passed",
  "replay_needs_revalidation",
  "execution_total",
  "execution_detected",
  "execution_missed",
  "execution_blocked",
  "execution_inconclusive",
];

test("PBTP #112: GET /exploration/findings/{id}/defense returns known state and full shape for arbitrary finding IDs", async () => {
  const rng = pbtp112Rng(11201);
  const ids = [
    "f-1",
    "f-2",
    "0",
    "999999",
    "missing-finding",
    encodeURIComponent("脆弱性-1"),
    ...Array.from({ length: 44 }, () => pbtp112RandToken(rng, pbtp112RandInt(rng, 1, 16))),
  ];

  const results = await Promise.all(
    ids.map(async (id, i) => {
      const query = i % 3 === 0 ? `?t=${pbtp112RandInt(rng, 1, 9999)}` : "";
      return { id, res: await mockHandle("GET", `/exploration/findings/${id}/defense${query}`) };
    }),
  );

  for (const { id, res } of results) {
    assert.ok(pbtp112IsPlainObject(res), `id=${id}: expected plain object, got ${JSON.stringify(res)}`);
    assert.ok(KNOWN_DEFENSE_STATES.has(res.state), `id=${id}: unknown defense state ${JSON.stringify(res.state)}`);
    assert.ok(res.plan === null || pbtp112IsPlainObject(res.plan), `id=${id}: invalid plan ${JSON.stringify(res.plan)}`);
    assert.ok(Array.isArray(res.validations), `id=${id}: validations must be array`);
    assert.equal(typeof res.evidence_version, "number", `id=${id}: evidence_version must be number`);
    assert.equal(typeof res.source_fingerprint, "string", `id=${id}: source_fingerprint must be string`);
  }
});

test("PBTP #112: GET /purple/overview preserves stats shape, pagination bounds, and partition invariants for random page/limit", async () => {
  const rng = pbtp112Rng(11202);
  const queries = [
    "",
    "?page=0&limit=0",
    "?page=-5&limit=-10",
    "?page=abc&limit=xyz",
    "?page=1&limit=500",
    "?page=999&limit=10",
    ...Array.from({ length: 24 }, () => {
      const p = pbtp112RandInt(rng, -2, 12);
      const l = pbtp112RandInt(rng, -5, 130);
      return `?page=${p}&limit=${l}`;
    }),
  ];

  const responses = await Promise.all(
    queries.map(async (q) => ({ q, res: await mockHandle("GET", `/purple/overview${q}`) })),
  );

  for (const { q, res } of responses) {
    assert.ok(pbtp112IsPlainObject(res), `${q}: expected object`);
    assert.ok(pbtp112IsPlainObject(res.stats), `${q}: missing stats object`);
    for (const k of PURPLE_STAT_KEYS) {
      assert.equal(typeof res.stats[k], "number", `${q}: stats.${k}`);
    }
    assert.equal(res.total, res.stats.total_findings, `${q}: total matches stats.total_findings`);
    assert.ok(res.page >= 1, `${q}: page >= 1`);
    assert.ok(res.limit >= 1 && res.limit <= 100, `${q}: limit clamped to 1..100, got ${res.limit}`);
    assert.ok(Array.isArray(res.items), `${q}: items is array`);

    const expectedLen = Math.max(0, Math.min(res.limit, res.total - (res.page - 1) * res.limit));
    assert.equal(res.items.length, expectedLen, `${q}: items length`);
    for (const item of res.items) {
      assert.ok(KNOWN_DEFENSE_STATES.has(item.state), `${q}: item.state=${item.state}`);
      assert.equal(typeof item.finding_id, "string", `${q}: item.finding_id`);
      assert.ok(!Number.isNaN(Date.parse(item.updated_at)), `${q}: item.updated_at`);
    }
  }

  // Partition invariant across random page sizes: union of all pages covers every finding exactly once.
  const total = responses[0].res.total;
  for (const pageSize of [3, 5, 7]) {
    const pages = Math.max(1, Math.ceil(total / pageSize));
    const allPages = await Promise.all(
      Array.from({ length: pages }, (_, i) => mockHandle("GET", `/purple/overview?page=${i + 1}&limit=${pageSize}`)),
    );
    const ids = allPages.flatMap((p) => p.items.map((it) => it.finding_id));
    assert.equal(ids.length, total, `limit=${pageSize}: total items across pages`);
    assert.equal(new Set(ids).size, total, `limit=${pageSize}: unique finding_ids across pages`);
  }
});

test("PBTP #112: GET /aegis/overview and /notify/meta always return structured screen shapes with arbitrary query strings", async () => {
  const rng = pbtp112Rng(11203);
  const queries = ["", ...Array.from({ length: 15 }, () => `?k=${pbtp112RandToken(rng, 5)}&n=${pbtp112RandInt(rng, 0, 999)}`)];

  const [overviews, metas] = await Promise.all([
    Promise.all(queries.map((q) => mockHandle("GET", `/aegis/overview${q}`))),
    Promise.all(queries.map((q) => mockHandle("GET", `/notify/meta${q}`))),
  ]);

  for (const ov of overviews) {
    assert.ok(pbtp112IsPlainObject(ov), "overview must be plain object");
    for (const [area, keys] of Object.entries({
      offensive: ["tasks", "active_tasks", "findings", "assets"],
      defensive: ["cases", "active_runs", "sources", "observed_events"],
      closed_loop: ["cycles"],
    })) {
      assert.ok(pbtp112IsPlainObject(ov[area]), `overview.${area} must be object`);
      for (const k of keys) {
        assert.equal(typeof ov[area][k], "number", `overview.${area}.${k}`);
        assert.ok(ov[area][k] >= 0, `overview.${area}.${k} >= 0`);
      }
    }
    assert.ok(ov.offensive.active_tasks <= ov.offensive.tasks, "active_tasks <= tasks");
    assert.ok(!Number.isNaN(Date.parse(ov.generated_at)), "generated_at parseable");
  }

  for (const meta of metas) {
    assert.ok(pbtp112IsPlainObject(meta), "notify/meta must be plain object");
    assert.ok(Array.isArray(meta.kinds) && meta.kinds.length > 0, "kinds non-empty array");
    for (const kind of meta.kinds) {
      assert.equal(typeof kind.kind, "string");
      assert.equal(typeof kind.default_rate_per_min, "number");
      assert.ok(Array.isArray(kind.secret_keys));
    }
    assert.equal(typeof meta.enabled, "boolean");
    assert.equal(typeof meta.defaults?.digest_interval_min, "number");
    assert.ok(pbtp112IsPlainObject(meta.stats), "notify/meta.stats must be object");
    for (const k of ["channels", "channels_on", "pending", "failed", "sent_today", "backlog_age_ms"]) {
      assert.equal(typeof meta.stats[k], "number", `stats.${k}`);
    }
    assert.ok(meta.stats.channels_on <= meta.stats.channels, "channels_on <= channels");
  }
});
