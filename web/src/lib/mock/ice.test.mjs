// Liminwall ICE (RFC 0009 Phase 2) モック API の形状と状態遷移テスト。
// 実行: `node --test "src/lib/mock/ice.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
function sourceFile(specifier, parentURL) {
  if (specifier.startsWith("@/")) return path.join(src, specifier.slice(2));
  if (specifier.startsWith(".") && parentURL?.startsWith("file:") && !path.extname(specifier))
    return path.resolve(path.dirname(fileURLToPath(parentURL)), specifier);
  return null;
}
registerHooks({
  resolve(specifier, context, nextResolve) {
    const file = sourceFile(specifier, context.parentURL);
    if (file !== null && existsSync(`${file}.ts`)) return nextResolve(pathToFileURL(`${file}.ts`).href, context);
    return nextResolve(specifier, context);
  },
});

const { mockHandle } = await import("./handler.ts");

test("ICE mock status, decoys, and evidence return console shapes", async () => {
  const status = await mockHandle("GET", "/ice/status");
  assert.equal(typeof status.level_tag, "string");
  assert.equal(typeof status.chain_valid, "boolean");
  assert.equal(typeof status.trusted_proxies_configured, "boolean");
  assert.equal(typeof status.untrusted_proxy_headers_seen, "number");
  assert.equal(typeof status.runner_configured, "boolean");
  assert.equal(typeof status.runner_resync_active, "boolean");
  assert.equal(typeof status.pq_evidence_configured, "boolean");
  assert.equal(typeof status.pq_evidence_source, "string");
  assert.equal(typeof status.pq_evidence_required, "boolean");
  assert.ok(Array.isArray(status.revoked_sessions));
  assert.ok(Array.isArray(status.recent_events));

  const decoys = await mockHandle("GET", "/ice/decoys");
  assert.ok(Array.isArray(decoys.decoys) && decoys.decoys.length > 0);
  assert.equal(typeof decoys.stats.decoy_hits, "number");
  assert.ok(String(decoys.fresh_canary).startsWith("liminwall_canary_"));

  const evidence = await mockHandle("GET", "/ice/evidence");
  assert.equal(typeof evidence.pq_pubkey_configured, "boolean");
  assert.ok(Array.isArray(evidence.records));
});

test("ICE mock RED ICE revoke and ABSOLUTE ICE lockdown/recover lifecycle", async () => {
  const rev = await mockHandle(
    "POST",
    "/ice/sessions/revoke",
    JSON.stringify({
      jti: "test-jti-1234",
      shadow: true,
      reason: "unit test revoke",
    }),
  );
  assert.equal(rev.ok, true);
  assert.equal(rev.level, "RED_ICE");
  assert.equal(rev.shadow, true);

  await assert.rejects(() => mockHandle("POST", "/ice/lockdown", JSON.stringify({ confirm: "NO", reason: "bad" })));

  const locked = await mockHandle("POST", "/ice/lockdown", JSON.stringify({ confirm: "LOCKDOWN", reason: "drill" }));
  assert.equal(locked.lockdown.active, true);
  assert.equal(locked.level_tag, "ABSOLUTE_ICE");
  assert.ok(locked.evidence_count >= 1);

  const ev = await mockHandle("GET", "/ice/evidence");
  assert.ok(ev.records.length >= 1);
  assert.equal(ev.records[0].encrypted, true);

  const recovered = await mockHandle(
    "POST",
    "/ice/recover",
    JSON.stringify({ confirm: "RECOVER", reason: "all clear" }),
  );
  assert.equal(recovered.lockdown.active, false);
  assert.equal(recovered.level_tag, "NORMAL");
});
