import assert from "node:assert/strict";
import fs from "node:fs";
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

// Evaluate web/next.config.mjs directly without requiring node_modules/next-intl,
// so the real shipped config (and pre-fix archive copies) can be verified cleanly.
function loadNextConfigDefault() {
  const configPath = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), "next.config.mjs");
  const raw = fs.readFileSync(configPath, "utf8");
  const transformed = raw
    .replace(/import\s+createNextIntlPlugin\s+from\s+["']next-intl\/plugin["'];?/, "")
    .replace(/import\s+\{\s*fileURLToPath\s*\}\s+from\s+["']node:url["'];?/, "")
    .replace(/import\.meta\.url/g, JSON.stringify(url.pathToFileURL(configPath).href))
    .replace(/export\s+default\s+/, "module.exports = ");
  const mod = { exports: null };
  const cleanEnv = { ...process.env };
  delete cleanEnv.LIMINWALL_ALLOWED_DEV_ORIGINS;
  delete cleanEnv.NEXT_EXPORT;
  delete cleanEnv.NEXT_PUBLIC_MOCK;
  const ctx = vm.createContext({
    module: mod,
    process: { env: cleanEnv },
    URL,
    fileURLToPath: url.fileURLToPath,
    createNextIntlPlugin: () => (cfg) => cfg,
  });
  vm.runInContext(transformed, ctx, { filename: configPath });
  return mod.exports;
}

// Next.js allowedDevOrigins matches hostname patterns with '*' wildcards per dot-separated label.
function matchesAllowedOriginPattern(pattern, host) {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^.]+");
  return new RegExp(`^${escaped}$`).test(host);
}

function isExpectedAllowedIPv4(a, b, c, d) {
  if (a === 127 && b === 0 && c === 0 && d === 1) return true;
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

test("PBTP #19: allowedDevOrigins matches an IPv4 a.b.c.d iff it is 127.0.0.1, 10/8, 192.168/16, or 172.16/12", () => {
  const cfg = loadNextConfigDefault();
  assert.ok(Array.isArray(cfg?.allowedDevOrigins), "allowedDevOrigins must be an array");
  const origins = cfg.allowedDevOrigins;
  const matches = (ip) => origins.some((pat) => matchesAllowedOriginPattern(pat, ip));

  const check = (a, b, c, d) => {
    const ip = `${a}.${b}.${c}.${d}`;
    const got = matches(ip);
    const want = isExpectedAllowedIPv4(a, b, c, d);
    assert.equal(got, want, `IPv4 ${ip}: matched=${got}, want=${want} (origins=${JSON.stringify(origins)})`);
  };

  // Exhaustive boundary sweeps across every 172.x octet and key private/loopback edges.
  for (let b = 0; b < 256; b++) {
    check(172, b, 0, 1);
    check(172, b, 255, 254);
  }
  for (const [a, b, c, d] of [
    [127, 0, 0, 0], [127, 0, 0, 1], [127, 0, 0, 2], [127, 0, 1, 1], [127, 255, 255, 254],
    [9, 255, 255, 255], [10, 0, 0, 0], [10, 255, 255, 255], [11, 0, 0, 1],
    [192, 167, 0, 1], [192, 168, 0, 0], [192, 168, 255, 255], [192, 169, 0, 1],
    [0, 0, 0, 0], [8, 8, 8, 8], [169, 254, 169, 254], [255, 255, 255, 255],
  ]) {
    check(a, b, c, d);
  }

  // Deterministic random IPv4 property trials across the full 0..255^4 space.
  const rng = makeLCG(1900172);
  for (let i = 0; i < 1000; i++) {
    const a = Math.floor(rng() * 256);
    const b = Math.floor(rng() * 256);
    const c = Math.floor(rng() * 256);
    const d = Math.floor(rng() * 256);
    check(a, b, c, d);
  }
});
