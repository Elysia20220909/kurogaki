// #167 property tests: ownership.ts (hostNeedsOwnership, canonicalIP, allowCandidateRule,
// allowRuleEnableRefusal), mock handler PUT /intercept-rules/{rid} vs toggle parity,
// and containment.ts (candidateOutcome, canProposeAllowRule).
// Run: `node --test "src/lib/mock/ownership.pbt.test.mjs"` (from web/)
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
const { allowCandidateRule, allowRuleEnableRefusal, canonicalIP, hostNeedsOwnership } = await import("./ownership.ts");
const { COOLING_DENIAL_REASON, candidateOutcome, canProposeAllowRule } = await import("../containment.ts");

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}

function randInt(rng, n) {
  return rng() % n;
}

function ipv4NeedsOwnershipOracle(a, b, c, d) {
  const exempt =
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 0 && b === 0 && c === 0 && d === 0);
  return !exempt;
}

test("#167 PBT (1): hostNeedsOwnership matches Go db.HostNeedsOwnership rules for random IPv4, IPv4-mapped IPv6, IPv6, and names", () => {
  const rng = makeRng(16701);

  // Random IPv4 + IPv4-mapped IPv6 (dotted & hex) + port/bracket/trailing-dot/whitespace variants.
  for (let i = 0; i < 300; i++) {
    let a, b, c, d;
    switch (i % 9) {
      case 0:
        [a, b, c, d] = [0, 0, 0, 0];
        break;
      case 1:
        // 0.x.y.z with non-zero remainder: NOT unspecified -> needs ownership (public).
        [a, b, c, d] = [0, randInt(rng, 256), randInt(rng, 256), 1 + randInt(rng, 255)];
        break;
      case 2:
        [a, b, c, d] = [10, randInt(rng, 256), randInt(rng, 256), randInt(rng, 256)];
        break;
      case 3:
        [a, b, c, d] = [172, 16 + randInt(rng, 16), randInt(rng, 256), randInt(rng, 256)];
        break;
      case 4:
        [a, b, c, d] = [192, 168, randInt(rng, 256), randInt(rng, 256)];
        break;
      case 5:
        [a, b, c, d] = [127, randInt(rng, 256), randInt(rng, 256), randInt(rng, 256)];
        break;
      case 6:
        [a, b, c, d] = [169, 254, randInt(rng, 256), randInt(rng, 256)];
        break;
      case 7:
        [a, b, c, d] = [172, randInt(rng, 2) === 0 ? randInt(rng, 16) : 32 + randInt(rng, 224), randInt(rng, 256), randInt(rng, 256)];
        break;
      default:
        [a, b, c, d] = [randInt(rng, 256), randInt(rng, 256), randInt(rng, 256), randInt(rng, 256)];
        break;
    }

    const v4 = `${a}.${b}.${c}.${d}`;
    const want = ipv4NeedsOwnershipOracle(a, b, c, d);
    assert.equal(hostNeedsOwnership(v4), want, `v4 ${v4}`);
    assert.equal(hostNeedsOwnership(`${v4}:${1 + randInt(rng, 65535)}`), want, `v4:port ${v4}`);

    // IPv4-mapped IPv6 must produce the exact same decision as a.b.c.d.
    const mappedDot = `::ffff:${v4}`;
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    const mappedHex = `::FFFF:${hi}:${lo}`;
    const mappedFull = `0:0:0:0:0:ffff:${v4}`;
    assert.equal(hostNeedsOwnership(mappedDot), want, mappedDot);
    assert.equal(hostNeedsOwnership(`[${mappedDot}]:443`), want, `[${mappedDot}]:443`);
    assert.equal(hostNeedsOwnership(mappedHex), want, mappedHex);
    assert.equal(hostNeedsOwnership(mappedFull), want, mappedFull);
  }

  // Random IPv6 (unspecified, loopback, ULA fc00::/7, link-local fe80::/10, site-local fec0::, multicast, global).
  for (let i = 0; i < 200; i++) {
    const words = Array.from({ length: 8 }, () => randInt(rng, 0x10000));
    switch (i % 7) {
      case 0:
        words.fill(0); // ::
        break;
      case 1:
        words.fill(0);
        words[7] = 1; // ::1
        break;
      case 2:
        words[0] = 0xfc00 | randInt(rng, 0x200); // ULA fc00::/7
        break;
      case 3:
        words[0] = 0xfe80 | randInt(rng, 0x40); // link-local fe80::/10
        break;
      case 4:
        words[0] = 0xfec0 | randInt(rng, 0x40); // site-local (NOT exempt)
        break;
      case 5:
        words[0] = 0xff00 | randInt(rng, 0x100); // multicast (NOT exempt)
        break;
      default:
        words[0] = 0x2001; // global
        break;
    }
    const isV4Mapped = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff;
    if (isV4Mapped) continue;

    const full = words.map((w) => w.toString(16)).join(":");
    const isZero = words.every((w) => w === 0);
    const isLoop = words.slice(0, 7).every((w) => w === 0) && words[7] === 1;
    const isULA = (words[0] & 0xfe00) === 0xfc00;
    const isLinkLocal = (words[0] & 0xffc0) === 0xfe80;
    const want = !(isZero || isLoop || isULA || isLinkLocal);
    assert.equal(hostNeedsOwnership(full), want, full);
    assert.equal(hostNeedsOwnership(`[${full}]:8080`), want, `[${full}]:8080`);
  }

  // Integer / hex IPv4 spellings always require ownership; reserved suffixes and single labels never do.
  const reserved = [".localhost", ".test", ".example", ".invalid", ".internal", ".home.arpa"];
  for (let i = 0; i < 100; i++) {
    const dec = String(randInt(rng, 0x7fffffff));
    const hex = `0x${randInt(rng, 0x7fffffff).toString(16)}`;
    assert.equal(hostNeedsOwnership(dec), true, `decimal ${dec}`);
    assert.equal(hostNeedsOwnership(hex), true, `hex ${hex}`);

    const label = `svc${i}a`;
    assert.equal(hostNeedsOwnership(label), false, `single label ${label}`);
    const suf = reserved[i % reserved.length];
    const mixed = `${label.toUpperCase()}${suf.toUpperCase()}.`;
    assert.equal(hostNeedsOwnership(mixed), false, `reserved ${mixed}`);
    assert.equal(hostNeedsOwnership(`${label}.public${i}.com.`), true, `public domain`);
  }
});

test("#167 PBT (2): canonicalIP matches RFC 5952 / netip.Addr.String() and is idempotent", () => {
  const rng = makeRng(16702);

  for (let i = 0; i < 250; i++) {
    // Generate random 8-word IPv6 with varying zero runs and leading-zero uppercase spellings.
    const words = Array.from({ length: 8 }, () => (randInt(rng, 3) === 0 ? 0 : randInt(rng, 0x10000)));
    if (i % 5 === 0) {
      // Force IPv4-mapped form.
      words.fill(0, 0, 5);
      words[5] = 0xffff;
    }
    const expanded = words
      .map((w) => {
        const s = w.toString(16).padStart(1 + randInt(rng, 4), "0");
        return randInt(rng, 2) === 0 ? s.toUpperCase() : s;
      })
      .join(":");
    const got = canonicalIP(expanded);
    assert.ok(got !== null, `expanded ${expanded} failed to parse`);
    // Idempotence: canonicalIP(canonicalIP(x)) === canonicalIP(x)
    assert.equal(canonicalIP(got), got, `not idempotent for ${expanded} -> ${got}`);
    // Lowercase only.
    assert.equal(got, got.toLowerCase(), `not lowercase: ${got}`);

    const isV4Mapped = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff;
    if (isV4Mapped) {
      const want = `::ffff:${words[6] >> 8}.${words[6] & 0xff}.${words[7] >> 8}.${words[7] & 0xff}`;
      assert.equal(got, want, `v4-mapped ${expanded}`);
    } else {
      // Check longest zero run (>=2) rule.
      let bestStart = -1;
      let bestLen = 0;
      for (let idx = 0; idx < 8; ) {
        let j = idx;
        while (j < 8 && words[j] === 0) j++;
        if (j - idx >= 2 && j - idx > bestLen) {
          bestStart = idx;
          bestLen = j - idx;
        }
        idx = j > idx ? j : idx + 1;
      }
      if (bestStart >= 0) {
        assert.ok(got.includes("::"), `missing :: for ${expanded} -> ${got}`);
        assert.equal(got.split("::").length, 2, `multiple :: in ${got}`);
      } else {
        assert.ok(!got.includes("::"), `unexpected :: in ${expanded} -> ${got}`);
      }
    }
  }
});

test("#167 PBT (3): PUT /intercept-rules/{rid} and toggle agree on enablement across random candidate rules", async () => {
  const rng = makeRng(16703);
  const rulesPath = "/tasks/t-acme-api/intercept-rules";
  const cases = [
    { kind: "exact_domain", pattern: "pub.example.com" },
    { kind: "exact_domain", pattern: "api.internal" },
    { kind: "exact_domain", pattern: "svc.localhost" },
    { kind: "exact_domain", pattern: "shop.test" },
    { kind: "exact_ip", pattern: "203.0.113.42" },
    { kind: "exact_ip", pattern: "10.20.30.40" },
    { kind: "exact_ip", pattern: "0.1.2.3" },
    { kind: "exact_ip", pattern: "::ffff:192.168.1.9" },
    { kind: "exact_ip", pattern: "::ffff:8.8.4.4" },
    { kind: "exact_url", pattern: "https://pub.example.org/login" },
    { kind: "exact_url", pattern: "http://127.0.0.1:8080/health" },
    { kind: "exact_url", pattern: "https://db.internal/api" },
  ];

  // The mock creates rules only as allow-rule candidates from a denied connection (#150). Make one,
  // then rewrite it (still disabled, which is never refused) into each case before enabling it.
  const { events } = await mockHandle("GET", "/tasks/t-acme-api/containment");
  const denied = events.find((event) => event.target === "login.example.org");
  const { rule } = await mockHandle("POST", `/tasks/t-acme-api/containment/${denied.id}/allow-candidate`, "{}");
  const rulePath = `${rulesPath}/${rule.id}`;
  const refusedMessage = /所有を確かめて/;

  // Shuffle the cases with the seeded generator so the order varies by seed, not by hand.
  const order = cases.map((_, i) => i);
  for (let i = order.length - 1; i > 0; i--) {
    const j = randInt(rng, i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  for (const i of order) {
    const tc = cases[i];
    const saved = { action: "allow", kind: tc.kind, pattern: tc.pattern, note: `pbt-${i}` };
    await mockHandle("PUT", rulePath, JSON.stringify({ ...saved, enabled: false }));
    const wantRefused = allowRuleEnableRefusal({ enabled: true, action: "allow", kind: tc.kind, pattern: tc.pattern }) !== undefined;

    let toggleRefused = false;
    try {
      await mockHandle("POST", `${rulePath}/toggle`, JSON.stringify({ enabled: true }));
    } catch (err) {
      assert.match(err.message, refusedMessage, `toggle failed for another reason: ${tc.kind} ${tc.pattern}`);
      toggleRefused = true;
    }
    if (!toggleRefused) {
      // Turn back off before checking PUT.
      await mockHandle("POST", `${rulePath}/toggle`, JSON.stringify({ enabled: false }));
    }

    let putRefused = false;
    try {
      await mockHandle(
        "PUT",
        rulePath,
        JSON.stringify({ ...saved, enabled: true, note: `pbt-put-${randInt(rng, 1000)}` }),
      );
    } catch (err) {
      assert.match(err.message, refusedMessage, `PUT failed for another reason: ${tc.kind} ${tc.pattern}`);
      putRefused = true;
    }

    assert.equal(toggleRefused, wantRefused, `toggle refusal mismatch for ${tc.kind} ${tc.pattern}`);
    assert.equal(putRefused, toggleRefused, `PUT vs toggle mismatch for ${tc.kind} ${tc.pattern}`);
    // A refused enable leaves the rule disabled; an accepted one is switched back off for the next case.
    const stored = (await mockHandle("GET", rulesPath)).rules.find((r) => r.id === rule.id);
    assert.equal(stored.enabled, !putRefused, `stored state after PUT for ${tc.kind} ${tc.pattern}`);
    if (stored.enabled) await mockHandle("POST", `${rulePath}/toggle`, JSON.stringify({ enabled: false }));
  }
  await mockHandle("DELETE", rulePath);
});

test("#167 PBT (4) & (5): candidateOutcome and canProposeAllowRule properties", () => {
  const rng = makeRng(16704);

  // (4) candidateOutcome: created=false & enabled=true -> "enabled" (never "exists" or "created").
  for (const created of [false, true]) {
    for (const enabled of [false, true]) {
      const out = candidateOutcome({ created, rule: { enabled } });
      if (created) assert.equal(out, "created");
      else if (enabled) assert.equal(out, "enabled");
      else assert.equal(out, "exists");
    }
  }

  // (5) canProposeAllowRule: .onion (any case / trailing dot / spaces) and cooling denials -> always false.
  const kinds = ["http", "socks5", "guard", "quarantine"];
  const onionForms = ["onion", "ONION", "abc.onion", "SUB.EX.ONION.", "  foo.OnIoN.  "];
  for (let i = 0; i < 150; i++) {
    const kind = kinds[randInt(rng, kinds.length)];
    const onion = onionForms[randInt(rng, onionForms.length)];
    assert.equal(
      canProposeAllowRule({ kind, target: onion, reason: `reason-${i}` }),
      false,
      `onion ${onion} (${kind}) must return false`,
    );

    const normalTarget = `host-${i}.example.com`;
    assert.equal(
      canProposeAllowRule({ kind, target: normalTarget, reason: COOLING_DENIAL_REASON }),
      false,
      `cooling denial (${kind}) must return false`,
    );

    const allowConn = kind === "http" || kind === "socks5";
    assert.equal(
      canProposeAllowRule({ kind, target: normalTarget, reason: `blocked-${i}` }),
      allowConn,
      `normal denial (${kind}) expected ${allowConn}`,
    );

    // allowCandidateRule also rejects any .onion variant.
    if (allowConn) {
      assert.throws(() => allowCandidateRule({ kind, target: onion.trim() }), /候補にできません/);
    }
  }
});
