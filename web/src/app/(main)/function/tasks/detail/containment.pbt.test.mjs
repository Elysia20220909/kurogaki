// #162 (3cf4526) property test for the containment history row (containment.tsx):
//   (1) for any time (epoch ms) and any time zone, the row's time is DATE_LOCALE's "MM/DD HH:mm:ss"
//       with no AM/PM, and its fields are that instant in that zone;
//   (2) the kind label is the fixed label for the 4 known kinds and the input itself for any other
//       string, without throwing.
// The component is a client component (React, next/link), so it cannot be imported here. The test
// reads the two expressions the row renders straight from the source, with the helpers they call,
// and evaluates them: it checks the code that ships, not a copy.
// Run: `node --test "src/app/(main)/function/tasks/detail/containment.pbt.test.mjs"` (from web/)

import { DATE_LOCALE } from "../../../../../i18n/config.ts";
import { containmentKindLabel } from "../../../../../lib/containment.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./containment.tsx", import.meta.url), "utf8");

// Strip the TypeScript annotations the helpers use, so they evaluate as JavaScript.
const strip = (code) => code.replace(/:\s*Record<string,\s*string>/g, "").replace(/\((\w+):\s*string\)/g, "($1)");

function helper(re) {
  const m = source.match(re);
  return m ? strip(m[0]) : "";
}

const helpers = [
  helper(/const kindLabels[^=]*=\s*\{[\s\S]*?\n\};/),
  helper(/function eventTime\(iso: string\) \{[\s\S]*?\n\}/),
].join("\n");
const timeExpr = source.match(/<time dateTime=\{item\.time\}>\{(.+?)\}<\/time>/)?.[1];
const kindExpr = source.match(/\{([^{}]+)\} \{item\.target\}/)?.[1];

test("the row's time and kind expressions are found in containment.tsx", () => {
  assert.ok(timeExpr, "the <time> expression of the history row");
  assert.ok(kindExpr, "the kind expression of the history row");
});

const render = new Function(
  "DATE_LOCALE",
  "containmentKindLabel",
  `${helpers}\nreturn (item) => [${timeExpr}, ${kindExpr}];`,
)(DATE_LOCALE, containmentKindLabel);

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}

const ZONES = [
  "UTC",
  "Asia/Tokyo",
  "America/New_York",
  "America/Los_Angeles",
  "Europe/London",
  "Asia/Kolkata",
  "Australia/Lord_Howe",
  "Pacific/Chatham",
  "America/St_Johns",
];

test("#162 PBT (1): the row time is MM/DD HH:mm:ss in any time zone, with no AM/PM", () => {
  const rng = makeRng(16201);
  const savedTZ = process.env.TZ;
  try {
    for (let i = 0; i < 400; i++) {
      const zone = ZONES[rng() % ZONES.length];
      process.env.TZ = zone;
      // Any instant from 1970 to 2100, at millisecond resolution.
      const ms = (rng() * 1000 + (rng() % 1000)) % 4102444800000;
      const iso = new Date(ms).toISOString();
      const [shown] = render({ time: iso, kind: "http", target: "x", reason: "y" });

      assert.equal(typeof shown, "string", `${iso} @ ${zone}`);
      assert.match(shown, /^\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/, `${iso} @ ${zone}: ${shown}`);
      assert.doesNotMatch(shown, /AM|PM|午前|午後/i, `${iso} @ ${zone}`);

      const parts = Object.fromEntries(
        new Intl.DateTimeFormat("en-US", {
          timeZone: zone,
          month: "2-digit",
          day: "2-digit",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
          hourCycle: "h23",
        })
          .formatToParts(new Date(ms))
          .map((p) => [p.type, p.value]),
      );
      const want = `${parts.month}/${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
      assert.equal(shown, want, `${iso} @ ${zone}`);
    }
  } finally {
    if (savedTZ === undefined) delete process.env.TZ;
    else process.env.TZ = savedTZ;
  }
});

const KNOWN = { http: "HTTP", socks5: "SOCKS5", guard: "ツールの呼び出し", quarantine: "隔離" };

test("#162 PBT (2): known kinds get their label, any other string is shown as is", () => {
  const rng = makeRng(16202);
  for (const [kind, label] of Object.entries(KNOWN)) {
    assert.equal(render({ time: "2026-12-01T00:00:00Z", kind })[1], label, kind);
  }
  const alphabet = "abcxyzHTTPsocks5_-./:隔離 0123456789";
  for (let i = 0; i < 500; i++) {
    let kind = "";
    for (let n = rng() % 12; n > 0; n--) kind += alphabet[rng() % alphabet.length];
    if (Object.hasOwn(KNOWN, kind) || kind in Object.prototype) continue;
    let shown;
    assert.doesNotThrow(() => {
      shown = render({ time: "2026-12-01T00:00:00Z", kind })[1];
    }, kind);
    assert.equal(shown, kind, `unknown kind ${JSON.stringify(kind)}`);
  }
});

test("#162 PBT (2, counterexample): kinds named like Object.prototype members are shown as is", () => {
  for (const kind of ["constructor", "toString", "hasOwnProperty", "valueOf", "__proto__"]) {
    assert.equal(render({ time: "2026-12-01T00:00:00Z", kind })[1], kind, kind);
  }
});
