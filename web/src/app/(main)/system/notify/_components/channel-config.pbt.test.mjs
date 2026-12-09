// #208 property (1): channelConfigForUpdate returns undefined if and only if
// (editing.config_unreadable === true) && (form.kind === editing.kind) &&
// (buildChannelConfig(form) deep-equals buildChannelConfig(formFromChannel(editing))).
// Otherwise it returns buildChannelConfig(form); readable channels always send masked values too.
// Run: `node --test "src/app/(main)/system/notify/_components/channel-config.pbt.test.mjs"` (from web/)
import assert from "node:assert/strict";
import test from "node:test";

import {
  CHANNEL_FIELDS,
  buildChannelConfig,
  channelConfigForUpdate,
  formFromChannel,
} from "./channel-fields.ts";

const KINDS = Object.keys(CHANNEL_FIELDS);

function makeRng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
}

function randFieldValue(rng, def, maskedAllowed) {
  switch (def.kind) {
    case "switch":
      return rng() % 2 === 0;
    case "number":
      return rng() % 3 === 0 ? "" : String(1 + (rng() % 65535));
    case "kv":
      return rng() % 2 === 0 ? "" : `X-K-${rng() % 10}=v${rng() % 100}\nX-Two=2`;
    case "list":
      return rng() % 2 === 0 ? "" : `a${rng() % 10}@example.test, b@example.test`;
    case "select":
      return def.options?.[rng() % def.options.length]?.value ?? "POST";
    case "password":
      if (maskedAllowed && rng() % 2 === 0) return `__masked__${(rng() % 9999).toString(16)}`;
      return rng() % 2 === 0 ? "" : `tok-${rng() % 10000}`;
    default:
      if (maskedAllowed && rng() % 3 === 0) return `__masked__${(rng() % 9999).toString(16)}`;
      return rng() % 2 === 0 ? "" : ` https://example.test/p/${rng() % 1000} `;
  }
}

function randomChannel(rng, id) {
  const kind = KINDS[rng() % KINDS.length];
  const unreadable = rng() % 2 === 0;
  const config = {};
  if (!unreadable) {
    for (const def of CHANNEL_FIELDS[kind]) {
      if (rng() % 3 !== 0) {
        config[def.key] = randFieldValue(rng, def, true);
      }
    }
  }
  return {
    id,
    name: `ch-${id}`,
    kind,
    enabled: rng() % 2 === 0,
    mode: rng() % 2 === 0 ? "realtime" : "digest",
    config,
    filter: {},
    rate_per_min: rng() % 60,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    secret_keys: [],
    config_unreadable: unreadable,
  };
}

test("#208 PBT (1): channelConfigForUpdate 3-condition iff property across all kinds and random edits", () => {
  const rng = makeRng(20801);

  for (let iter = 0; iter < 400; iter++) {
    const editing = randomChannel(rng, iter + 1);
    const form = formFromChannel(editing);

    // Random non-config metadata edits (must NEVER alone cause unreadable untouched config to be sent).
    if (rng() % 2 === 0) form.name = `renamed-${iter}`;
    if (rng() % 2 === 0) form.enabled = !form.enabled;
    if (rng() % 2 === 0) form.mode = form.mode === "realtime" ? "digest" : "realtime";
    if (rng() % 2 === 0) form.ratePerMin = String(rng() % 100);
    if (rng() % 2 === 0) form.muteContainment = !form.muteContainment;

    // Optionally change kind.
    if (rng() % 4 === 0) {
      form.kind = KINDS[rng() % KINDS.length];
    }

    // Optionally mutate one or more config fields (sometimes whitespace-only so normalized value stays equal).
    const defs = CHANNEL_FIELDS[form.kind] ?? [];
    if (defs.length > 0 && rng() % 2 === 0) {
      const def = defs[rng() % defs.length];
      if (rng() % 3 === 0 && (def.kind === "text" || def.kind === "password" || def.kind === "textarea")) {
        form.config = { ...form.config, [def.key]: "   " };
      } else {
        form.config = { ...form.config, [def.key]: randFieldValue(rng, def, false) };
      }
    }

    const built = buildChannelConfig(form);
    const baseline = buildChannelConfig(formFromChannel(editing));
    const wantUndefined =
      editing.config_unreadable === true &&
      form.kind === editing.kind &&
      JSON.stringify(built) === JSON.stringify(baseline);

    const got = channelConfigForUpdate(form, editing);
    if (wantUndefined) {
      assert.equal(got, undefined, `iter ${iter} kind=${editing.kind}: expected undefined`);
    } else {
      assert.deepEqual(got, built, `iter ${iter} kind=${editing.kind}->${form.kind}: expected buildChannelConfig(form)`);
    }

    // Readable channel invariant: never returns undefined, preserves __masked__ fields untouched.
    if (!editing.config_unreadable) {
      assert.notEqual(got, undefined, `iter ${iter}: readable channel must never return undefined`);
      if (form.kind === editing.kind) {
        for (const [k, v] of Object.entries(form.config)) {
          if (typeof v === "string" && v.startsWith("__masked__")) {
            const def = defs.find((d) => d.key === k);
            if (def && def.kind !== "switch") {
              assert.equal(got[k], v, `iter ${iter}: masked field ${k} lost`);
            }
          }
        }
      }
    }
  }
});
