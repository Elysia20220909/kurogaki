import assert from "node:assert/strict";
import test from "node:test";

import {
  actionCost,
  canRunNodeAction,
  computeInitialInterruptRemainingMs,
  formatRatioPct,
  iceAccentMeta,
  rankBadgeClass,
} from "./game-helpers.ts";

test("iceAccentMeta maps every ICE level to distinct posture labels", () => {
  assert.match(iceAccentMeta("WHITE_ICE").label, /LEVEL 1/);
  assert.match(iceAccentMeta("BLUE_ICE").label, /LEVEL 2/);
  assert.match(iceAccentMeta("RED_ICE").label, /LEVEL 3/);
  assert.match(iceAccentMeta("BLACK_ICE").label, /LEVEL 4/);
  assert.match(iceAccentMeta("ABSOLUTE_ICE").label, /LEVEL 5/);
  assert.equal(iceAccentMeta("NORMAL").label, "NORMAL");
});

test("canRunNodeAction enforces AP, node kind, and phase guards", () => {
  const sessionNode = {
    id: "s1",
    name: "sess-1",
    kind: "session",
    role: "api",
    status: "active",
    signals: [],
    revealed: false,
    in_mirror_hall: false,
    suspicion: 0,
    blocked_this_turn: false,
    canary_tripped: false,
  };
  const taskNode = { ...sessionNode, id: "t1", name: "task-1", kind: "task" };
  const activeRun = { status: "active", phase: "COMMAND", ap: 2 };

  assert.equal(canRunNodeAction("red_ice_revoke", activeRun, sessionNode).ok, true);
  assert.equal(canRunNodeAction("red_ice_revoke", activeRun, taskNode).ok, false);
  assert.equal(canRunNodeAction("black_ice_kill", activeRun, taskNode).ok, true);
  assert.equal(canRunNodeAction("black_ice_kill", activeRun, sessionNode).ok, false);
  assert.equal(canRunNodeAction("shadow_mirror", { status: "active", phase: "COMMAND", ap: 1 }, sessionNode).ok, false);
  assert.equal(canRunNodeAction("cert_inspect", { status: "active", phase: "INTERRUPT", ap: 3 }, sessionNode).ok, false);
  assert.equal(actionCost("absolute_ice"), 0);
  assert.equal(actionCost("black_ice_kill"), 2);
  assert.equal(actionCost("black_ice_kill", ["isolated_task_launcher"]), 1);
  assert.equal(
    canRunNodeAction("black_ice_kill", { status: "active", phase: "COMMAND", ap: 1, equipped_modules: ["isolated_task_launcher"] }, taskNode).ok,
    true,
  );
  assert.equal(
    canRunNodeAction("black_ice_kill", { status: "active", phase: "COMMAND", ap: 1 }, taskNode).ok,
    false,
  );
});

test("formatRatioPct and rankBadgeClass handle edge values", () => {
  assert.equal(formatRatioPct(null), "—");
  assert.equal(formatRatioPct(undefined), "—");
  assert.equal(formatRatioPct(1), "100%");
  assert.equal(formatRatioPct(0.666), "67%");
  assert.match(rankBadgeClass("S"), /amber/);
  assert.match(rankBadgeClass("D"), /red/);
});

test("computeInitialInterruptRemainingMs honors server remaining_ms and clamps bounds", () => {
  assert.equal(computeInitialInterruptRemainingMs(18, 7500), 7500);
  assert.equal(computeInitialInterruptRemainingMs(18, 0), 0);
  assert.equal(computeInitialInterruptRemainingMs(18, -500), 0);
  assert.equal(computeInitialInterruptRemainingMs(18, 99999), 18000);
  assert.equal(computeInitialInterruptRemainingMs(15, undefined), 15000);
  assert.equal(computeInitialInterruptRemainingMs(15, Number.NaN), 15000);
});
