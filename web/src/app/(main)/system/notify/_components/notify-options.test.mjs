// 通知オプション（隔離・冷却のミュート）と送信記録のバッジ判定を、DOM なしで確かめる。
// 実行: `node --test "src/**/*.test.mjs"`（web ディレクトリで）
import assert from "node:assert/strict";
import test from "node:test";

import { buildChannelFilter, emptyForm, formFromChannel } from "./channel-fields.ts";
import { deliveryRowMeta, isContainmentEvent } from "./delivery-meta.ts";

test("new channels keep containment notices on by default", () => {
  const form = emptyForm("dingtalk");
  assert.equal(form.muteContainment, false);
  const filter = buildChannelFilter(form);
  assert.equal(filter.mute_containment, false);
});

test("turning off containment notices maps to filter.mute_containment=true and round-trips", () => {
  const form = { ...emptyForm("webhook"), minSeverity: "high", muteContainment: true };
  const filter = buildChannelFilter(form);
  assert.equal(filter.mute_containment, true);
  assert.equal(filter.min_severity, "high");

  const loaded = formFromChannel({
    id: 1,
    name: "findings only",
    kind: "webhook",
    enabled: true,
    mode: "realtime",
    config: {},
    filter,
    rate_per_min: 0,
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    secret_keys: [],
  });
  assert.equal(loaded.muteContainment, true);

  // Old channels saved before mute_containment existed keep containment notices on.
  const legacy = formFromChannel({
    id: 2,
    name: "legacy",
    kind: "dingtalk",
    enabled: true,
    mode: "realtime",
    config: {},
    filter: { min_severity: "critical" },
    rate_per_min: 20,
    created_at: "2026-11-01T00:00:00Z",
    updated_at: "2026-11-01T00:00:00Z",
    secret_keys: [],
  });
  assert.equal(legacy.muteContainment, false);
});

test("containment deliveries use the notifyEvent badge instead of an empty severity pill", () => {
  for (const kind of ["task_quarantined", "task_cooldown"]) {
    assert.equal(isContainmentEvent(kind), true);
    const meta = deliveryRowMeta({ event_kind: kind, severity: "" });
    assert.deepEqual(meta, {
      badge: { domain: "notifyEvent", value: kind, dot: true },
      isContainment: true,
      isStatusChange: false,
    });
  }
});

test("finding deliveries keep their severity badge and status-change tag", () => {
  assert.equal(isContainmentEvent("finding_created"), false);
  assert.deepEqual(deliveryRowMeta({ event_kind: "finding_created", severity: "high" }), {
    badge: { domain: "severity", value: "high", dot: false },
    isContainment: false,
    isStatusChange: false,
  });
  assert.deepEqual(deliveryRowMeta({ event_kind: "finding_status_changed", severity: "medium" }), {
    badge: { domain: "severity", value: "medium", dot: false },
    isContainment: false,
    isStatusChange: true,
  });
  // Defensive: a non-containment row with no severity renders no blank badge.
  assert.deepEqual(deliveryRowMeta({ event_kind: "finding_created", severity: "" }), {
    badge: null,
    isContainment: false,
    isStatusChange: false,
  });
});
