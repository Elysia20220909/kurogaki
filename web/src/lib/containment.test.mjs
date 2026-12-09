import assert from "node:assert/strict";
import test from "node:test";
import { canProposeAllowRule, candidateOutcome, COOLING_DENIAL_REASON, containmentKindLabel } from "./containment.ts";

const denial = (target, reason = "許可ルールによる拒否", kind = "http") => ({ kind, target, reason });

test("a denied connection can become an allow-rule candidate", () => {
  assert.equal(canProposeAllowRule(denial("tracker.example.net")), true);
  assert.equal(canProposeAllowRule(denial("198.51.100.23", "許可ルールによる拒否", "socks5")), true);
});

test("records a candidate cannot help offer no button", () => {
  // ツールの拒否と、読めない接続先は、接続先を名指さない。
  assert.equal(canProposeAllowRule(denial("bash", "モデル判定による拒否", "guard")), false);
  assert.equal(canProposeAllowRule(denial("(invalid)")), false);
  // 冷却中は、許可ルールがあっても接続を断る。
  assert.equal(canProposeAllowRule(denial("tracker.example.net", COOLING_DENIAL_REASON)), false);
  // .onion は、サーバーがいつも 400 で断る（torpolicy.HostIsOnion）。
  for (const target of ["abc.onion", "ABC.Onion.", "onion"]) {
    assert.equal(canProposeAllowRule(denial(target)), false, target);
  }
  assert.equal(canProposeAllowRule(denial("onion.example.com")), true, "a name that only contains onion");
});

test("an existing enabled rule is reported as enabled, not as something to enable", () => {
  assert.equal(candidateOutcome({ created: true, rule: { enabled: false } }), "created");
  assert.equal(candidateOutcome({ created: false, rule: { enabled: false } }), "exists");
  assert.equal(candidateOutcome({ created: false, rule: { enabled: true } }), "enabled");
});

test("containmentKindLabel formats known kinds and never returns Object.prototype properties", () => {
  assert.equal(containmentKindLabel("http"), "HTTP");
  assert.equal(containmentKindLabel("socks5"), "SOCKS5");
  assert.equal(containmentKindLabel("guard"), "ツールの呼び出し");
  assert.equal(containmentKindLabel("quarantine"), "隔離");
  assert.equal(containmentKindLabel("custom_kind"), "custom_kind");
  for (const protoKey of ["constructor", "toString", "__proto__", "valueOf", "hasOwnProperty"]) {
    const label = containmentKindLabel(protoKey);
    assert.equal(typeof label, "string", protoKey);
    assert.equal(label, protoKey, protoKey);
  }
});
