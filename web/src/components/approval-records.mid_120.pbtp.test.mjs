// #120: 承認の記録（web/src/components/approval-records.tsx）の詳細で、
// 出典が policy の行には policyNoModelInputNote が出て「ルールが直接判定したか…」が出ないこと、
// policy 以外の行では従来の注記の選び方（digestOnlyNote / noModelInputNote）が変わらないことを確かめる。
// クライアントコンポーネントのため、出荷するソースから source() と注記選択式を直接読み出して評価する。

import { approvalModelInputNoteKey, approvalSource } from "../lib/approval-note.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const componentSource = readFileSync(new URL("./approval-records.tsx", import.meta.url), "utf8");
const jaMessages = JSON.parse(readFileSync(new URL("../../messages/ja.json", import.meta.url), "utf8"));

function pbtp120Rng(seed) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

function pbtp120RandToken(rng, len) {
  const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_- ";
  let out = "";
  for (let i = 0; i < len; i++) out += alpha[Math.floor(rng() * alpha.length)];
  return out;
}

// Extract the shipped source(row) helper and the no-model-input AlertDescription evaluator
// directly from approval-records.tsx (supports both pre-fix inline ternary and post-fix modelInputNote).
function pbtp120BuildEvaluator(tsx) {
  const srcFnMatch = tsx.match(/function source\(row[^)]*\)\s*\{[\s\S]*?\n\}/);
  assert.ok(srcFnMatch, "source(row) function must exist in approval-records.tsx");
  const sourceFnJS = srcFnMatch[0].replace(/function source\(row[^)]*\)/, "function source(row)");

  const alertMatch = tsx.match(
    /audit\.model_input\s*\?\s*\(\s*<ModelReviewContext[\s\S]*?\)\s*:\s*\(\s*<Alert>\s*<AlertDescription>\s*\{([\s\S]*?)\}\s*<\/AlertDescription>\s*<\/Alert>\s*\)/,
  );
  assert.ok(alertMatch, "model_input fallback AlertDescription must exist in approval-records.tsx");
  const renderedExpr = alertMatch[1].trim();

  let prelude = "";
  if (renderedExpr === "modelInputNote") {
    const noteBlock = tsx.match(/((?:const|let)\s+modelInputNote\s*=[\s\S]*?)(?=\n\s*const agentName\b)/);
    assert.ok(noteBlock, "modelInputNote assignment block must exist in approval-records.tsx");
    prelude = noteBlock[1];
  }

  const evaluator = new Function(
    "approvalSource",
    "approvalModelInputNoteKey",
    `return (row, audit, t) => {\n${sourceFnJS}\n${prelude}\nreturn (${renderedExpr});\n};`,
  )(approvalSource, approvalModelInputNoteKey);
  const sourceFn = new Function("approvalSource", `return (row) => {\n${sourceFnJS}\nreturn source(row);\n};`)(
    approvalSource,
  );
  return { evaluator, sourceFn };
}

const { evaluator: pbtp120EvalNote, sourceFn: pbtp120Source } = pbtp120BuildEvaluator(componentSource);
const pbtp120T = (key) => {
  const val = jaMessages.approval?.[key];
  assert.equal(typeof val, "string", `missing ja.json approval.${key}`);
  assert.ok(val.length > 0, `empty ja.json approval.${key}`);
  return val;
};

test("PBTP #120: policy rows (without model_input_digest) always show policyNoModelInputNote and never the rule/error note", () => {
  const rng = pbtp120Rng(12001);
  assert.equal(
    typeof jaMessages.approval?.policyNoModelInputNote,
    "string",
    "ja.json must define approval.policyNoModelInputNote",
  );
  const wantPolicyNote = jaMessages.approval.policyNoModelInputNote;
  const ruleNote = jaMessages.approval.noModelInputNote;
  assert.notEqual(wantPolicyNote, ruleNote);

  for (let trial = 0; trial < 80; trial++) {
    const row = {
      id: trial + 1,
      decision_source: "policy",
      rule_id: rng() < 0.5 ? null : 1 + Math.floor(rng() * 500),
      reason:
        trial % 4 === 0
          ? ""
          : trial % 4 === 1
            ? `[模型] ${pbtp120RandToken(rng, 10)}`
            : `固定の決まり ${pbtp120RandToken(rng, 8)}`,
    };
    const audit = {
      model_input: null,
      model_input_digest: trial % 3 === 0 ? "" : undefined,
      initial_action: "ask",
    };

    assert.equal(pbtp120Source(row), "policy");
    const got = pbtp120EvalNote(row, audit, pbtp120T);
    assert.equal(got, wantPolicyNote, `trial ${trial}: expected policyNoModelInputNote`);
    assert.doesNotMatch(got, /ルールが直接判定したか/, `trial ${trial}: must not show rule-direct-decision note`);
  }
});

test("PBTP #120: non-policy rows keep digestOnlyNote vs noModelInputNote selection unchanged", () => {
  const rng = pbtp120Rng(12002);
  const nonPolicySources = ["", "rule", "model", "unknown"];

  for (let trial = 0; trial < 100; trial++) {
    const explicit = nonPolicySources[Math.floor(rng() * nonPolicySources.length)];
    const row = {
      id: trial + 1,
      decision_source: explicit,
      rule_id: rng() < 0.5 ? null : 1 + Math.floor(rng() * 500),
      reason: rng() < 0.4 ? `[模型] ${pbtp120RandToken(rng, 8)}` : pbtp120RandToken(rng, 12),
    };
    assert.notEqual(pbtp120Source(row), "policy");

    const hasDigest = rng() < 0.5;
    const audit = {
      model_input: null,
      model_input_digest: hasDigest ? `sha256:${pbtp120RandToken(rng, 16).trim() || "abc"}` : "",
    };

    const got = pbtp120EvalNote(row, audit, pbtp120T);
    const want = hasDigest ? jaMessages.approval.digestOnlyNote : jaMessages.approval.noModelInputNote;
    assert.equal(got, want, `trial ${trial} (source=${pbtp120Source(row)}, hasDigest=${hasDigest})`);
  }
});

test("PBTP #120 counterexample: policy row with non-empty audit.model_input_digest still shows policyNoModelInputNote", () => {
  const row = { id: 1, decision_source: "policy", rule_id: null, reason: "always ask" };
  const audit = { model_input: null, model_input_digest: "sha256:deadbeef" };
  const got = pbtp120EvalNote(row, audit, pbtp120T);
  assert.equal(got, jaMessages.approval.policyNoModelInputNote);
});
