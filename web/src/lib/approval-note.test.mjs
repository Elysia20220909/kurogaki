import assert from "node:assert/strict";
import test from "node:test";
import { approvalModelInputNoteKey, approvalSource } from "./approval-note.ts";

test("policy rows always show policyNoModelInputNote even when model_input_digest is present", () => {
  const policyRow = { decision_source: "policy", rule_id: null, reason: "常に承認が必要です" };
  assert.equal(approvalSource(policyRow), "policy");
  assert.equal(
    approvalModelInputNoteKey(policyRow, { model_input_digest: "sha256:deadbeef" }),
    "policyNoModelInputNote",
  );
  assert.equal(approvalModelInputNoteKey(policyRow, null), "policyNoModelInputNote");
});

test("non-policy rows show digestOnlyNote when model_input_digest is present, otherwise noModelInputNote", () => {
  const modelRow = { decision_source: "model", rule_id: null, reason: "[模型] 確認" };
  assert.equal(approvalModelInputNoteKey(modelRow, { model_input_digest: "sha256:abc" }), "digestOnlyNote");
  assert.equal(approvalModelInputNoteKey(modelRow, {}), "noModelInputNote");
  assert.equal(approvalModelInputNoteKey({ rule_id: 1, reason: "rule" }, null), "noModelInputNote");
});
