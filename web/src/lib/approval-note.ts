import type { InterceptApprovalRow, InterceptAudit } from "./types";

export function approvalSource(row: Pick<InterceptApprovalRow, "decision_source" | "rule_id" | "reason">): string {
  if (row.decision_source) return row.decision_source;
  if (row.rule_id) return "rule";
  return row.reason?.startsWith("[模型]") ? "model" : "unknown";
}

export type ApprovalModelInputNoteKey = "policyNoModelInputNote" | "digestOnlyNote" | "noModelInputNote";

// モデルのレビュー入力がない理由。固定の決まりによる承認は、モデルに渡していない。
export function approvalModelInputNoteKey(
  row: Pick<InterceptApprovalRow, "decision_source" | "rule_id" | "reason">,
  audit?: Pick<InterceptAudit, "model_input_digest"> | null,
): ApprovalModelInputNoteKey {
  let key: ApprovalModelInputNoteKey = "noModelInputNote";
  if (approvalSource(row) === "policy") key = "policyNoModelInputNote";
  else if (audit?.model_input_digest) key = "digestOnlyNote";
  return key;
}
