// 送信記録の 1 行に表示するバッジを、イベントの種類から決める純粋関数。
// 隔離・冷却の通知（task_quarantined / task_cooldown）は深刻度を持たないため、
// 空の深刻度バッジを出さず、専用の通知バッジ（notifyEvent）で脆弱性と見分ける。
export type ContainmentEventKind = "task_quarantined" | "task_cooldown";

export type DeliveryBadge =
  | { domain: "notifyEvent"; value: ContainmentEventKind; dot: true }
  | { domain: "severity"; value: string; dot: false };

export interface DeliveryRowMeta {
  badge: DeliveryBadge | null;
  isContainment: boolean;
  isStatusChange: boolean;
}

export const DELIVERY_EVENT_KINDS = [
  "finding_created",
  "finding_status_changed",
  "task_quarantined",
  "task_cooldown",
] as const;

export function isContainmentEvent(kind: string): kind is ContainmentEventKind {
  return kind === "task_quarantined" || kind === "task_cooldown";
}

export function deliveryRowMeta(d: { event_kind: string; severity: string }): DeliveryRowMeta {
  if (isContainmentEvent(d.event_kind)) {
    return {
      badge: { domain: "notifyEvent", value: d.event_kind, dot: true },
      isContainment: true,
      isStatusChange: false,
    };
  }
  return {
    badge: d.severity ? { domain: "severity", value: d.severity, dot: false } : null,
    isContainment: false,
    isStatusChange: d.event_kind === "finding_status_changed",
  };
}
