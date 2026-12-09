// タスクの「通信と操作の拒否」欄が、拒否の 1 件から許可ルールの候補（#150）を作れるか、作った結果をどう伝えるかを決める。

// 冷却中に断った接続の理由（server/containment.go:79 が記録する文字列そのもの）。冷却中は許可ルールに関係なく
// すべての接続を断るので、その記録から候補を作っても、同じ接続はやはり断られる。
export const COOLING_DENIAL_REASON = "冷却中の接続";

// torpolicy.HostIsOnion と同じく、.onion の名前か。どの許可ルールでも開けないので、サーバーは候補を 400 で断る。
function isOnion(target: string): boolean {
  const host = target.trim().toLowerCase().replace(/\.$/, "");
  return host === "onion" || host.endsWith(".onion");
}

type DenialRecord = { kind: string; target: string; reason: string };

// 「許可ルールの候補にする」を出してよい記録か。接続先を名指す拒否（http・socks5）のうち、候補が役に立つものだけ。
export function canProposeAllowRule(event: DenialRecord): boolean {
  if (event.kind !== "http" && event.kind !== "socks5") return false;
  if (event.target === "(invalid)" || isOnion(event.target)) return false;
  return event.reason !== COOLING_DENIAL_REASON;
}

// サーバーが記録する種類（server/containment.go、server/manager.go、server/quarantine.go）。知らない種類はそのまま出す。
// Object.prototype のプロパティ名（"constructor" や "toString" など）を誤って返さないよう Map を使う。
const kindLabels = new Map<string, string>([
  ["http", "HTTP"],
  ["socks5", "SOCKS5"],
  ["guard", "ツールの呼び出し"],
  ["quarantine", "隔離"],
]);

export function containmentKindLabel(kind: string): string {
  return kindLabels.get(kind) ?? kind;
}

// 候補を作った結果。すでに有効なルールがあれば、有効にするよう勧めず、それでも断られた理由を伝える。
export type CandidateOutcome = "created" | "exists" | "enabled";

export function candidateOutcome(result: { created: boolean; rule: { enabled: boolean } }): CandidateOutcome {
  if (result.created) return "created";
  return result.rule.enabled ? "enabled" : "exists";
}
