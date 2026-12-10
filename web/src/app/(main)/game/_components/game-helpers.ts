import type { GameActionID, GameICELevel, GameModuleID, GameNode, GameRunState } from "@/lib/types";

export interface ICEVisualMeta {
  label: string;
  badgeClass: string;
  borderClass: string;
}

export function iceAccentMeta(level: GameICELevel): ICEVisualMeta {
  switch (level) {
    case "ABSOLUTE_ICE":
      return {
        label: "LEVEL 5 · ABSOLUTE ICE",
        badgeClass: "bg-red-700 text-white hover:bg-red-700",
        borderClass: "border-red-600/80 shadow-[0_0_24px_rgba(220,38,38,0.22)]",
      };
    case "BLACK_ICE":
      return {
        label: "LEVEL 4 · BLACK ICE",
        badgeClass: "bg-zinc-900 text-white dark:bg-zinc-100 dark:text-zinc-950",
        borderClass: "border-zinc-500/80",
      };
    case "RED_ICE":
      return {
        label: "LEVEL 3 · RED ICE",
        badgeClass: "bg-red-600 text-white hover:bg-red-600",
        borderClass: "border-red-500/70",
      };
    case "BLUE_ICE":
      return {
        label: "LEVEL 2 · BLUE ICE",
        badgeClass: "bg-blue-600 text-white hover:bg-blue-600",
        borderClass: "border-blue-500/70",
      };
    case "WHITE_ICE":
      return {
        label: "LEVEL 1 · WHITE ICE",
        badgeClass: "bg-amber-500 text-zinc-950 hover:bg-amber-500",
        borderClass: "border-amber-500/60",
      };
    default:
      return {
        label: "NORMAL",
        badgeClass: "bg-emerald-600 text-white hover:bg-emerald-600",
        borderClass: "border-emerald-500/50",
      };
  }
}

export function rankBadgeClass(rank: string): string {
  switch (rank) {
    case "S":
      return "bg-amber-400 text-zinc-950 border-amber-300";
    case "A":
      return "bg-emerald-500 text-zinc-950 border-emerald-400";
    case "B":
      return "bg-sky-500 text-zinc-950 border-sky-400";
    case "C":
      return "bg-zinc-600 text-white border-zinc-500";
    default:
      return "bg-red-700 text-white border-red-600";
  }
}

export function formatRatioPct(v?: number | null): string {
  if (v === undefined || v === null || Number.isNaN(v)) return "—";
  return `${Math.round(v * 100)}%`;
}

export function computeInitialInterruptRemainingMs(limitSec: number, remainingMs?: number): number {
  const limitMs = Math.max(0, limitSec) * 1000;
  if (typeof remainingMs === "number" && Number.isFinite(remainingMs)) {
    return Math.max(0, Math.min(limitMs, remainingMs));
  }
  return limitMs;
}

export function actionCost(action: GameActionID, equippedModules?: GameModuleID[]): number {
  switch (action) {
    case "shadow_mirror":
    case "red_ice_revoke":
      return 2;
    case "black_ice_kill":
      return equippedModules?.includes("isolated_task_launcher") ? 1 : 2;
    case "absolute_ice":
      return 0;
    default:
      return 1;
  }
}

export function canRunNodeAction(
  action: GameActionID,
  run: Pick<GameRunState, "status" | "phase" | "ap" | "equipped_modules">,
  node: GameNode | null,
): { ok: boolean; reason?: string } {
  if (run.status !== "active" || run.phase !== "COMMAND") {
    return { ok: false, reason: "指揮フェーズではありません" };
  }
  const cost = actionCost(action, run.equipped_modules);
  if (run.ap < cost) {
    return { ok: false, reason: `AP 不足（必要 ${cost}）` };
  }
  if (!node) {
    return { ok: false, reason: "左マップから対象ノードを選択してください" };
  }
  if (node.status === "eliminated") {
    return { ok: false, reason: "排除済みノードです" };
  }
  if ((action === "shadow_mirror" || action === "red_ice_revoke") && node.kind !== "session") {
    return { ok: false, reason: "セッションノード専用です" };
  }
  if (action === "shadow_mirror" && node.in_mirror_hall) {
    return { ok: false, reason: "すでに Mirror Hall 捕捉中です" };
  }
  if (action === "black_ice_kill" && node.kind !== "task") {
    return { ok: false, reason: "タスクノード専用です" };
  }
  if (action === "blue_ice_block" && node.blocked_this_turn) {
    return { ok: false, reason: "今ターン遮断済みです" };
  }
  return { ok: true };
}
