// Mock ルーター: (method, path) を lib/mock/data の静的データへ対応付ける。
// 未一致はすべて安全な既定（[] / {} / {ok:true}）を返し、どのページも落ちないようにする。
// NEXT_PUBLIC_MOCK=1 のときだけ、api.ts の http() からここに短絡する。

import { handleMockGame } from "./handlers/game";
import { handleMockICE } from "./handlers/ice";
import { routeExploration } from "./handlers/routes_exploration";
import { routeSystem } from "./handlers/routes_system";
import { routeTasks } from "./handlers/routes_tasks";
import { advanceMockRetests, parseBody, UNHANDLED } from "./handlers/state";

const delay = (ms = 120) => new Promise((r) => setTimeout(r, ms));

export async function mockHandle<T>(method: string, rawPath: string, body?: BodyInit | null): Promise<T> {
  advanceMockRetests();
  await delay();
  const [path, qs] = rawPath.split("?");
  const q = new URLSearchParams(qs ?? "");
  const seg = path.split("/").filter(Boolean); // ["exploration","activity"]
  const m = method.toUpperCase();
  const b = parseBody(body);
  return route(m, path, seg, q, b) as T;
}

function route(m: string, path: string, seg: string[], q: URLSearchParams, b: Record<string, unknown>): unknown {
  const task = q.get("task") ?? undefined;

  const taskResult = routeTasks(m, path, seg, q, b, task);
  if (taskResult !== UNHANDLED) return taskResult;

  const explorationResult = routeExploration(m, path, seg, q, b, task);
  if (explorationResult !== UNHANDLED) return explorationResult;

  const systemResult = routeSystem(m, path, seg, q, b, task);
  if (systemResult !== UNHANDLED) return systemResult;

  // ── Kurogaki ICE (RFC 0009): デモ用の状態付きモック ──
  if (seg[0] === "ice") {
    return handleMockICE(seg, m, b);
  }

  // ── KUROGAKI // CONTAINMENT OPS (RFC 0011): デモ用の隔離シミュレーションモック ──
  if (seg[0] === "game") {
    return handleMockGame(seg, m, b);
  }

  // ── 書き込みのフォールバック: 成功するが保存しない ──
  if (["POST", "PUT", "PATCH", "DELETE"].includes(m)) return { ok: true };

  // ── 読み取りのフォールバック: 集合らしきものは []、それ以外は {} ──
  return /(\/(tasks|profiles|conversations|rules|history|projects|tokens|agents|servers|skills|tools|findings|intents)s?$)|s$/.test(
    path,
  )
    ? []
    : {};
}
