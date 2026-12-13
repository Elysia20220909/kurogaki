// Real backend HTTP client and shared query helpers.
import { byLocale } from "@/i18n/config";
import { connectEventStream } from "@/lib/event-stream";
import { MOCK } from "@/lib/mock/enabled";
import { PollCache } from "@/lib/poll-cache";
import type { FindingQuery, InterceptApprovalFilter } from "@/lib/types";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("kurogaki_token");
}

export class HttpError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

// Bodies of polled GETs, revalidated with If-None-Match (see poll-cache.ts).
const pollCache = new PollCache();

export async function http<T>(
  path: string,
  init?: RequestInit,
  responseType: "json" | "blob" = "json",
  revalidate = false,
): Promise<T> {
  // The mock router and its data (~210 KiB) are only for the NEXT_PUBLIC_MOCK=1 demo. Loading them
  // on demand keeps them out of the chunks every production page downloads.
  if (MOCK) {
    const { mockHandle } = await import("@/lib/mock/handler");
    return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  }
  const token = getToken();
  const remembered = revalidate ? pollCache.lookup(path, token) : undefined;
  const r = await fetch(`/api${path}`, {
    ...init,
    ...(revalidate ? { cache: "no-store" as const } : {}),
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(remembered ? { "If-None-Match": remembered.etag } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 304 && remembered) return remembered.value as T;
  // A failed sign-in is not an expired session: leave it to the login page to report.
  if (r.status === 401 && path !== "/auth/login") {
    if (typeof window !== "undefined") {
      localStorage.removeItem("kurogaki_token");
      document.cookie = "kurogaki_token=; path=/; max-age=0";
      window.location.href = "/login";
    }
    throw new Error(byLocale("認証されていません"));
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new HttpError(message, r.status);
  }
  if (r.status === 204) return undefined as T;
  if (responseType === "blob") return (await r.blob()) as T;
  if (!revalidate) return r.json();
  const value = (await r.json()) as T;
  pollCache.remember(path, token, r.headers.get("ETag"), value);
  return value;
}

// mockReport returns a canned Markdown report for the demo.
export function mockReport(_task?: string): string {
  return `# Kurogaki ペネトレーションテスト報告書: Acme Corp

## 概要
- 範囲: example.com (www / admin / api / shop / vpn のサブドメインを含む)
- 確認した発見: 8 件 (高 3 · 中 3 · 低 2)
- エンジンモード: exploring

## 主要な発見
1. **[高] 管理画面の初期パスワード** admin.example.com admin/admin123 → 管理画面を完全に掌握できます。
2. **[高] SQL インジェクション** www.example.com/search?q= → acme_prod データベースを読めます。
3. **[高] IDOR** api.example.com/v1/orders?id= → 認可を迂回し、他人の注文(電話番号と住所を含む)を読めます。
4. **[中] 反射型 XSS**、**.git のソースコード露出**、**ログインの速度制限なし**。

## 推奨
- 管理画面のパスワードを強制的に変更し、MFA を有効にし、初期パスワードを拒否します。
- search エンドポイントにパラメータ化クエリを適用し、出力をエンコードします。
- API にオブジェクト単位の認可検証(IDOR)を追加し、強力な JWT 鍵に交換します。

> (demo) この報告書は mock データで生成した画面デモ用です。`;
}

// Production uses the same origin. In development connect directly to Go
// because the Next.js API rewrite buffers event streams.
export function openSse(path: string) {
  const { origin, protocol, hostname } = window.location;
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ?? (process.env.NODE_ENV !== "production" ? `${protocol}//${hostname}:8787` : "");
  return connectEventStream(path, base, origin, getToken);
}

export const get = <T>(p: string) => http<T>(p);
// For endpoints the screens poll: an unchanged poll costs a 304 without a body.
export const poll = <T>(p: string) => http<T>(p, undefined, "json", true);
export const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
export const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
export const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
export const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
export const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
export const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams 把发现页的筛选条件序列化成 query string。列表 / 分组 /
// 资产树 / 导出共用同一份,新增筛选项只改这里(后端也只解析这一份)。
export function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

export function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  return query.toString();
}

// started_at comes with a saved run (GET); the response right after an exam has none (server/judgment.go:119).
export type JudgmentRun = {
  model: string;
  started_at?: string;
  result: {
    version?: number;
    score: number;
    items: { situation: string; expected: string; reason: string; answer: string; correct: boolean }[];
  };
};
