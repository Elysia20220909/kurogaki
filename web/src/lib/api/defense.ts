import { MOCK } from "@/lib/mock/enabled";
import type {
  AssetInterceptRule,
  CommandRecord,
  GameActionID,
  GameCatalogResponse,
  GameHistoryItem,
  GameInterruptResult,
  GameProgress,
  GameRunOptions,
  GameRunState,
  ICEDecoysResponse,
  ICEEvidenceResponse,
  ICERevokeResult,
  ICEStatus,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  LLMRecordDetail,
  LLMRecordItem,
  LLMTask,
  ModelTokenStat,
  TargetOwnership,
  ToolStat,
  UpdateCheck,
} from "@/lib/types";

import { arr, del, get, getToken, interceptPageQuery, post, put } from "./client";

export const defenseApi = {
  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules（资产拦截：全局黑名单） ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- target ownership（公開された対象の所有の確認） ----
  targetOwnerships: () => get<TargetOwnership[]>("/target-ownership").then(arr),
  createTargetOwnership: (o: Pick<TargetOwnership, "kind" | "value" | "method">) =>
    post<TargetOwnership>("/target-ownership", o),
  // A failed check answers 422 and records the reason in last_error, so reload after either outcome.
  verifyTargetOwnership: (id: number) => post<TargetOwnership>(`/target-ownership/${id}/verify`),
  deleteTargetOwnership: (id: number) => del<{ ok: boolean }>(`/target-ownership/${id}`),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (全局工具拦截范围) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (模型兜底审批,全局配置) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // 各工具调用次数；沿用列表的 task/q 筛选，统计的是整个结果集而非当前页。
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // 按模型聚合本任务的 token 用量（来自常开的 llm_usage 计量账本，逐次调用精确，
  // per-agent 绑定 / 轮询 / 中断消耗都覆盖）。
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- 一键更新 ----
  // 检查以后端为准：下载是后端做的，浏览器能连 GitHub 而服务器连不上的情况很常见
  // （服务器在内网、代理只配在浏览器上），那时点更新必然失败。
  // 后端对 GitHub 的查询结果有 30 分钟缓存（未认证的 GitHub API 是 60 次/小时/IP，
  // 顶栏每次整页加载都会查一次，不缓存会很快耗光配额）。force=true 强制回源，
  // 留给用户显式点「检查更新」时用。
  checkUpdate: (force = false) => get<UpdateCheck>(`/update/check${force ? "?force=1" : ""}`),
  // 202 即返回，实际下载在后台跑，进度走 /api/update/stream。
  applyUpdate: (target: string) => post<{ ok: boolean; target: string }>(`/update/apply`, { target }),
  rollbackUpdate: () => post<{ ok: boolean }>(`/update/rollback`),

  // ---- Kurogaki ICE (RFC 0009) ----
  iceStatus: () => get<ICEStatus>(`/ice/status`),
  iceDecoys: () => get<ICEDecoysResponse>(`/ice/decoys`),
  iceEvidence: () => get<ICEEvidenceResponse>(`/ice/evidence`),
  iceRevokeSession: (body: { jti?: string; current?: boolean; shadow?: boolean; reason?: string }) =>
    post<ICERevokeResult>(`/ice/sessions/revoke`, body),
  iceLockdown: (confirm: string, reason: string) => post<ICEStatus>(`/ice/lockdown`, { confirm, reason }),
  iceRecover: (confirm: string, reason: string) => post<ICEStatus>(`/ice/recover`, { confirm, reason }),

  // ---- KUROGAKI // CONTAINMENT OPS (RFC 0011) ----
  gameCatalog: () => get<GameCatalogResponse>(`/game/catalog`),
  gameCreateRun: (input: string | GameRunOptions) =>
    post<{ run: GameRunState; progress: GameProgress }>(
      `/game/runs`,
      typeof input === "string" ? { stage_id: input } : input,
    ),
  gameGetRun: (id: number) => get<{ run: GameRunState }>(`/game/runs/${id}`),
  gameApplyAction: (
    id: number,
    body: {
      action: GameActionID;
      target_id?: string;
      decoy_route?: string;
      rule_candidate_id?: string;
      confirm?: string;
    },
  ) => post<{ run: GameRunState; progress: GameProgress }>(`/game/runs/${id}/action`, body),
  gameAnswerInterrupt: (id: number, choice: "allow" | "deny" | "ask" | "timeout", elapsed_ms: number) =>
    post<{ run: GameRunState; result: GameInterruptResult; progress: GameProgress }>(`/game/runs/${id}/interrupt`, {
      choice,
      elapsed_ms,
    }),
  gameResolveTurn: (id: number) => post<{ run: GameRunState; progress: GameProgress }>(`/game/runs/${id}/resolve`, {}),
  gameHistory: (limit = 20) => get<{ items: GameHistoryItem[] }>(`/game/history?limit=${limit}`),
};
