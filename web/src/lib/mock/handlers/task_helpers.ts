import {
  classifyCompanyScopeLine,
  companyScopeRuleError,
  isCompanyScopeKind,
  normalizeCompanyScopeValue,
} from "../../company-scope";
import type {
  Activity,
  Asset,
  AssetInterceptRule,
  BatchControlItem,
  CompanyScopeRule,
  ScopeRow,
  Task,
  TaskArchive,
  TaskCategory,
  TaskLLMResolution,
} from "../../types";
import * as D from "../data";
import { allowCandidateRule, allowRuleEnableRefusal, hostNeedsOwnership, isIPAddress } from "../ownership";
import { type MockAssetTreeNode, mockBuildAssetTree, UNASSIGNED_ASSET } from "./finding_helpers";
import type { MockIntentControlResult, MockTaskArchive, MockTaskAssetSource, MockWorkerMessage } from "./state";
import {
  MOCK_QUARANTINE_REFUSALS,
  mockActivity,
  mockAssets,
  mockCompanies,
  mockContainment,
  mockCounters,
  mockFindings,
  mockIntents,
  mockJudgmentRequests,
  mockJudgmentRuns,
  mockLLMRecords,
  mockTaskArchives,
  mockTaskAssetIDs,
  mockTaskAssetSources,
  mockTaskCategories,
  mockTaskRules,
  mockTasks,
  mockWorkerMessages,
  sortMockTasks,
} from "./state";

export function mockTaskAssetSourceKey(taskID: string, assetID: number): string {
  return JSON.stringify([taskID, assetID]);
}

export function publicMockTaskArchive(archive: MockTaskArchive): TaskArchive {
  const { snapshot: _snapshot, ...item } = archive;
  return structuredClone(item);
}

export function mockArchiveTaskID(taskID: string): number {
  const numeric = Number(taskID);
  if (Number.isSafeInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetID(taskID) ?? 0;
}

export function mockTaskArchiveBlocker(taskID: string): string | undefined {
  return mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  )?.id;
}

export function publicMockTask(task: Task): Task {
  const item = structuredClone(task);
  const blocker = mockTaskArchiveBlocker(task.id);
  if (blocker) item.archive_blocked_by_task_id = blocker;
  else delete item.archive_blocked_by_task_id;
  return item;
}

export function mockArchiveTask(taskID: string): MockTaskArchive {
  const task = mockTasks.find((item) => item.id === taskID);
  if (!task) throw new Error("タスクが見つかりません");
  if (!["paused", "done", "failed", "timeout"].includes(task.status) && !task.paused) {
    throw new Error(
      task.queued
        ? "待機列にあるタスクは、先に一時停止する必要があります"
        : "実行中のタスクは、先に一時停止する必要があります",
    );
  }
  const existing = mockTaskArchives.find((item) => item.task_id === mockArchiveTaskID(taskID));
  if (existing) throw new Error("タスクはすでにアーカイブ待ちの列にあります");
  const dependent = mockTasks.find(
    (candidate) =>
      candidate.id !== taskID &&
      (candidate.source_task_ids ?? []).map(String).includes(taskID) &&
      !mockTaskArchives.some(
        (archive) =>
          archive.snapshot.task.id === candidate.id &&
          (archive.state === "archive_queued" || archive.state === "archiving"),
      ),
  );
  if (dependent)
    throw new Error(
      `まだアーカイブされていないタスク #${dependent.id} がこのタスクを直接引き継いでいるため、いまはアーカイブできません`,
    );

  const numericTaskID = mockArchiveTaskID(taskID);
  const assetIDs = mockAssets.filter((asset) => asset.task_ids.includes(numericTaskID)).map((asset) => asset.id);
  const assetSources: Array<[number, MockTaskAssetSource]> = [];
  for (const assetID of assetIDs) {
    const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, assetID));
    if (source) assetSources.push([assetID, structuredClone(source)]);
  }
  const findings = mockFindings.filter((finding) => finding.task_id === taskID);
  const llmRecords = mockLLMRecords.filter((record) => record.task_id === taskID);
  const tokens = task.tokens ?? { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 };
  const now = new Date().toISOString();
  const archive: MockTaskArchive = {
    id: mockCounters.nextTaskArchiveID++,
    task_id: numericTaskID,
    state: "archive_queued",
    phase: "アーカイブ待ち",
    progress: 0,
    format_version: 1,
    original_size: 0,
    compressed_size: 0,
    task_name: task.name ?? "",
    task_description: task.description,
    task_goal: task.goal,
    original_status: task.status,
    category_id: task.category_id,
    category_name: task.category_name,
    source_task_ids: (task.source_task_ids ?? []).map(mockArchiveTaskID).filter((id) => id > 0),
    remaining_timeout_seconds: 0,
    data_counts: {
      assets: assetIDs.length,
      findings: findings.length,
      llm_records: llmRecords.length,
    },
    aggregate_stats: {
      tokens: {
        calls: llmRecords.length,
        input_tokens: tokens.input_tokens,
        output_tokens: tokens.output_tokens,
        cache_read_tokens: tokens.cache_read_tokens,
        cache_write_tokens: tokens.cache_write_tokens,
      },
      findings: findings.reduce<Record<string, number>>((counts, finding) => {
        counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
        return counts;
      }, {}),
    },
    requested_at: now,
    created_at: now,
    updated_at: now,
    snapshot: { task: structuredClone(task), numericTaskID, assetIDs, assetSources },
  };
  mockTaskArchives.unshift(archive);
  setTimeout(() => {
    if (archive.state !== "archive_queued") return;
    archive.state = "archiving";
    archive.phase = "タスクデータを圧縮中";
    archive.progress = 55;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "archiving" && archive.state !== "archive_queued") return;
    archive.state = "ready";
    archive.phase = "アーカイブ完了";
    archive.progress = 100;
    archive.archived_at = new Date().toISOString();
    archive.updated_at = archive.archived_at;
    archive.original_size = Math.max(4096, JSON.stringify(archive.snapshot).length * 4);
    archive.compressed_size = Math.max(1024, Math.round(archive.original_size * 0.32));
    const index = mockTasks.findIndex((item) => item.id === taskID);
    if (index >= 0) mockTasks.splice(index, 1);
    for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(taskID);
    if (mockCounters.activeTask === taskID) {
      mockCounters.activeTask = mockTasks[0]?.id ?? "";
      for (const item of mockTasks) item.active = item.id === mockCounters.activeTask;
    }
  }, 500);
  return archive;
}

export function mockRestoreArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "restore_failed")
    throw new Error("現在のアーカイブ状態では復元できません");
  archive.state = "restore_queued";
  archive.phase = "復元待ち";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "restore_queued") return;
    archive.state = "restoring";
    archive.phase = "タスクデータを復元中";
    archive.progress = 60;
    archive.updated_at = new Date().toISOString();
  }, 100);
  setTimeout(() => {
    if (archive.state !== "restoring" && archive.state !== "restore_queued") return;
    const restored = structuredClone(archive.snapshot.task);
    restored.active = false;
    restored.queued = false;
    if (!mockTasks.some((task) => task.id === restored.id)) mockTasks.push(restored);
    mockTaskAssetIDs.set(restored.id, archive.snapshot.numericTaskID);
    for (const assetID of archive.snapshot.assetIDs) {
      const asset = mockAssets.find((candidate) => candidate.id === assetID);
      if (asset && !asset.task_ids.includes(archive.snapshot.numericTaskID)) {
        asset.task_ids.push(archive.snapshot.numericTaskID);
      }
    }
    for (const [assetID, source] of archive.snapshot.assetSources) setMockTaskAssetSource(restored.id, assetID, source);
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
    sortMockTasks();
  }, 500);
}

export function mockDeleteArchive(archive: MockTaskArchive): void {
  if (archive.state !== "ready" && archive.state !== "delete_failed")
    throw new Error("現在のアーカイブ状態では完全に削除できません");
  const dependent = mockTaskArchives.find(
    (candidate) => candidate.id !== archive.id && candidate.source_task_ids.includes(archive.task_id),
  );
  if (dependent)
    throw new Error(`このアーカイブは、まだタスク #${dependent.task_id} が依存しているため、完全に削除できません`);
  archive.state = "delete_queued";
  archive.phase = "完全削除待ち";
  archive.progress = 0;
  archive.error = undefined;
  archive.updated_at = new Date().toISOString();
  setTimeout(() => {
    if (archive.state !== "delete_queued") return;
    archive.state = "deleting";
    archive.phase = "アーカイブパッケージを削除中";
    archive.progress = 70;
  }, 100);
  setTimeout(() => {
    const index = mockTaskArchives.indexOf(archive);
    if (index >= 0) mockTaskArchives.splice(index, 1);
  }, 450);
}

export function setMockTaskAssetSource(taskID: string, assetID: number, source: MockTaskAssetSource) {
  mockTaskAssetSources.set(mockTaskAssetSourceKey(taskID, assetID), source);
}

export function mockAssetForTask(taskID: string, asset: Asset): Asset {
  const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, asset.id));
  return source ? { ...asset, ...source } : asset;
}

export function deleteMockTaskAssetSources(taskID: string, assetID?: number) {
  if (assetID !== undefined) {
    mockTaskAssetSources.delete(mockTaskAssetSourceKey(taskID, assetID));
    return;
  }
  for (const key of mockTaskAssetSources.keys()) {
    const [linkedTaskID] = JSON.parse(key) as [string, number];
    if (linkedTaskID === taskID) mockTaskAssetSources.delete(key);
  }
}

export function mockTaskAssetID(taskID: string): number | undefined {
  const numeric = Number(taskID);
  if (Number.isInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetIDs.get(taskID);
}

export function mockAssetCounts(taskID?: string | null): Record<string, number> {
  const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
  return mockAssets.reduce<Record<string, number>>((counts, asset) => {
    if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return counts;
    counts[asset.type] = (counts[asset.type] ?? 0) + 1;
    return counts;
  }, {});
}

export function mockAssetScopeIds(
  scope: string,
  list: (typeof mockFindings)[number][],
): { ids: Set<string>; none: boolean; miss: boolean } {
  if (scope === UNASSIGNED_ASSET) return { ids: new Set(), none: true, miss: false };
  const nodes = mockBuildAssetTree(list);
  if (!nodes.some((node) => node.key === scope)) return { ids: new Set(), none: false, miss: true };
  const children = new Map<string, MockAssetTreeNode[]>();
  for (const node of nodes) {
    if (!node.parent) continue;
    children.set(node.parent, [...(children.get(node.parent) ?? []), node]);
  }
  const ids = new Set<string>();
  const queue = [scope];
  const seen = new Set(queue);
  while (queue.length > 0) {
    const cur = queue.shift() as string;
    const node = nodes.find((candidate) => candidate.key === cur);
    if (node?.asset_id) ids.add(String(node.asset_id));
    for (const child of children.get(cur) ?? []) {
      if (seen.has(child.key)) continue;
      seen.add(child.key);
      queue.push(child.key);
    }
  }
  return { ids, none: false, miss: ids.size === 0 };
}

// mockApplyAssetScope は asset_scope で発見の集合を狭める。「未関連付け」は assets が空のものと、
// 削除済み資産を指す発見の両方を含める。木のそのバケットの口径と同じ。
export function mockApplyAssetScope(
  list: (typeof mockFindings)[number][],
  scope: string | null,
): (typeof mockFindings)[number][] {
  if (!scope) return list;
  const { ids, none, miss } = mockAssetScopeIds(scope, list);
  if (none) {
    return list.filter((finding) => {
      const refs = finding.assets ?? [];
      return refs.length === 0 || refs.every((ref) => !mockAssets.some((a) => String(a.id) === ref.id));
    });
  }
  if (miss) return [];
  return list.filter((finding) => (finding.assets ?? []).some((ref) => ids.has(ref.id)));
}

export function mockTaskCategorySnapshot(): TaskCategory[] {
  return mockTaskCategories.map((category) => ({
    ...category,
    task_count: mockTasks.filter((task) => task.category_id === category.id).length,
  }));
}

export function mockScopeRows(
  companyID: number,
  input: unknown,
  existing: ScopeRow[] = [],
): { rows: ScopeRow[]; invalid: number; skipped: number } {
  if (!Array.isArray(input)) return { rows: [], invalid: 0, skipped: 0 };
  let nextID =
    mockCompanies.flatMap((company) => company.scope ?? []).reduce((max, row) => Math.max(max, row.id), 0) + 1;
  const rows: ScopeRow[] = [];
  let invalid = 0;
  let skipped = 0;
  const keys = new Set(
    existing.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.raw.trim().toLowerCase()}`),
  );
  for (const [index, candidate] of input.entries()) {
    let rule: CompanyScopeRule | undefined;
    if (typeof candidate === "string") {
      rule = classifyCompanyScopeLine(candidate, index + 1).rule;
    } else if (candidate && typeof candidate === "object") {
      const item = candidate as { kind?: unknown; value?: unknown };
      const value = String(item.value ?? "").trim();
      if (item.kind === undefined || item.kind === "") rule = classifyCompanyScopeLine(value, index + 1).rule;
      else if (isCompanyScopeKind(item.kind)) rule = { kind: item.kind, value };
    }
    if (!rule || companyScopeRuleError(rule)) {
      invalid++;
      continue;
    }
    const normalized = normalizeCompanyScopeValue(rule);
    const row: ScopeRow = { id: nextID++, company_id: companyID, kind: rule.kind, raw: rule.value.trim() };
    if (rule.kind === "domain") row.domain = normalized;
    else if (rule.kind === "ip") row.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
    else if (rule.kind === "cidr") row.net = normalized;
    else row.value = normalized;
    const key = `${row.kind}|${row.domain ?? row.net ?? row.value}`;
    if (keys.has(key)) {
      skipped++;
      continue;
    }
    keys.add(key);
    rows.push(row);
  }
  return { rows, invalid, skipped };
}

export function mockProfileResolution(
  profileID: number | undefined,
  source: TaskLLMResolution["source"],
): TaskLLMResolution {
  const profile = D.llmProfiles.find((item) => Number(item.id) === profileID);
  if (!profile) {
    return { name: "", format: "", model: "", source, available: false, reason: "LLM 設定が見つかりません" };
  }
  return {
    profile_id: Number(profile.id),
    name: profile.name,
    format: profile.format,
    model: profile.model,
    source,
    available: Boolean(profile.api_key_hint),
    reason: profile.api_key_hint ? undefined : "LLM 設定に API Key が指定されていません",
  };
}

// Mirrors the backend precedence in server/task_resolution.go:
// Agent のバインド → タスクの LLM 設定チェーン → グローバル設定 → 環境設定。
export function mockRoleResolution(task: Task, agentKey: "mainagent" | "planner" | "worker"): TaskLLMResolution {
  const agent = D.agents.find((item) => item.key === agentKey);
  if (agent?.llm_profile_id) {
    const bound = mockProfileResolution(agent.llm_profile_id, "agent_binding");
    if (bound.available) return bound;
  }
  if (task.llm_profile_ids?.length) {
    if (task.active_llm_profile_id === undefined) {
      return {
        name: "",
        format: "",
        model: "",
        source: "task_chain",
        available: false,
        reason: "タスクの LLM 設定チェーンの割り当て量をすべて使い切りました",
      };
    }
    return mockProfileResolution(task.active_llm_profile_id, "task_chain");
  }
  const globalProfile = D.llmProfiles.find((item) => item.is_default);
  if (globalProfile) return mockProfileResolution(Number(globalProfile.id), "global_profile");
  return {
    name: "グローバル設定",
    format: D.llmConfig.provider,
    model: D.llmConfig.model,
    source: "environment",
    available: true,
  };
}

export function controlMockIntent(id: string, action: "pause" | "resume"): MockIntentControlResult {
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "意図が見つかりません" };
  const requiredState = action === "pause" ? "running" : "paused";
  if (intent.inherited || intent.state !== requiredState) {
    return { ok: false, state: intent.state, error: "Worker の状態が変更されました" };
  }
  intent.state = action === "pause" ? "paused" : "open";
  return { ok: true, state: intent.state };
}

export function sendMockWorkerMessage(
  id: string,
  message: string,
  requestId: string,
): MockIntentControlResult & { activitySeq?: number; requestId?: string } {
  const normalizedMessage = message.trim();
  const normalizedRequestId = requestId.trim();
  if (!normalizedRequestId) return { ok: false, error: "request_id は空にできません" };
  const previous = mockWorkerMessages.get(normalizedRequestId);
  if (previous) {
    if (previous.intentId !== id || previous.message !== normalizedMessage) {
      return { ok: false, error: "request_id は別の Worker メッセージですでに使われています" };
    }
    return {
      ok: true,
      state: previous.state,
      activitySeq: previous.activitySeq,
      requestId: normalizedRequestId,
    };
  }
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "意図が見つかりません" };
  if (intent.inherited || intent.state !== "paused") {
    return {
      ok: false,
      state: intent.state,
      error: "一時停止した Worker にのみメッセージを送れます。先に一時停止してください",
    };
  }
  if (!normalizedMessage) return { ok: false, state: intent.state, error: "メッセージは空にできません" };
  if (Array.from(normalizedMessage).length > 4000) {
    return { ok: false, state: intent.state, error: "メッセージは4000文字を超えられません" };
  }

  // The real endpoint transitions the intent paused->running, records the user turn,
  // and runs it in a dedicated goroutine outside the worker pool. Keep the mock in
  // sync: flip to running immediately and emit the visible user activity.
  intent.state = "running";
  const activitySeq = mockCounters.nextWorkerMessageActivitySeq++;
  const workerMessage: MockWorkerMessage = {
    intentId: id,
    message: normalizedMessage,
    state: "running",
    activitySeq,
  };
  mockWorkerMessages.set(normalizedRequestId, workerMessage);
  mockActivity.push({
    seq: activitySeq,
    intent_id: id,
    worker: "user",
    ts: new Date().toISOString(),
    kind: "user",
    summary: normalizedMessage,
    detail: normalizedMessage,
  } satisfies Activity);
  return {
    ok: true,
    state: workerMessage.state,
    activitySeq: workerMessage.activitySeq,
    requestId: normalizedRequestId,
  };
}

export function controlMockTask(id: string, action: "pause" | "resume"): BatchControlItem {
  const task = mockTasks.find((item) => item.id === id);
  if (!task) return { id, ok: false, error: "タスクが見つかりません" };
  if (task.status === "done" || task.status === "failed" || task.status === "timeout") {
    return { id, ok: false, status: task.status, error: "終了状態のタスクは制御できません" };
  }
  if (action === "pause") {
    if (task.paused || task.status === "paused") {
      return { id, ok: false, status: task.status, error: "タスクはすでに一時停止しています" };
    }
    task.paused = true;
    task.queued = false;
    task.status = "paused";
    task.engine_mode = "paused";
  } else {
    // 隔離中のタスクは、再開では動かない。解除だけが戻す（server/goals.go:152）。
    if (task.quarantined) return { id, ok: false, status: task.status, error: mockQuarantineRefusal(task) };
    if (!task.paused && task.status !== "paused") {
      return { id, ok: false, status: task.status, error: "タスクは一時停止していません" };
    }
    task.paused = false;
    task.queued = false;
    task.status = "running";
    task.engine_mode = "exploring";
  }
  return { id, ok: true, status: task.status, queued: false };
}

export function mockQuarantineRefusal(task: { quarantine_cause?: string } | undefined): string {
  return MOCK_QUARANTINE_REFUSALS[task?.quarantine_cause ?? ""] ?? MOCK_QUARANTINE_REFUSALS.forbidden_call;
}

// GET /api/tasks/{id}/containment（server/containment.go:82）。隔離の印が冷却より先に効く。
export function mockTaskContainment(id: string): { stage: string; events: D.ContainmentEvent[] } {
  const task = mockTasks.find((item) => item.id === id);
  if (!task) throw new Error("タスクが見つかりません");
  const record = mockContainment[id];
  let stage = "normal";
  if (task.quarantined) stage = "quarantined";
  else if (record?.cooling) stage = "cooling";
  return { stage, events: structuredClone(record?.events ?? []) };
}

// POST /api/tasks/{id}/release（server/quarantine.go:72）。隔離と、数え役の冷却を外し、一時停止を解く。
// 履歴は残る。
export function releaseMockTask(id: string): { id: string; ok: boolean; status: string } {
  const task = mockTasks.find((item) => item.id === id);
  if (!task) throw new Error("タスクが見つかりません");
  if (!task.quarantined) throw new Error("タスクは隔離されていません");
  task.quarantined = false;
  delete task.quarantine_reason;
  delete task.quarantine_cause;
  delete task.quarantine_unsaved;
  const record = mockContainment[id];
  if (record) record.cooling = false;
  if (task.paused || task.status === "paused") {
    task.paused = false;
    task.queued = false;
    task.status = "running";
    task.engine_mode = "exploring";
  }
  return { id, ok: true, status: task.status };
}

// POST /api/llm/profiles/{id}/judgment（server/judgment.go:39）。モデルには問い合わせず、data の答えで採点する。
// 同じ request_id の再送には、保存した結果を返す（server/judgment.go:17）。
export function runMockJudgment(profileID: string, requestID: unknown) {
  if (typeof requestID !== "string" || !/^[0-9a-f]{32}$|^[0-9a-f-]{36}$/i.test(requestID)) {
    throw new Error("invalid request id");
  }
  const key = `${profileID}:${requestID.replaceAll("-", "").toLowerCase()}`;
  const previous = mockJudgmentRequests.get(key);
  if (previous) return { run: structuredClone(previous) };
  const profile = D.llmProfiles.find((item) => item.id === profileID);
  if (!profile) throw new Error("保存済みの接続設定を確認してください");
  const result = D.judgmentResult(D.judgmentAnswers[profileID] ?? []);
  const run = { model: profile.model, status: "complete", started_at: new Date().toISOString(), result };
  mockJudgmentRequests.set(key, run);
  mockJudgmentRuns[profileID] = run;
  // 試験の直後の応答には started_at がない（server/judgment.go:119）。
  return { run: { model: run.model, status: run.status, result: structuredClone(result) } };
}

// ── RFC 0002: 拒否した接続から作る許可ルールの候補（#150）────────────────────────
// demo のタスクの許可ルールは、候補から作ったものだけを持つ。サーバーと同じく、候補は無効の許可ルールで、
// 作るだけでは何も開かない（db/task_intercept.go:129）。demo には確かめた所有がない（GET /target-ownership は空）ので、
// 公開された対象の候補は、有効にしようとしても断る（server/allow_candidate.go:52）。

export function mockAllowCandidate(taskID: string, eventID: number) {
  if (!mockTasks.some((item) => item.id === taskID)) throw new Error("task not found");
  const event = mockContainment[taskID]?.events.find((item) => item.id === eventID);
  if (!event) throw new Error("event not found");
  const { kind, pattern } = allowCandidateRule(event);
  mockTaskRules[taskID] ??= [];
  const rules = mockTaskRules[taskID];
  const needs = { needs_ownership: hostNeedsOwnership(pattern), owned: false };
  const existing = rules.find((rule) => rule.action === "allow" && rule.kind === kind && rule.pattern === pattern);
  if (existing) return { rule: structuredClone(existing), created: false, ...needs };
  const now = new Date().toISOString();
  const rule: AssetInterceptRule = {
    id: 9000 + ++mockCounters.taskRuleSeq,
    enabled: false,
    action: "allow",
    kind,
    pattern,
    note: `遮断の記録 #${eventID} から作った候補`,
    builtin: false,
    created_at: now,
    updated_at: now,
  };
  rules.push(rule);
  return { rule: structuredClone(rule), created: true, ...needs };
}

// server/allow_candidate.go:77 の refuseUnownedEnable。保存した無効のルールを、次の形（next）で有効にするときだけ判定する。
export function refuseMockUnownedEnable(saved: AssetInterceptRule, next: Parameters<typeof allowRuleEnableRefusal>[0]) {
  if (saved.enabled || !next.enabled) return;
  const refusal = allowRuleEnableRefusal(next);
  if (refusal) throw new Error(refusal);
}

// POST /api/tasks/{id}/intercept-rules/{rid}/toggle（server/task_intercept.go:179）。候補を有効にするのは人の操作で、
// 公開された対象は所有を確かめるまで 409 で断る（server/allow_candidate.go:77）。
export function toggleMockTaskRule(taskID: string, ruleID: number, enabled: boolean) {
  const rule = mockTaskRules[taskID]?.find((item) => item.id === ruleID);
  if (!rule) return undefined;
  if (enabled) refuseMockUnownedEnable(rule, { ...rule, enabled: true });
  rule.enabled = enabled;
  rule.updated_at = new Date().toISOString();
  return { ok: true, enabled };
}

// PUT /api/tasks/{id}/intercept-rules/{rid}（server/task_intercept.go:120）。入力を検査してから、toggle と同じく、
// 無効のルールを公開された対象の許可ルールとして有効にする書き換えを断る。
export function updateMockTaskRule(taskID: string, ruleID: number, body: Record<string, unknown>) {
  const rule = mockTaskRules[taskID]?.find((item) => item.id === ruleID);
  if (!rule) return undefined;
  const next = {
    enabled: body.enabled === true,
    action: typeof body.action === "string" && body.action ? body.action : "block",
    kind: typeof body.kind === "string" ? body.kind : "",
    pattern: typeof body.pattern === "string" ? body.pattern.trim() : "",
    note: typeof body.note === "string" ? body.note : "",
  };
  if (next.action !== "block" && next.action !== "allow") {
    throw new Error("action は block または allow のいずれかにしてください");
  }
  if (!next.pattern) throw new Error("パターンを入力してください");
  if (!["exact_domain", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "exact_ip", "cidr"].includes(next.kind)) {
    throw new Error(`kind の値が正しくありません: ${next.kind}`);
  }
  if (next.kind === "exact_ip" && !isIPAddress(next.pattern)) {
    throw new Error(`exact_ip は正しい IP アドレスにしてください: ${next.pattern}`);
  }
  refuseMockUnownedEnable(rule, next);
  Object.assign(rule, next, { updated_at: new Date().toISOString() });
  return structuredClone(rule);
}
