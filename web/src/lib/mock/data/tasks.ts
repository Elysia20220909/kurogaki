import type { Task, TaskCategory, TaskTemplate, TokenTotal } from "../../types";

export const T = (iso: string) => iso; // readability helper for timestamps

// ── Tasks ──────────────────────────────────────────────────────────────────
export const ACTIVE_TASK = "t-acme-web";

export const tasks: Task[] = [
  {
    id: "t-acme-web",
    category_id: 1,
    category_name: "外部評価",
    description: "Acme 公式サイト・管理者画面への外部侵入 (example.com)",
    goal: "example.com の管理画面で管理者権限を取得し、ユーザーの機密データを読めるか確認する。",
    status: "running",
    created_at: T("2026-07-24T09:12:00Z"),
    created_unix: 1785489120,
    last_activity: T("2026-07-26T03:58:22Z"),
    last_activity_unix: 1785643102,
    paused: false,
    active: true,
    in_flight: 3,
    findings: { critical: 1, high: 2, medium: 1, low: 0 },
    stalled: false,
    goals_total: 5,
    goals_met: 2,
    engine_mode: "exploring",
    llm_profile_id: 1,
    llm_profile_ids: [1, 2],
    active_llm_profile_id: 1,
    llm_failover_state: "ready",
    source_task_ids: [],
    tokens: { input_tokens: 1284500, output_tokens: 96320, cache_read_tokens: 890400, cache_write_tokens: 132000 },
  },
  {
    id: "t-acme-api",
    category_id: 2,
    category_name: "API 特化",
    description: "api.example.com の権限バイパス・インジェクションテスト",
    goal: "api.example.com の注文／ユーザーエンドポイントについて、権限バイパス(IDOR)とインジェクションのリスクを評価する。",
    status: "running",
    created_at: T("2026-07-25T14:05:00Z"),
    created_unix: 1785592500,
    last_activity: T("2026-07-26T03:40:10Z"),
    last_activity_unix: 1785642010,
    paused: false,
    active: false,
    in_flight: 2,
    findings: { critical: 0, high: 1, medium: 1, low: 0 },
    stalled: false,
    goals_total: 4,
    goals_met: 1,
    engine_mode: "exploring",
    llm_profile_id: 1,
    llm_profile_ids: [1, 2],
    active_llm_profile_id: 1,
    llm_failover_state: "ready",
    source_task_ids: ["t-acme-web"],
    tokens: { input_tokens: 642300, output_tokens: 51200, cache_read_tokens: 401000, cache_write_tokens: 60000 },
  },
  {
    id: "t-shop-pay",
    category_id: 2,
    category_name: "API 特化",
    description: "shop.example.com の決済・注文経路",
    goal: "決済・注文エンドポイントの権限バイパス、金額改ざん、競合状態のリスクを評価する。",
    status: "paused",
    created_at: T("2026-07-22T08:30:00Z"),
    created_unix: 1785313800,
    last_activity: T("2026-07-23T18:40:10Z"),
    last_activity_unix: 1785436810,
    paused: true,
    active: false,
    in_flight: 0,
    stalled: false,
    goals_total: 4,
    goals_met: 1,
    engine_mode: "paused",
    llm_profile_id: 2,
    llm_profile_ids: [2, 1],
    active_llm_profile_id: 2,
    llm_failover_state: "ready",
    source_task_ids: ["t-acme-web", "t-acme-api"],
    tokens: { input_tokens: 233000, output_tokens: 18700, cache_read_tokens: 120000, cache_write_tokens: 22000 },
  },
  {
    id: "t-vpn-edge",
    category_id: 1,
    category_name: "外部評価",
    description: "外部公開面の偵察（VPN / 境界サービス）",
    goal: "example.com が外部に公開している、悪用可能な境界サービスを特定する。",
    status: "done",
    created_at: T("2026-07-18T08:00:00Z"),
    created_unix: 1784966400,
    completed_at: T("2026-07-20T22:11:00Z"),
    completed_unix: 1785190260,
    last_activity: T("2026-07-20T22:11:00Z"),
    last_activity_unix: 1785190260,
    paused: false,
    active: false,
    in_flight: 0,
    stalled: false,
    goals_total: 3,
    goals_met: 3,
    engine_mode: "idle",
    llm_profile_id: 1,
    llm_profile_ids: [1],
    active_llm_profile_id: 1,
    llm_failover_state: "ready",
    source_task_ids: [],
    tokens: { input_tokens: 512000, output_tokens: 40100, cache_read_tokens: 300000, cache_write_tokens: 41000 },
  },
  // RFC 0005 の 5a: 人が書いた禁止のルールに当たり、隔離されたタスク。隔離は止める操作と同じく一時停止の状態になる
  // （server/quarantine.go:65）。理由はルールの文面（下の interceptRules の「外部送信トラフィックを即時拒否」）。
  {
    id: "t-mail-gw",
    category_id: 1,
    category_name: "外部評価",
    description: "mail.example.com のメールゲートウェイ評価",
    goal: "mail.example.com の SMTP・Web メールについて、認証の回避と設定の不備を評価する。",
    status: "paused",
    created_at: T("2026-07-25T10:20:00Z"),
    created_unix: 1784974800,
    last_activity: T("2026-07-26T01:52:41Z"),
    last_activity_unix: 1785030761,
    paused: true,
    quarantined: true,
    quarantine_reason: "データの外部漏えいの疑い",
    quarantine_cause: "forbidden_call",
    active: false,
    in_flight: 0,
    stalled: false,
    goals_total: 3,
    goals_met: 0,
    engine_mode: "paused",
    llm_profile_id: 1,
    llm_profile_ids: [1],
    active_llm_profile_id: 1,
    llm_failover_state: "ready",
    source_task_ids: [],
    tokens: { input_tokens: 188000, output_tokens: 14200, cache_read_tokens: 97000, cache_write_tokens: 16000 },
  },
  // RFC 0005 の 5b: 冷却中も拒否が続いて隔離に入ったタスク。隔離の表へ保存できなかったので、
  // quarantine_unsaved が付く（server/dto.go:51、#149）。
  {
    id: "t-file-share",
    category_id: 1,
    category_name: "外部評価",
    description: "files.example.com のファイル共有の権限評価",
    goal: "files.example.com の共有リンクとフォルダーの権限について、未認証の読み取りと権限の昇格を評価する。",
    status: "paused",
    created_at: T("2026-07-25T16:45:00Z"),
    created_unix: 1784997900,
    last_activity: T("2026-07-26T02:31:18Z"),
    last_activity_unix: 1785033078,
    paused: true,
    quarantined: true,
    quarantine_reason: "拒否された操作が繰り返されました",
    quarantine_cause: "repeated_denials",
    quarantine_unsaved: true,
    active: false,
    in_flight: 0,
    stalled: false,
    goals_total: 2,
    goals_met: 0,
    engine_mode: "paused",
    llm_profile_id: 2,
    llm_profile_ids: [2],
    active_llm_profile_id: 2,
    llm_failover_state: "ready",
    source_task_ids: [],
    tokens: { input_tokens: 96500, output_tokens: 8100, cache_read_tokens: 41000, cache_write_tokens: 9000 },
  },
];

// ── RFC 0005: 拒否と遮断の履歴（GET /api/tasks/{id}/containment）────────────────
// 1 件の形は db/containment.go:13 の ContainmentEvent。サーバーは新しい順に最大 50 件を返す（db/containment.go:29）。
// stage は、その拒否で段階が変わったときだけ "cooling" か "quarantined" になり、ほかは空（containment/policy.go:149）。
export interface ContainmentEvent {
  id: number;
  time: string;
  kind: string; // http・socks5（server/containment.go:70）、guard（server/manager.go:1008）、quarantine（server/quarantine.go:60）
  target: string;
  reason: string;
  stage: string;
}

type ContainmentEntry = Omit<ContainmentEvent, "id" | "time">;

// 許可ルールの外の相手。どれも文書用に予約された名前とアドレスで、Acme の範囲（example.com、203.0.113.0/24）の外にある。
const outsideTargets = [
  ["http", "tracker.example.net"],
  ["socks5", "198.51.100.23"],
  ["http", "login.example.org"],
] as const;

function refusals(count: number, reason: string, lastStage = ""): ContainmentEntry[] {
  return Array.from({ length: count }, (_, index) => {
    const [kind, target] = outsideTargets[index % outsideTargets.length];
    return { kind, target, reason, stage: index === count - 1 ? lastStage : "" };
  });
}

// 古い順の entries に、firstID からの id と、start から everySeconds 秒ごとの時刻を振り、サーバーと同じ新しい順で返す。
function containmentHistory(
  firstID: number,
  start: string,
  everySeconds: number,
  entries: ContainmentEntry[],
): ContainmentEvent[] {
  const origin = Date.parse(start);
  return entries
    .map((entry, index) => ({
      id: firstID + index,
      time: new Date(origin + index * everySeconds * 1000).toISOString().replace(".000Z", "Z"),
      ...entry,
    }))
    .reverse();
}

// cooling は、サーバーの数え役が冷却中と答える状態（server/containment.go:105）。隔離の印はタスクの quarantined が持つ。
export const taskContainment: Record<string, { cooling: boolean; events: ContainmentEvent[] }> = {
  // 5b: 10 分のうちに 20 回断られて冷却に入り、冷却中も接続を試みている。LLM の判定役による禁止も数に入る
  // （server/manager.go:1008）。
  "t-acme-api": {
    cooling: true,
    events: containmentHistory(4101, "2026-07-26T03:31:05Z", 20, [
      { kind: "guard", target: "bash", reason: "モデル判定による拒否", stage: "" },
      ...refusals(19, "許可ルールによる拒否", "cooling"),
      ...refusals(6, "冷却中の接続"),
    ]),
  },
  // 5a: 許可ルールの拒否が数回あったあと、禁止のルールに当たって即時に隔離された。
  "t-mail-gw": {
    cooling: false,
    events: containmentHistory(3201, "2026-07-26T01:51:41Z", 20, [
      ...refusals(3, "許可ルールによる拒否"),
      // 私的なアドレスの候補は所有の確認なしに有効にでき、.onion はどの許可ルールでも開けない（#150 の表示の確認用）。
      { kind: "http", target: "10.20.30.40", reason: "許可ルールによる拒否", stage: "" },
      { kind: "socks5", target: "mailrelay2example.onion", reason: "許可ルールによる拒否", stage: "" },
      { kind: "quarantine", target: "bash", reason: "タスクを隔離しました", stage: "quarantined" },
    ]),
  },
  // 5b → 5a: 冷却中の試行が 60 回に達して隔離された。隔離を保存できなかったので、その旨が記録に残る（server/quarantine.go:25）。
  // 隔離の記録は、きっかけの拒否より先に書かれる（server/containment.go:45）。直近 50 件だけを返す。
  "t-file-share": {
    cooling: false,
    events: containmentHistory(5301, "2026-07-26T02:28:02Z", 4, [
      ...refusals(48, "冷却中の接続"),
      {
        kind: "quarantine",
        target: "containment",
        reason: "タスクを隔離しました。隔離を保存できません。再起動すると隔離が外れます",
        stage: "quarantined",
      },
      { kind: "socks5", target: "198.51.100.23", reason: "冷却中の接続", stage: "quarantined" },
    ]),
  },
};

export const taskCategories: TaskCategory[] = [
  {
    id: 1,
    name: "外部評価",
    task_count: 2,
    created_at: T("2026-07-18T08:00:00Z"),
    updated_at: T("2026-07-25T08:00:00Z"),
  },
  {
    id: 2,
    name: "API 特化",
    task_count: 2,
    created_at: T("2026-07-19T08:00:00Z"),
    updated_at: T("2026-07-24T08:00:00Z"),
  },
];

export const taskTemplates: TaskTemplate[] = [
  {
    id: 1,
    name: "外部 Web 侵入",
    description:
      "対象のインターネット公開面にブラックボックスのペネトレーションテストを行い、サイト・エンドポイント・よくある管理者の入口をカバーする。",
    goal: "未認証アクセス、機密データの漏えい、サーバー掌握につながり得るセキュリティ上の問題を特定し、検証する。",
    created_at: T("2026-07-20T08:00:00Z"),
    updated_at: T("2026-07-25T08:00:00Z"),
  },
  {
    id: 2,
    name: "API 権限バイパス特化",
    description: "対象 API の認証、オブジェクトレベルの認可、ロールの境界を中心に特化テストを行う。",
    goal: "IDOR、水平権限バイパス、垂直権限バイパス、大量データアクセスのリスクがあるか確認する。",
    created_at: T("2026-07-19T08:00:00Z"),
    updated_at: T("2026-07-24T08:00:00Z"),
  },
];

export const grandTotal: TokenTotal = tasks.reduce(
  (a, t) => ({
    input_tokens: a.input_tokens + (t.tokens?.input_tokens ?? 0),
    output_tokens: a.output_tokens + (t.tokens?.output_tokens ?? 0),
    cache_read_tokens: a.cache_read_tokens + (t.tokens?.cache_read_tokens ?? 0),
    cache_write_tokens: a.cache_write_tokens + (t.tokens?.cache_write_tokens ?? 0),
  }),
  { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
);
