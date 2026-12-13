import type {
  ICEDecoySpec,
  ICEEvent,
  ICEEvidenceRecord,
  ICELiminalStats,
  ICELockdownInfo,
  ICERevokedSession,
  ICEStatus,
} from "../../types";

// ── Kurogaki ICE (RFC 0009) デモ用ステート ──────────────────────────────────────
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

export function handleMockICE(seg: string[], method: string, body?: unknown): unknown {
  const sub = seg[1] ?? "";
  if (sub === "status" && method === "GET") {
    return mockICEStatusSnapshot();
  }
  if (sub === "decoys" && method === "GET") {
    const nonce = (mockICECanarySeq++).toString(16).padStart(16, "0");
    return {
      decoys: mockICEDecoys,
      stats: { ...mockICELiminal },
      fresh_canary: `kurogaki_canary_secrets_${nonce}_demo0000000000000000000000000000`,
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
