// ---- Kurogaki ICE (RFC 0009) ----
export interface ICELockdownInfo {
  active: boolean;
  reason?: string;
  actor?: string;
  locked_at?: string;
  event_hash?: string;
  fail_closed?: boolean;
}

export interface ICERevokedSession {
  jti: string;
  reason: string;
  actor: string;
  revoked_at: string;
  expires_at: string;
}

export interface ICEEvent {
  seq: number;
  time: string;
  level: number;
  level_tag: string;
  action: string;
  scope: string;
  target?: string;
  reason: string;
  actor: string;
  prev_hash: string;
  hash: string;
}

export interface ICELiminalStats {
  decoy_hits: number;
  canary_replays: number;
  corridor_visits: number;
  shadow_trapped: number;
  tarpit_active: number;
  tarpit_limit: number;
}

export interface ICEDecoySpec {
  path: string;
  prefix: boolean;
  kind: string;
  content_type: string;
  description: string;
}

export interface ICEEvidenceRecord {
  filename: string;
  timestamp: string;
  trigger: string;
  scope: string;
  target?: string;
  reason: string;
  sha256: string;
  encrypted: boolean;
  pq_suite?: string;
  size_bytes: number;
}

export interface ICEStatus {
  level: number;
  level_tag: string;
  lockdown: ICELockdownInfo;
  revoked_session_count: number;
  revoked_sessions: ICERevokedSession[];
  active_stream_count: number;
  liminal?: ICELiminalStats;
  chain_valid: boolean;
  recent_events: ICEEvent[];
  trusted_proxies_configured: boolean;
  trusted_proxy_count: number;
  untrusted_proxy_headers_seen: number;
  untrusted_proxy_peer?: string;
  runner_configured: boolean;
  runner_resync_active: boolean;
  pq_evidence_configured: boolean;
  pq_evidence_suite?: string;
  pq_evidence_source: "env" | "keydir" | "none";
  pq_evidence_required: boolean;
  evidence_count: number;
  recent_evidence: ICEEvidenceRecord[];
}

export interface ICEDecoysResponse {
  decoys: ICEDecoySpec[];
  stats: ICELiminalStats;
  fresh_canary: string;
}

export interface ICEEvidenceResponse {
  evidence_dir_configured: boolean;
  pq_pubkey_configured: boolean;
  pq_suite?: string;
  pq_source: "env" | "keydir" | "none";
  pq_required: boolean;
  count: number;
  records: ICEEvidenceRecord[];
}

export interface ICERevokeResult {
  ok: boolean;
  level: string;
  jti: string;
  shadow: boolean;
  ejected_streams: number;
}
