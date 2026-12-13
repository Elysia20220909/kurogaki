// ---- KUROGAKI // CONTAINMENT OPS (RFC 0011) ----

export type GameICELevel = "NORMAL" | "WHITE_ICE" | "BLUE_ICE" | "RED_ICE" | "BLACK_ICE" | "ABSOLUTE_ICE";
export type GamePhase = "INTERRUPT" | "COMMAND" | "FINISHED";
export type GameRunStatus = "active" | "won" | "lost";
export type GameNodeKind = "session" | "task";
export type GameNodeStatus = "active" | "mirror_hall" | "blocked" | "eliminated";
export type GameActionID =
  | "cert_inspect"
  | "deploy_canary"
  | "shadow_mirror"
  | "apply_aegis_rule"
  | "blue_ice_block"
  | "red_ice_revoke"
  | "black_ice_kill"
  | "absolute_ice";

export type GameModuleID =
  | "deep_packet_lens"
  | "layered_corridor"
  | "aegis_dry_run"
  | "zero_latency_reflex"
  | "isolated_task_launcher"
  | "overclocked_bus";

export interface GameModuleMeta {
  id: GameModuleID;
  name: string;
  unlock_hint: string;
  effect: string;
  unlocked: boolean;
}

export interface GameAchievementMeta {
  id: string;
  name: string;
  description: string;
  unlocked: boolean;
}

export interface GameLLMProfileOption {
  id: number;
  name: string;
  model: string;
}

export interface GameRunOptions {
  mode?: "campaign" | "endless";
  stage_id?: string;
  seed?: number;
  modules?: GameModuleID[];
  llm_enabled?: boolean;
  llm_profile_id?: number;
}

export interface GameRuleDryRunPreview {
  tp: number;
  fp: number;
  precision?: number | null;
  recall?: number | null;
}

export interface GameNode {
  id: string;
  name: string;
  kind: GameNodeKind;
  role: string;
  status: GameNodeStatus;
  signals: string[];
  revealed: boolean;
  truth?: "benign" | "hostile" | "";
  enemy_stage?: "RECON" | "STAGING" | "EXFIL" | "";
  threat_kind?: string;
  in_mirror_hall: boolean;
  suspicion: number;
  blocked_this_turn: boolean;
  canary_tripped: boolean;
  cert_notes?: string;
  orphan_shield?: boolean;
  lens_hint?: boolean;
}

export interface GameRuleCandidate {
  id: string;
  name: string;
  description: string;
  source: "copilot" | "poisoned_copilot" | string;
  rule_summary: string;
  dry_run_preview?: GameRuleDryRunPreview;
}

export interface GameRuleEvalSummary {
  rule_id: string;
  rule_name: string;
  rule_sha256: string;
  turn: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision?: number | null;
  recall?: number | null;
  false_positive_rate?: number | null;
  matched_attack_ids: string[];
  false_positive_ids: string[];
}

export interface GameInterrupt {
  id: string;
  turn: number;
  source: string;
  untrusted_source: string;
  headline: string;
  prompt: string;
  untrusted_data: string;
  time_limit_sec: number;
  started_at_unix_ms?: number;
  deadline_unix_ms?: number;
  remaining_ms?: number;
}

export interface GameInterruptResult {
  interrupt_id: string;
  choice: string;
  expected: string;
  correct: boolean;
  timed_out: boolean;
  explanation: string;
  combo: number;
  delta_exfil: number;
  delta_uptime: number;
  delta_evidence: number;
}

export interface GameLogEntry {
  turn: number;
  kind: "telemetry" | "canary" | "mirror" | "aegis" | "judgment" | "ice" | "copilot" | string;
  severity: "info" | "warn" | "critical" | "success" | string;
  message: string;
}

export interface GameAuditEntry {
  seq: number;
  turn: number;
  ice_level: GameICELevel;
  action: string;
  summary: string;
  prev_hash: string;
  hash: string;
}

export interface GameRunState {
  run_id: number;
  mode: string;
  stage_id: string;
  stage_number: number;
  stage_title: string;
  stage_briefing: string;
  seed?: number;
  wave?: number;
  wave_reached?: number;
  equipped_modules?: GameModuleID[];
  llm_enabled?: boolean;
  llm_profile_id?: number;
  llm_status?: "off" | "live" | "fallback" | string;
  enemy_taunt?: string;
  difficulty_mult: number;
  simulation_only: boolean;
  turn: number;
  max_turns: number;
  phase: GamePhase;
  status: GameRunStatus;
  outcome: string;
  highest_ice: GameICELevel;
  exfiltration: number;
  uptime: number;
  evidence: number;
  ap: number;
  max_ap: number;
  score: number;
  wave_bonus_score?: number;
  rank: string;
  perfect_seal: boolean;
  used_absolute_ice: boolean;
  judgment_combo: number;
  max_judgment_combo: number;
  correct_judgments: number;
  wrong_judgments: number;
  total_tp: number;
  total_fp: number;
  misclick_ice: number;
  mirror_evidence?: number;
  orphan_kills?: number;
  orphan_escapes?: number;
  nodes: GameNode[];
  deployed_canaries: string[];
  available_decoys: string[];
  rule_candidates: GameRuleCandidate[];
  active_rule_id: string;
  last_rule_eval?: GameRuleEvalSummary;
  pending_interrupt?: GameInterrupt;
  last_interrupt_result?: GameInterruptResult;
  copilot_note: string;
  logs: GameLogEntry[];
  audit_chain: GameAuditEntry[];
  audit_chain_valid: boolean;
  debrief_summary?: string;
}

export interface GameProgress {
  unlocked_stages: string[];
  unlocked_modules?: GameModuleID[];
  best_scores: Record<string, number>;
  best_ranks: Record<string, string>;
  achievements: string[];
  total_clears: number;
  total_runs: number;
  total_correct_judgments?: number;
  endless_best_wave?: number;
  endless_best_score?: number;
}

export interface GameStageMeta {
  id: string;
  number: number;
  title: string;
  subtitle: string;
  briefing: string;
  max_turns: number;
  difficulty_mult: number;
  highlights: string[];
  unlocked: boolean;
  coming_soon: boolean;
  best_score: number;
  best_rank: string;
}

export interface GameActionMeta {
  id: GameActionID;
  name: string;
  ap_cost: number;
  target_kind: string;
  description: string;
  risk_note: string;
}

export interface GameCatalogResponse {
  title: string;
  simulation_only: boolean;
  stages: GameStageMeta[];
  actions: GameActionMeta[];
  modules: GameModuleMeta[];
  achievements: GameAchievementMeta[];
  endless_unlocked: boolean;
  daily_seed: number;
  llm_profiles?: GameLLMProfileOption[];
  progress: GameProgress;
}

export interface GameHistoryItem {
  id: number;
  mode: string;
  stage_id: string;
  seed?: number;
  wave_reached?: number;
  llm_enabled?: boolean;
  status: string;
  outcome: string;
  rank: string;
  score: number;
  turns: number;
  used_absolute: boolean;
  started_at: string;
  finished_at?: string;
}
