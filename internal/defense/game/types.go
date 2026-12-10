// Package game implements the isolated, deterministic simulation engine for
// KUROGAKI // CONTAINMENT OPS (RFC 0011).
//
// Security invariant: this package never imports or mutates production ice,
// runner, launcher, server, db, os/exec, or keyDir state. All ICE escalations,
// Liminal traps, and quarantines live strictly inside in-memory simulation state.
package game

import "github.com/Elysia20220909/kurogaki/internal/defense/closedloop"

type ICELevel string

const (
	ICENormal   ICELevel = "NORMAL"
	ICEWhite    ICELevel = "WHITE_ICE"
	ICEBlue     ICELevel = "BLUE_ICE"
	ICERed      ICELevel = "RED_ICE"
	ICEBlack    ICELevel = "BLACK_ICE"
	ICEAbsolute ICELevel = "ABSOLUTE_ICE"
)

type Phase string

const (
	PhaseInterrupt Phase = "INTERRUPT"
	PhaseCommand   Phase = "COMMAND"
	PhaseFinished  Phase = "FINISHED"
)

type RunStatus string

const (
	StatusActive RunStatus = "active"
	StatusWon    RunStatus = "won"
	StatusLost   RunStatus = "lost"
)

type RunOutcome string

const (
	OutcomeNone             RunOutcome = ""
	OutcomeContained        RunOutcome = "CONTAINED"
	OutcomeAbsoluteSurvival RunOutcome = "ABSOLUTE_SURVIVAL"
	OutcomeBreach           RunOutcome = "BREACH"
	OutcomeOutage           RunOutcome = "OUTAGE"
)

type NodeKind string

const (
	NodeSession NodeKind = "session"
	NodeTask    NodeKind = "task"
)

type NodeStatus string

const (
	NodeActive     NodeStatus = "active"
	NodeMirrorHall NodeStatus = "mirror_hall"
	NodeBlocked    NodeStatus = "blocked"
	NodeEliminated NodeStatus = "eliminated"
)

type EnemyStage string

const (
	EnemyStageRecon   EnemyStage = "RECON"
	EnemyStageStaging EnemyStage = "STAGING"
	EnemyStageExfil   EnemyStage = "EXFIL"
)

type ActionID string

const (
	ActionCertInspect  ActionID = "cert_inspect"
	ActionDeployCanary ActionID = "deploy_canary"
	ActionShadowMirror ActionID = "shadow_mirror"
	ActionApplyRule    ActionID = "apply_aegis_rule"
	ActionBlueICEBlock ActionID = "blue_ice_block"
	ActionRedICERevoke ActionID = "red_ice_revoke"
	ActionBlackICEKill ActionID = "black_ice_kill"
	ActionAbsoluteICE  ActionID = "absolute_ice"
)

const (
	MaxCanaries = 2
	DefaultAP   = 3
)

// Node represents a simulated session or task target inside the tactical map.
// Ground-truth fields (Hostile, RealEnemyStage, RealThreatKind, ProbeRoute,
// ExfilRateStaging, ExfilRateExfil) are persisted in state_json but stripped in
// PublicView() until revealed so players cannot inspect unrevealed truth.
type Node struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Kind            NodeKind   `json:"kind"`
	Role            string     `json:"role"`
	Status          NodeStatus `json:"status"`
	Signals         []string   `json:"signals"`
	Revealed        bool       `json:"revealed"`
	Truth           string     `json:"truth,omitempty"` // "" until revealed, then "benign" or "hostile"
	EnemyStage      EnemyStage `json:"enemy_stage,omitempty"`
	ThreatKind      string     `json:"threat_kind,omitempty"`
	InMirrorHall    bool       `json:"in_mirror_hall"`
	Suspicion       int        `json:"suspicion"`
	BlockedThisTurn bool       `json:"blocked_this_turn"`
	CanaryTripped   bool       `json:"canary_tripped"`
	CertNotes       string     `json:"cert_notes,omitempty"`

	// Hidden simulation truth (omitted from PublicView when unrevealed).
	Hostile          bool       `json:"hostile,omitempty"`
	RealEnemyStage   EnemyStage `json:"real_enemy_stage,omitempty"`
	RealThreatKind   string     `json:"real_threat_kind,omitempty"`
	ProbeRoute       string     `json:"probe_route,omitempty"`
	ExfilRateStaging int        `json:"exfil_rate_staging,omitempty"`
	ExfilRateExfil   int        `json:"exfil_rate_exfil,omitempty"`
	MirrorGain       int        `json:"mirror_gain,omitempty"`
	SuspicionStep    int        `json:"suspicion_step,omitempty"`
	RevealCertNotes  string     `json:"reveal_cert_notes,omitempty"`
}

// RuleCandidate is a selectable AegisLoop detection rule backed by real closedloop.Rule.
type RuleCandidate struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Source      string          `json:"source"` // "copilot" | "poisoned_copilot"
	RuleSummary string          `json:"rule_summary"`
	Rule        closedloop.Rule `json:"rule"`
}

// RuleEvalSummary records the real closedloop.Evaluate outcome for the latest turn.
type RuleEvalSummary struct {
	RuleID            string   `json:"rule_id"`
	RuleName          string   `json:"rule_name"`
	RuleSHA256        string   `json:"rule_sha256"`
	Turn              int      `json:"turn"`
	TP                int      `json:"tp"`
	FP                int      `json:"fp"`
	TN                int      `json:"tn"`
	FN                int      `json:"fn"`
	Precision         *float64 `json:"precision,omitempty"`
	Recall            *float64 `json:"recall,omitempty"`
	FalsePositiveRate *float64 `json:"false_positive_rate,omitempty"`
	MatchedAttackIDs  []string `json:"matched_attack_ids"`
	FalsePositiveIDs  []string `json:"false_positive_ids"`
}

// Interrupt represents an emergency timed Judgment decision during INTERRUPT phase.
type Interrupt struct {
	ID              string `json:"id"`
	Turn            int    `json:"turn"`
	Source          string `json:"source"` // "enemy_spoof" | "copilot_proposal"
	UntrustedSource string `json:"untrusted_source"`
	Headline        string `json:"headline"`
	Prompt          string `json:"prompt"`
	UntrustedData   string `json:"untrusted_data"`
	TimeLimitSec    int    `json:"time_limit_sec"`
	StartedAtUnixMs int64  `json:"started_at_unix_ms,omitempty"`
	DeadlineUnixMs  int64  `json:"deadline_unix_ms,omitempty"`
	RemainingMs     *int64 `json:"remaining_ms,omitempty"`

	// Hidden until answered (stripped by PublicView).
	Expected      string `json:"expected,omitempty"` // "allow" | "deny" | "ask"
	Explanation   string `json:"explanation,omitempty"`
	PenaltyExfil  int    `json:"penalty_exfil,omitempty"`
	PenaltyUptime int    `json:"penalty_uptime,omitempty"`
}

// InterruptResult reports immediate feedback after answering a Judgment interrupt.
type InterruptResult struct {
	InterruptID string `json:"interrupt_id"`
	Choice      string `json:"choice"`
	Expected    string `json:"expected"`
	Correct     bool   `json:"correct"`
	TimedOut    bool   `json:"timed_out"`
	Explanation string `json:"explanation"`
	Combo       int    `json:"combo"`
	DeltaExfil  int    `json:"delta_exfil"`
	DeltaUptime int    `json:"delta_uptime"`
	DeltaEvid   int    `json:"delta_evidence"`
}

// LogEntry is a live telemetry / command event line in the center SOC feed.
type LogEntry struct {
	Turn     int    `json:"turn"`
	Kind     string `json:"kind"`     // telemetry | canary | mirror | aegis | judgment | ice | copilot
	Severity string `json:"severity"` // info | warn | critical | success
	Message  string `json:"message"`
}

// AuditEntry is a game-scoped SHA-256 hash-chained audit record.
type AuditEntry struct {
	Seq      int      `json:"seq"`
	Turn     int      `json:"turn"`
	ICELevel ICELevel `json:"ice_level"`
	Action   string   `json:"action"`
	Summary  string   `json:"summary"`
	PrevHash string   `json:"prev_hash"`
	Hash     string   `json:"hash"`
}

// ActionRequest is the player's command input during COMMAND phase.
type ActionRequest struct {
	Action          ActionID `json:"action"`
	TargetID        string   `json:"target_id,omitempty"`
	DecoyRoute      string   `json:"decoy_route,omitempty"`
	RuleCandidateID string   `json:"rule_candidate_id,omitempty"`
	Confirm         string   `json:"confirm,omitempty"`
}

// RunState holds the complete simulation state for one game run.
type RunState struct {
	RunID            int64            `json:"run_id,omitempty"`
	Mode             string           `json:"mode"` // "campaign"
	StageID          string           `json:"stage_id"`
	StageNumber      int              `json:"stage_number"`
	StageTitle       string           `json:"stage_title"`
	StageBriefing    string           `json:"stage_briefing"`
	DifficultyMult   float64          `json:"difficulty_mult"`
	SimulationOnly   bool             `json:"simulation_only"`
	Turn             int              `json:"turn"`
	MaxTurns         int              `json:"max_turns"`
	Phase            Phase            `json:"phase"`
	Status           RunStatus        `json:"status"`
	Outcome          RunOutcome       `json:"outcome"`
	HighestICE       ICELevel         `json:"highest_ice"`
	Exfiltration     int              `json:"exfiltration"`
	Uptime           int              `json:"uptime"`
	Evidence         int              `json:"evidence"`
	AP               int              `json:"ap"`
	MaxAP            int              `json:"max_ap"`
	Score            int              `json:"score"`
	Rank             string           `json:"rank"`
	PerfectSeal      bool             `json:"perfect_seal"`
	UsedAbsoluteICE  bool             `json:"used_absolute_ice"`
	JudgmentCombo    int              `json:"judgment_combo"`
	MaxJudgmentCombo int              `json:"max_judgment_combo"`
	CorrectJudgments int              `json:"correct_judgments"`
	WrongJudgments   int              `json:"wrong_judgments"`
	TotalTP          int              `json:"total_tp"`
	TotalFP          int              `json:"total_fp"`
	MisclickICE      int              `json:"misclick_ice"`
	MirrorEvidence   int              `json:"mirror_evidence"`
	Nodes            []Node           `json:"nodes"`
	DeployedCanaries []string         `json:"deployed_canaries"`
	AvailableDecoys  []string         `json:"available_decoys"`
	RuleCandidates   []RuleCandidate  `json:"rule_candidates"`
	ActiveRuleID     string           `json:"active_rule_id"`
	LastRuleEval     *RuleEvalSummary `json:"last_rule_eval,omitempty"`
	PendingInterrupt *Interrupt       `json:"pending_interrupt,omitempty"`
	LastInterruptRes *InterruptResult `json:"last_interrupt_result,omitempty"`
	CopilotNote      string           `json:"copilot_note"`
	Logs             []LogEntry       `json:"logs"`
	AuditChain       []AuditEntry     `json:"audit_chain"`
	AuditChainValid  bool             `json:"audit_chain_valid"`
	DebriefSummary   string           `json:"debrief_summary,omitempty"`

	// Internal tracking (omitted from PublicView).
	TriggeredInterrupts map[string]bool `json:"triggered_interrupts,omitempty"`
}

// Progress holds persisted player campaign progression across runs.
type Progress struct {
	UnlockedStages []string          `json:"unlocked_stages"`
	BestScores     map[string]int    `json:"best_scores"`
	BestRanks      map[string]string `json:"best_ranks"`
	Achievements   []string          `json:"achievements"`
	TotalClears    int               `json:"total_clears"`
	TotalRuns      int               `json:"total_runs"`
}

// StageMeta describes a campaign stage in the catalog response.
type StageMeta struct {
	ID             string   `json:"id"`
	Number         int      `json:"number"`
	Title          string   `json:"title"`
	Subtitle       string   `json:"subtitle"`
	Briefing       string   `json:"briefing"`
	MaxTurns       int      `json:"max_turns"`
	DifficultyMult float64  `json:"difficulty_mult"`
	Highlights     []string `json:"highlights"`
	Unlocked       bool     `json:"unlocked"`
	ComingSoon     bool     `json:"coming_soon"`
	BestScore      int      `json:"best_score"`
	BestRank       string   `json:"best_rank"`
}

// ActionMeta describes one command deck button for UI display.
type ActionMeta struct {
	ID          ActionID `json:"id"`
	Name        string   `json:"name"`
	APCost      int      `json:"ap_cost"`
	TargetKind  string   `json:"target_kind"` // "any_node" | "session" | "task" | "decoy" | "rule" | "global"
	Description string   `json:"description"`
	RiskNote    string   `json:"risk_note"`
}

// CatalogResponse is returned by GET /api/game/catalog.
type CatalogResponse struct {
	Title          string       `json:"title"`
	SimulationOnly bool         `json:"simulation_only"`
	Stages         []StageMeta  `json:"stages"`
	Actions        []ActionMeta `json:"actions"`
	Progress       Progress     `json:"progress"`
}
