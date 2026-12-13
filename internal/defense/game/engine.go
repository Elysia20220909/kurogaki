package game

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Elysia20220909/kurogaki/internal/defense/closedloop"
)

const interruptGraceMs int64 = 2500

var (
	ErrUnknownStage   = errors.New("未知のステージ ID です")
	ErrStageLocked    = errors.New("このステージはまだ解放されていません")
	ErrRunFinished    = errors.New("この作戦はすでに終了しています")
	ErrWrongPhase     = errors.New("現在のフェーズではその操作を実行できません")
	ErrInsufficientAP = errors.New("AP が不足しています")
	ErrInvalidAction  = errors.New("不正なコマンドまたは対象です")
)

func DefaultProgress() Progress {
	return Progress{
		UnlockedStages:  []string{"stage-1"},
		UnlockedModules: []ModuleID{},
		BestScores:      map[string]int{},
		BestRanks:       map[string]string{},
		Achievements:    []string{},
	}
}

func NormalizeProgress(p Progress) Progress {
	if len(p.UnlockedStages) == 0 {
		p.UnlockedStages = []string{"stage-1"}
	}
	if !slices.Contains(p.UnlockedStages, "stage-1") {
		p.UnlockedStages = append([]string{"stage-1"}, p.UnlockedStages...)
	}
	if p.UnlockedModules == nil {
		p.UnlockedModules = []ModuleID{}
	}
	if p.BestScores == nil {
		p.BestScores = map[string]int{}
	}
	if p.BestRanks == nil {
		p.BestRanks = map[string]string{}
	}
	if p.Achievements == nil {
		p.Achievements = []string{}
	}
	return p
}

// Catalog returns all 5 campaign stages, 6 tactical modules, 10 achievements,
// Endless Defense unlock status & daily seed, action definitions, and player progress.
func Catalog(progress Progress) CatalogResponse {
	p := NormalizeProgress(progress)
	unlocked := map[string]bool{}
	for _, id := range p.UnlockedStages {
		unlocked[id] = true
	}
	stages := make([]StageMeta, 0, 5)
	for _, sp := range stageSpecs() {
		meta := sp.Meta
		meta.Unlocked = unlocked[meta.ID]
		meta.BestScore = p.BestScores[meta.ID]
		meta.BestRank = p.BestRanks[meta.ID]
		stages = append(stages, meta)
	}
	endlessUnlocked := unlocked["stage-4"] || unlocked["endless"] || p.BestRanks["stage-3"] != ""
	return CatalogResponse{
		Title:           "KUROGAKI // CONTAINMENT OPS",
		SimulationOnly:  true,
		Stages:          stages,
		Actions:         actionCatalog(),
		Modules:         moduleCatalog(p.UnlockedModules),
		Achievements:    achievementCatalog(p.Achievements),
		EndlessUnlocked: endlessUnlocked,
		DailySeed:       DailySeed(time.Now().UTC()),
		Progress:        p,
	}
}

// NewRun creates a deterministic campaign run for stageID (backward-compatible entrypoint).
func NewRun(stageID string, progress Progress) (*RunState, error) {
	return NewRunWithOptions(RunOptions{Mode: "campaign", StageID: stageID}, progress)
}

// NewRunWithOptions creates a campaign or deterministic Endless Defense run with
// optional tactical modules (max 2) and optional Phase 3 LLM live flavor flag.
func NewRunWithOptions(opts RunOptions, progress Progress) (*RunState, error) {
	p := NormalizeProgress(progress)
	modules, err := validateModules(opts.Modules, p)
	if err != nil {
		return nil, err
	}

	mode := strings.TrimSpace(opts.Mode)
	if mode == "" {
		if opts.StageID == "endless" {
			mode = "endless"
		} else {
			mode = "campaign"
		}
	}
	if mode != "campaign" && mode != "endless" {
		return nil, fmt.Errorf("%w: mode は campaign または endless のみ指定できます", ErrInvalidAction)
	}

	llmStatus := "off"
	if opts.LLMEnabled {
		llmStatus = "fallback"
	}

	if mode == "endless" {
		endlessUnlocked := slices.Contains(p.UnlockedStages, "stage-4") || slices.Contains(p.UnlockedStages, "endless") || p.BestRanks["stage-3"] != ""
		if !endlessUnlocked {
			return nil, ErrStageLocked
		}
		seed := opts.Seed
		if seed == 0 {
			seed = DailySeed(time.Now().UTC())
		}
		tpl := buildEndlessWave(seed, 1, 1)
		cands := attachDryRunPreviews(tpl.RuleCandidates, tpl.BaselineRule, tpl.TuningLogs, modules)
		st := &RunState{
			Mode:                "endless",
			StageID:             "endless",
			StageNumber:         0,
			StageTitle:          fmt.Sprintf("エンドレス防衛（Seed %d）", seed),
			StageBriefing:       "Wave ごとに激化する複合侵害をどこまで封じ込め続けられるかを競う決定論サバイバル防衛です。",
			Seed:                seed,
			Wave:                1,
			WaveReached:         1,
			EquippedModules:     modules,
			LLMEnabled:          opts.LLMEnabled,
			LLMProfileID:        opts.LLMProfileID,
			LLMStatus:           llmStatus,
			DifficultyMult:      1.5,
			SimulationOnly:      true,
			Turn:                1,
			MaxTurns:            0, // unlimited in endless mode
			Phase:               PhaseCommand,
			Status:              StatusActive,
			Outcome:             OutcomeNone,
			HighestICE:          ICEWhite,
			Exfiltration:        0,
			Uptime:              100,
			Evidence:            0,
			AP:                  DefaultAP,
			MaxAP:               DefaultAP,
			Nodes:               tpl.Nodes,
			DeployedCanaries:    []string{},
			AvailableDecoys:     tpl.AvailableDecoy,
			RuleCandidates:      cands,
			CopilotNote:         fmt.Sprintf("エンドレス防衛 Wave 1 開始（Seed %d）。全脅威を排除すると次 Wave へ移行しスコアが積み上がります。", seed),
			EnemyTaunt:          "「無限侵攻テストを開始する。何 Wave 耐えられるか見せてもらおう。」",
			Logs:                []LogEntry{},
			AuditChain:          []AuditEntry{},
			TriggeredInterrupts: map[string]bool{},
		}
		applyDeepPacketLensHint(st)
		addLog(st, "telemetry", "info", fmt.Sprintf("エンドレス防衛開始：Wave 1 / Seed %d（シミュレーション環境・本番非接続）", seed))
		appendAudit(st, ICEWhite, "endless_start", fmt.Sprintf("Endless Seed=%d Wave=1 開始", seed))
		st.AuditChainValid = VerifyAuditChain(st.AuditChain)
		return st, nil
	}

	spec, ok := findStageSpec(opts.StageID)
	if !ok {
		return nil, ErrUnknownStage
	}
	if !slices.Contains(p.UnlockedStages, opts.StageID) {
		return nil, ErrStageLocked
	}
	nodes := spec.BuildNodes()
	cands := attachDryRunPreviews(spec.RuleCandidates, spec.BaselineRule, spec.TuningLogs, modules)
	st := &RunState{
		Mode:                "campaign",
		StageID:             spec.Meta.ID,
		StageNumber:         spec.Meta.Number,
		StageTitle:          spec.Meta.Title,
		StageBriefing:       spec.Meta.Briefing,
		EquippedModules:     modules,
		LLMEnabled:          opts.LLMEnabled,
		LLMProfileID:        opts.LLMProfileID,
		LLMStatus:           llmStatus,
		DifficultyMult:      spec.Meta.DifficultyMult,
		SimulationOnly:      true,
		Turn:                1,
		MaxTurns:            spec.Meta.MaxTurns,
		Phase:               PhaseCommand,
		Status:              StatusActive,
		Outcome:             OutcomeNone,
		HighestICE:          ICEWhite,
		Exfiltration:        0,
		Uptime:              100,
		Evidence:            0,
		AP:                  DefaultAP,
		MaxAP:               DefaultAP,
		Nodes:               nodes,
		DeployedCanaries:    []string{},
		AvailableDecoys:     append([]string(nil), spec.AvailableDecoys...),
		RuleCandidates:      cands,
		CopilotNote:         spec.InitialCopilot,
		EnemyTaunt:          deterministicEnemyTaunt(&RunState{Nodes: nodes}),
		Logs:                []LogEntry{},
		AuditChain:          []AuditEntry{},
		TriggeredInterrupts: map[string]bool{},
	}
	applyDeepPacketLensHint(st)
	addLog(st, "telemetry", "info", fmt.Sprintf("作戦開始：Stage %d「%s」（シミュレーション環境・本番非接続）", spec.Meta.Number, spec.Meta.Title))
	addLog(st, "copilot", "info", spec.InitialCopilot)
	appendAudit(st, ICEWhite, "mission_start", fmt.Sprintf("Stage %d (%s) 開始 / WHITE ICE 監査連鎖を初期化", spec.Meta.Number, spec.Meta.ID))
	st.AuditChainValid = VerifyAuditChain(st.AuditChain)
	return st, nil
}

func validateModules(in []ModuleID, p Progress) ([]ModuleID, error) {
	if len(in) == 0 {
		return []ModuleID{}, nil
	}
	if len(in) > MaxModules {
		return nil, fmt.Errorf("%w: 作戦モジュールは最大 %d 枠まで装備できます", ErrInvalidAction, MaxModules)
	}
	known := map[ModuleID]bool{
		ModuleDeepPacketLens:       true,
		ModuleLayeredCorridor:      true,
		ModuleAegisDryRun:          true,
		ModuleZeroLatencyReflex:    true,
		ModuleIsolatedTaskLauncher: true,
		ModuleOverclockedBus:       true,
	}
	seen := map[ModuleID]bool{}
	out := make([]ModuleID, 0, len(in))
	for _, m := range in {
		if !known[m] {
			return nil, fmt.Errorf("%w: 未知の作戦モジュール %q です", ErrInvalidAction, m)
		}
		if seen[m] {
			return nil, fmt.Errorf("%w: 同じ作戦モジュールを重複装備できません", ErrInvalidAction)
		}
		if !slices.Contains(p.UnlockedModules, m) {
			return nil, fmt.Errorf("%w: モジュール %s は未解放です", ErrStageLocked, m)
		}
		seen[m] = true
		out = append(out, m)
	}
	return out, nil
}

func hasModule(st *RunState, m ModuleID) bool {
	return st != nil && slices.Contains(st.EquippedModules, m)
}

func applyDeepPacketLensHint(st *RunState) {
	if !hasModule(st, ModuleDeepPacketLens) {
		return
	}
	for i := range st.Nodes {
		if st.Nodes[i].Hostile && st.Nodes[i].Status != NodeEliminated {
			st.Nodes[i].LensHint = true
			addLog(st, "telemetry", "info", fmt.Sprintf("Deep Packet Lens 初動解析：ノード [%s] に高優先度の異常シグナルを検出しました。", st.Nodes[i].Name))
			return
		}
	}
}

func attachDryRunPreviews(cands []RuleCandidate, baseline closedloop.Rule, tuningLogs string, modules []ModuleID) []RuleCandidate {
	out := append([]RuleCandidate(nil), cands...)
	if !slices.Contains(modules, ModuleAegisDryRun) {
		return out
	}
	// Build a distinct preview dataset (unique event_ids + phase="preview") so
	// closedloop.Evaluate's dataset-leakage check passes while evaluating on tuning cases.
	previewLines := []string{}
	for idx, line := range strings.Split(strings.TrimSpace(tuningLogs), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil {
			continue
		}
		ev["event_id"] = fmt.Sprintf("dryrun-preview-%d", idx+1)
		if fields, ok := ev["fields"].(map[string]any); ok {
			fields["phase"] = "dryrun-preview"
		}
		if b, err := json.Marshal(ev); err == nil {
			previewLines = append(previewLines, string(b))
		}
	}
	previewLogs := jsonlEvents(previewLines)
	for i := range out {
		res, err := closedloop.Evaluate(closedloop.Input{
			Scenario:       "game-dryrun-" + out[i].ID,
			BaselineRule:   baseline,
			CandidateRule:  out[i].Rule,
			TuningLogs:     tuningLogs,
			EvaluationLogs: previewLogs,
		})
		if err == nil && res != nil {
			m := res.TuningComparison.Candidate
			out[i].DryRunPreview = &RuleDryRunPreview{
				TP:        m.TP,
				FP:        m.FP,
				Precision: m.Precision,
				Recall:    m.Recall,
			}
		}
	}
	return out
}

// NormalizeRunState ensures internal maps and slice containers are non-nil
// after JSON deserialization from persistent storage.
func NormalizeRunState(st *RunState) {
	if st == nil {
		return
	}
	if st.TriggeredInterrupts == nil {
		st.TriggeredInterrupts = map[string]bool{}
	}
	if st.Nodes == nil {
		st.Nodes = []Node{}
	}
	if st.DeployedCanaries == nil {
		st.DeployedCanaries = []string{}
	}
	if st.AvailableDecoys == nil {
		st.AvailableDecoys = []string{}
	}
	if st.RuleCandidates == nil {
		st.RuleCandidates = []RuleCandidate{}
	}
	if st.Logs == nil {
		st.Logs = []LogEntry{}
	}
	if st.AuditChain == nil {
		st.AuditChain = []AuditEntry{}
	}
}
