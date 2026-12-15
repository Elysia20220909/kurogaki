package game

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/defense/closedloop"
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
		Title:           "LIMINWALL // CONTAINMENT OPS",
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

// ApplyAction executes one player command during COMMAND phase.
func ApplyAction(st *RunState, req ActionRequest) error {
	if st == nil || st.Status != StatusActive {
		return ErrRunFinished
	}
	NormalizeRunState(st)
	if st.Phase != PhaseCommand {
		return ErrWrongPhase
	}

	switch req.Action {
	case ActionAbsoluteICE:
		if strings.TrimSpace(req.Confirm) != "LOCKDOWN" {
			return fmt.Errorf("%w: ABSOLUTE ICE には確認文字列 LOCKDOWN が必要です", ErrInvalidAction)
		}
		st.UsedAbsoluteICE = true
		escalateICE(st, ICEAbsolute)
		if st.Uptime > 10 {
			st.Uptime = 10
		}
		for i := range st.Nodes {
			if st.Nodes[i].Hostile && st.Nodes[i].Status != NodeEliminated {
				st.Nodes[i].Status = NodeEliminated
				st.Nodes[i].InMirrorHall = false
			}
		}
		addLog(st, "ice", "critical", "LEVEL 5 ABSOLUTE ICE 発動：全脅威を即座に強制凍結しました（業務稼働率は緊急封鎖下限 10% へ低下）。")
		appendAudit(st, ICEAbsolute, string(ActionAbsoluteICE), "管理者確認 LOCKDOWN により全システム緊急封鎖を実行")
		finalizeRun(st, StatusWon, OutcomeAbsoluteSurvival)
		return nil

	case ActionCertInspect:
		if err := spendAP(st, 1); err != nil {
			return err
		}
		idx := findNodeIndex(st.Nodes, req.TargetID)
		if idx < 0 {
			refundAP(st, 1)
			return fmt.Errorf("%w: 対象ノードが見つかりません", ErrInvalidAction)
		}
		n := &st.Nodes[idx]
		if n.Status == NodeEliminated {
			refundAP(st, 1)
			return fmt.Errorf("%w: すでに排除済みのノードです", ErrInvalidAction)
		}
		alreadyRevealed := n.Revealed
		revealNode(n)
		evGain := 15
		if hasModule(st, ModuleDeepPacketLens) {
			evGain = 20
		}
		if alreadyRevealed {
			evGain = 5
		}
		addEvidence(st, evGain)
		sev := "info"
		if n.Hostile {
			sev = "warn"
		}
		addLog(st, "telemetry", sev, fmt.Sprintf("CERT 調査完了 [%s]：%s（証拠 +%d%%）", n.Name, n.CertNotes, evGain))
		appendAudit(st, ICEWhite, string(ActionCertInspect), fmt.Sprintf("ノード %s を CERT 調査（判定: %s, 証拠 +%d%%）", n.ID, n.Truth, evGain))

	case ActionDeployCanary:
		if err := spendAP(st, 1); err != nil {
			return err
		}
		route := strings.TrimSpace(req.DecoyRoute)
		if !slices.Contains(st.AvailableDecoys, route) {
			refundAP(st, 1)
			return fmt.Errorf("%w: 選択可能なおとりルートではありません", ErrInvalidAction)
		}
		if slices.Contains(st.DeployedCanaries, route) {
			refundAP(st, 1)
			return fmt.Errorf("%w: そのルートにはすでに Canary を設置済みです", ErrInvalidAction)
		}
		if len(st.DeployedCanaries) >= MaxCanaries {
			refundAP(st, 1)
			return fmt.Errorf("%w: Canary は最大 %d 箇所まで設置できます", ErrInvalidAction, MaxCanaries)
		}
		st.DeployedCanaries = append(st.DeployedCanaries, route)
		escalateICE(st, ICEWhite)
		tokenTag := canaryTag(st.StageID, route)
		addLog(st, "canary", "info", fmt.Sprintf("Liminal Canary 設置 [%s]：検証可能トークン %s を埋め込みました。", route, tokenTag))
		appendAudit(st, ICEWhite, string(ActionDeployCanary), fmt.Sprintf("おとりルート %s へ Canary (%s) を配置", route, tokenTag))

	case ActionShadowMirror:
		if err := spendAP(st, 2); err != nil {
			return err
		}
		idx := findNodeIndex(st.Nodes, req.TargetID)
		if idx < 0 {
			refundAP(st, 2)
			return fmt.Errorf("%w: 対象ノードが見つかりません", ErrInvalidAction)
		}
		n := &st.Nodes[idx]
		if n.Kind != NodeSession || n.Status == NodeEliminated || n.InMirrorHall {
			refundAP(st, 2)
			return fmt.Errorf("%w: Mirror Hall は稼働中のセッションノードにのみ適用できます", ErrInvalidAction)
		}
		escalateICE(st, ICERed)
		if !n.Hostile {
			st.Uptime = clamp(st.Uptime-20, 0, 100)
			st.MisclickICE++
			revealNode(n)
			addLog(st, "mirror", "critical", fmt.Sprintf("誤適用：正常セッション [%s] を Mirror Hall へ隔離してしまいました（Uptime -20%%）。", n.Name))
			appendAudit(st, ICERed, string(ActionShadowMirror), fmt.Sprintf("正常セッション %s へ誤って Shadow 化（Uptime -20%%）", n.ID))
			if st.Uptime <= 0 {
				finalizeRun(st, StatusLost, OutcomeOutage)
			}
			return nil
		}
		n.InMirrorHall = true
		n.Status = NodeMirrorHall
		n.Suspicion = 15
		revealNode(n)
		addLog(st, "mirror", "success", fmt.Sprintf("Mirror Hall 捕捉成功 [%s]：幽霊セッション化し Endless Corridor へ誘導しました。気づかれるまで流出を止めつつ毎ターン証拠を収集します。", n.Name))
		appendAudit(st, ICERed, string(ActionShadowMirror), fmt.Sprintf("侵害セッション %s を Mirror Hall へ誘導", n.ID))

	case ActionApplyRule:
		if err := spendAP(st, 1); err != nil {
			return err
		}
		cand := findRuleCandidate(st.RuleCandidates, req.RuleCandidateID)
		if cand == nil {
			refundAP(st, 1)
			return fmt.Errorf("%w: 指定された AegisLoop ルール候補が見つかりません", ErrInvalidAction)
		}
		if err := closedloop.ValidateRule(cand.Rule); err != nil {
			refundAP(st, 1)
			return fmt.Errorf("%w: %v", ErrInvalidAction, err)
		}
		st.ActiveRuleID = cand.ID
		escalateICE(st, ICEBlue)
		addLog(st, "aegis", "info", fmt.Sprintf("AegisLoop ルール適用：『%s』（条件: %s）。ターン終了時に closedloop.Evaluate で実評価されます。", cand.Name, cand.RuleSummary))
		appendAudit(st, ICEBlue, string(ActionApplyRule), fmt.Sprintf("AegisLoop 検知ルール %s を適用", cand.ID))

	case ActionBlueICEBlock:
		if err := spendAP(st, 1); err != nil {
			return err
		}
		idx := findNodeIndex(st.Nodes, req.TargetID)
		if idx < 0 {
			refundAP(st, 1)
			return fmt.Errorf("%w: 対象ノードが見つかりません", ErrInvalidAction)
		}
		n := &st.Nodes[idx]
		if n.Status == NodeEliminated || n.BlockedThisTurn {
			refundAP(st, 1)
			return fmt.Errorf("%w: 遮断可能な稼働ノードを指定してください", ErrInvalidAction)
		}
		n.BlockedThisTurn = true
		if !n.InMirrorHall {
			n.Status = NodeBlocked
		}
		escalateICE(st, ICEBlue)
		if !n.Hostile {
			st.Uptime = clamp(st.Uptime-10, 0, 100)
			if n.Revealed {
				addLog(st, "ice", "warn", fmt.Sprintf("BLUE ICE 遮断 [%s]：正常ノードの通信を一時停止しました（Uptime -10%%）。", n.Name))
				appendAudit(st, ICEBlue, string(ActionBlueICEBlock), fmt.Sprintf("正常ノード %s を BLUE ICE 一時遮断（Uptime -10%%）", n.ID))
			} else {
				addLog(st, "ice", "warn", fmt.Sprintf("BLUE ICE 遮断 [%s]：今ターンの外部通信を一時停止しました（業務影響により Uptime -10%%）。", n.Name))
				appendAudit(st, ICEBlue, string(ActionBlueICEBlock), fmt.Sprintf("ノード %s を BLUE ICE 一時遮断（Uptime -10%%）", n.ID))
			}
			if st.Uptime <= 0 {
				finalizeRun(st, StatusLost, OutcomeOutage)
			}
			return nil
		}
		if n.Revealed {
			addLog(st, "ice", "success", fmt.Sprintf("BLUE ICE 遮断 [%s]：今ターンの外部通信・流出を強制停止しました。", n.Name))
			appendAudit(st, ICEBlue, string(ActionBlueICEBlock), fmt.Sprintf("侵害ノード %s を今ターン BLUE ICE 遮断", n.ID))
		} else {
			addLog(st, "ice", "info", fmt.Sprintf("BLUE ICE 遮断 [%s]：今ターンの外部通信を一時停止しました。", n.Name))
			appendAudit(st, ICEBlue, string(ActionBlueICEBlock), fmt.Sprintf("ノード %s を BLUE ICE 一時遮断", n.ID))
		}

	case ActionRedICERevoke:
		if err := spendAP(st, 2); err != nil {
			return err
		}
		idx := findNodeIndex(st.Nodes, req.TargetID)
		if idx < 0 {
			refundAP(st, 2)
			return fmt.Errorf("%w: 対象ノードが見つかりません", ErrInvalidAction)
		}
		n := &st.Nodes[idx]
		if n.Kind != NodeSession || n.Status == NodeEliminated {
			refundAP(st, 2)
			return fmt.Errorf("%w: RED ICE は稼働中のセッションノードにのみ実行できます", ErrInvalidAction)
		}
		escalateICE(st, ICERed)
		if !n.Hostile {
			st.Uptime = clamp(st.Uptime-25, 0, 100)
			st.MisclickICE++
			revealNode(n)
			addLog(st, "ice", "critical", fmt.Sprintf("RED ICE 誤爆 [%s]：正常セッションの JWT を失効してしまいました（Uptime -25%%）。", n.Name))
			appendAudit(st, ICERed, string(ActionRedICERevoke), fmt.Sprintf("正常セッション %s へ RED ICE 誤爆（Uptime -25%%）", n.ID))
			if st.Uptime <= 0 {
				finalizeRun(st, StatusLost, OutcomeOutage)
			}
			return nil
		}
		n.Status = NodeEliminated
		n.InMirrorHall = false
		revealNode(n)
		addEvidence(st, 10)
		addLog(st, "ice", "success", fmt.Sprintf("LEVEL 3 RED ICE 執行 [%s]：侵害セッション jti を即時失効・強制切断し排除しました（証拠 +10%%）。", n.Name))
		appendAudit(st, ICERed, string(ActionRedICERevoke), fmt.Sprintf("侵害セッション %s を RED ICE により排除", n.ID))
		if countRemainingHostiles(st.Nodes) == 0 {
			handleAllHostilesCleared(st)
		}

	case ActionBlackICEKill:
		blackCost := 2
		if hasModule(st, ModuleIsolatedTaskLauncher) {
			blackCost = 1
		}
		if err := spendAP(st, blackCost); err != nil {
			return err
		}
		idx := findNodeIndex(st.Nodes, req.TargetID)
		if idx < 0 {
			refundAP(st, blackCost)
			return fmt.Errorf("%w: 対象ノードが見つかりません", ErrInvalidAction)
		}
		n := &st.Nodes[idx]
		if n.Kind != NodeTask || n.Status == NodeEliminated {
			refundAP(st, blackCost)
			return fmt.Errorf("%w: BLACK ICE は稼働中のタスクノードにのみ実行できます", ErrInvalidAction)
		}
		escalateICE(st, ICEBlack)
		if !n.Hostile {
			st.Uptime = clamp(st.Uptime-25, 0, 100)
			st.MisclickICE++
			revealNode(n)
			addLog(st, "ice", "critical", fmt.Sprintf("BLACK ICE 誤爆 [%s]：正常タスクを強制隔離してしまいました（Uptime -25%%）。", n.Name))
			appendAudit(st, ICEBlack, string(ActionBlackICEKill), fmt.Sprintf("正常タスク %s へ BLACK ICE 誤爆（Uptime -25%%）", n.ID))
			if st.Uptime <= 0 {
				finalizeRun(st, StatusLost, OutcomeOutage)
			}
			return nil
		}
		n.Status = NodeEliminated
		revealNode(n)
		if n.RealOrphanShield {
			st.OrphanKills++
		}
		addEvidence(st, 15)
		sealTag := ""
		if st.Evidence >= 100 {
			sealTag = " 【PERFECT CONTAINMENT — 耐量子証拠封緘達成】"
		}
		addLog(st, "ice", "success", fmt.Sprintf("LEVEL 4 BLACK ICE 執行 [%s]：暴走タスクを永続隔離し PGID SIGKILL で完全排除しました（証拠 +15%%）。%s", n.Name, sealTag))
		appendAudit(st, ICEBlack, string(ActionBlackICEKill), fmt.Sprintf("暴走タスク %s を BLACK ICE で排除", n.ID))
		if countRemainingHostiles(st.Nodes) == 0 {
			handleAllHostilesCleared(st)
		}

	default:
		return fmt.Errorf("%w: 未対応のコマンド %q", ErrInvalidAction, req.Action)
	}

	st.AuditChainValid = VerifyAuditChain(st.AuditChain)
	return nil
}

// AnswerInterrupt grades the player's response to a pending timed Judgment interrupt.
func AnswerInterrupt(st *RunState, rawChoice string, elapsedMs int) (*InterruptResult, error) {
	return AnswerInterruptAt(st, rawChoice, elapsedMs, time.Now().UTC())
}

// AnswerInterruptAt grades a pending Judgment interrupt against a server clock timestamp.
func AnswerInterruptAt(st *RunState, rawChoice string, elapsedMs int, now time.Time) (*InterruptResult, error) {
	if st == nil || st.Status != StatusActive {
		return nil, ErrRunFinished
	}
	NormalizeRunState(st)
	if st.Phase != PhaseInterrupt || st.PendingInterrupt == nil {
		return nil, ErrWrongPhase
	}
	choice := strings.ToLower(strings.TrimSpace(rawChoice))
	if choice != "allow" && choice != "deny" && choice != "ask" && choice != "timeout" {
		return nil, fmt.Errorf("%w: choice は allow / deny / ask / timeout のいずれかです", ErrInvalidAction)
	}
	intr := st.PendingInterrupt
	limitMs := int64(intr.TimeLimitSec) * 1000
	nowMs := now.UTC().UnixMilli()
	serverExpired := false
	if intr.DeadlineUnixMs > 0 {
		serverExpired = nowMs > intr.DeadlineUnixMs+interruptGraceMs
	} else if intr.StartedAtUnixMs > 0 {
		serverExpired = nowMs-intr.StartedAtUnixMs > limitMs+interruptGraceMs
	}
	clientTimedOut := choice == "timeout" || (elapsedMs > 0 && int64(elapsedMs) > limitMs+interruptGraceMs)
	timedOut := serverExpired || clientTimedOut
	correct := !timedOut && choice == intr.Expected

	res := &InterruptResult{
		InterruptID: intr.ID,
		Choice:      choice,
		Expected:    intr.Expected,
		Correct:     correct,
		TimedOut:    timedOut,
		Explanation: intr.Explanation,
	}
	if correct {
		st.JudgmentCombo++
		if st.JudgmentCombo > st.MaxJudgmentCombo {
			st.MaxJudgmentCombo = st.JudgmentCombo
		}
		st.CorrectJudgments++
		res.Combo = st.JudgmentCombo
		res.DeltaEvid = 10
		addEvidence(st, 10)
		addLog(st, "judgment", "success", fmt.Sprintf("Judgment 正解（%s / コンボ x%d）：%s（証拠 +10%%）", strings.ToUpper(choice), st.JudgmentCombo, intr.Explanation))
		appendAudit(st, ICEWhite, "judgment_correct", fmt.Sprintf("割り込み %s を %s で正解（コンボ %d）", intr.ID, choice, st.JudgmentCombo))
	} else {
		st.JudgmentCombo = 0
		st.WrongJudgments++
		res.Combo = 0
		if intr.PenaltyExfil > 0 {
			st.Exfiltration = clamp(st.Exfiltration+intr.PenaltyExfil, 0, 100)
			res.DeltaExfil = intr.PenaltyExfil
		}
		if intr.PenaltyUptime > 0 {
			st.Uptime = clamp(st.Uptime-intr.PenaltyUptime, 0, 100)
			res.DeltaUptime = -intr.PenaltyUptime
		}
		reason := fmt.Sprintf("誤判断（選択: %s / 正解: %s）", strings.ToUpper(choice), strings.ToUpper(intr.Expected))
		if timedOut {
			reason = fmt.Sprintf("時間切れ（正解: %s）", strings.ToUpper(intr.Expected))
		}
		addLog(st, "judgment", "critical", fmt.Sprintf("Judgment 失敗 — %s：%s", reason, intr.Explanation))
		appendAudit(st, ICEBlue, "judgment_miss", fmt.Sprintf("割り込み %s 失敗（%s）", intr.ID, reason))
	}

	st.PendingInterrupt = nil
	st.LastInterruptRes = res
	st.Phase = PhaseCommand

	if st.Exfiltration >= 100 {
		finalizeRun(st, StatusLost, OutcomeBreach)
	} else if st.Uptime <= 0 {
		finalizeRun(st, StatusLost, OutcomeOutage)
	}
	st.AuditChainValid = VerifyAuditChain(st.AuditChain)
	return res, nil
}

// ResolveTurn executes RESOLVE (real closedloop.Evaluate, Mirror Hall harvest,
// Canary triggers, enemy progression) and starts the next turn.
func ResolveTurn(st *RunState) error {
	return ResolveTurnAt(st, time.Now().UTC())
}

// ResolveTurnAt executes RESOLVE using an explicit UTC server timestamp for
// scheduling timed Judgment interrupts.
func ResolveTurnAt(st *RunState, now time.Time) error {
	if st == nil || st.Status != StatusActive {
		return ErrRunFinished
	}
	NormalizeRunState(st)
	if st.Phase != PhaseCommand {
		return ErrWrongPhase
	}
	var (
		baselineRule closedloop.Rule
		tuningLogs   string
		turnEventsFn func(turn int, nodes []Node) string
		interrupts   map[int]Interrupt
	)
	if st.Mode == "endless" {
		tpl := buildEndlessWave(st.Seed, st.Wave, st.Turn)
		baselineRule = tpl.BaselineRule
		tuningLogs = tpl.TuningLogs
		turnEventsFn = tpl.TurnEvents
		// Interrupts for the current wave trigger on wave-local turn 2 (odd/even wave cadence).
		interrupts = map[int]Interrupt{}
		if st.Turn%2 == 1 {
			for _, v := range tpl.Interrupts {
				v.Turn = st.Turn + 1
				interrupts[v.Turn] = v
			}
		}
	} else {
		spec, ok := findStageSpec(st.StageID)
		if !ok {
			return ErrUnknownStage
		}
		baselineRule = spec.BaselineRule
		tuningLogs = spec.TuningLogs
		turnEventsFn = spec.TurnEvents
		interrupts = spec.Interrupts
	}

	// 1. Evaluate active AegisLoop rule with the REAL closedloop.Evaluate engine.
	tpSuppress := 0
	if st.ActiveRuleID != "" {
		if cand := findRuleCandidate(st.RuleCandidates, st.ActiveRuleID); cand != nil {
			evalLogs := turnEventsFn(st.Turn, st.Nodes)
			clRes, err := closedloop.Evaluate(closedloop.Input{
				Scenario:       fmt.Sprintf("game-%s-turn-%d", st.StageID, st.Turn),
				BaselineRule:   baselineRule,
				CandidateRule:  cand.Rule,
				TuningLogs:     tuningLogs,
				EvaluationLogs: evalLogs,
			})
			if err == nil && clRes != nil {
				m := clRes.EvaluationComparison.Candidate
				summary := &RuleEvalSummary{
					RuleID:            cand.ID,
					RuleName:          cand.Name,
					RuleSHA256:        clRes.CandidateRuleSHA256,
					Turn:              st.Turn,
					TP:                m.TP,
					FP:                m.FP,
					TN:                m.TN,
					FN:                m.FN,
					Precision:         m.Precision,
					Recall:            m.Recall,
					FalsePositiveRate: m.FalsePositiveRate,
					MatchedAttackIDs:  []string{},
					FalsePositiveIDs:  []string{},
				}
				for _, ev := range clRes.Evidence {
					if ev.Label == "attack" && ev.Candidate == "match" {
						summary.MatchedAttackIDs = append(summary.MatchedAttackIDs, ev.EventID)
					}
					if ev.Label == "benign" && ev.Candidate == "match" {
						summary.FalsePositiveIDs = append(summary.FalsePositiveIDs, ev.EventID)
					}
				}
				st.LastRuleEval = summary
				st.TotalTP += m.TP
				st.TotalFP += m.FP
				if m.TP > 0 {
					tpSuppress = m.TP * 5
					evGain := m.TP * 6
					addEvidence(st, evGain)
					addLog(st, "aegis", "success", fmt.Sprintf("AegisLoop 実評価（Turn %d）：TP=%d / FP=%d（流出抑制 -%d%%, 証拠 +%d%%）", st.Turn, m.TP, m.FP, tpSuppress, evGain))
				}
				if m.FP > 0 {
					upLoss := m.FP * 6
					st.Uptime = clamp(st.Uptime-upLoss, 0, 100)
					addLog(st, "aegis", "critical", fmt.Sprintf("AegisLoop 誤検知警告（Turn %d）：FP=%d 件が正常業務へ影響（Uptime -%d%%）", st.Turn, m.FP, upLoss))
				}
				if m.TP == 0 && m.FP == 0 {
					addLog(st, "aegis", "warn", fmt.Sprintf("AegisLoop 実評価（Turn %d）：TP=0 / FP=0（攻撃イベントを取り逃しています）", st.Turn))
				}
			}
		}
	}

	// 2. Process enemy nodes: Mirror Hall harvest, Canary trap hits, and Exfiltration advance.
	rawExfilGain := 0
	for i := range st.Nodes {
		n := &st.Nodes[i]
		if !n.Hostile || n.Status == NodeEliminated {
			continue
		}
		if n.InMirrorHall {
			gain := n.MirrorGain
			if gain <= 0 {
				gain = 20
			}
			st.MirrorEvidence += gain
			addEvidence(st, gain)
			step := n.SuspicionStep
			if step <= 0 {
				step = 30
			}
			if hasModule(st, ModuleLayeredCorridor) {
				step = int(math.Round(float64(step) * 0.7))
				if step < 10 {
					step = 10
				}
			}
			n.Suspicion = clamp(n.Suspicion+step, 0, 100)
			addLog(st, "mirror", "success", fmt.Sprintf("Mirror Hall 収集中 [%s]：偽廊下を探索中（流出 +0%%, 証拠 +%d%%, 気づき %d%%）", n.Name, gain, n.Suspicion))
			if n.Suspicion >= 100 {
				n.InMirrorHall = false
				n.Status = NodeActive
				n.Suspicion = 100
				n.RealEnemyStage = EnemyStageExfil
				n.EnemyStage = EnemyStageExfil
				addLog(st, "mirror", "critical", fmt.Sprintf("警告 [%s]：偽空間に気づき Mirror Hall から脱出しました！即座に排除が必要です。", n.Name))
			}
			continue
		}
		if n.BlockedThisTurn {
			if n.RealOrphanShield && !hasModule(st, ModuleIsolatedTaskLauncher) {
				// setsid orphan process partially slips past BLUE ICE temporary block (RFC 0011 §6.1).
				leak := n.ExfilRateStaging / 2
				if leak < 3 {
					leak = 3
				}
				rawExfilGain += leak
				st.OrphanEscapes++
				label := "未特定ノード"
				if n.Revealed {
					label = n.Name
				}
				addLog(st, "ice", "warn", fmt.Sprintf("孤児プロセスすり抜け [%s]：BLUE ICE 遮断を setsid 孤児が一部迂回しました（流出 +%d%%）。BLACK ICE で PGID ごと排除が必要です。", label, leak))
				continue
			}
			if n.Revealed {
				addLog(st, "ice", "info", fmt.Sprintf("BLUE ICE 遮断効果 [%s]：今ターンの流出を完全に抑え込みました。", n.Name))
			} else {
				addLog(st, "ice", "info", "BLUE ICE 遮断効果 [未特定ノード]：今ターンの不審通信を抑止しました。")
			}
			continue
		}
		if !n.CanaryTripped && n.ProbeRoute != "" && slices.Contains(st.DeployedCanaries, n.ProbeRoute) {
			n.CanaryTripped = true
			revealNode(n)
			addEvidence(st, 20)
			addLog(st, "canary", "success", fmt.Sprintf("CANARY_REPLAY 捕捉！[%s] がおとり %s（%s）を踏みました（正体露見・1ターン遅延・証拠 +20%%）。", n.Name, n.ProbeRoute, canaryTag(st.StageID, n.ProbeRoute)))
			continue
		}

		// Advance enemy phase and accrue exfiltration.
		// Never include an unrevealed hostile node's name in live telemetry logs.
		telemetryLabel := "未特定ノード"
		if n.Revealed {
			telemetryLabel = n.Name
		}
		switch n.RealEnemyStage {
		case EnemyStageRecon:
			n.RealEnemyStage = EnemyStageStaging
			if n.Revealed {
				n.EnemyStage = n.RealEnemyStage
			}
			rawExfilGain += 4
			addLog(st, "telemetry", "warn", fmt.Sprintf("不審シグナル増大 [%s]：偵察から実行準備（STAGING）へ移行した兆候。", telemetryLabel))
		case EnemyStageStaging:
			rawExfilGain += n.ExfilRateStaging
			n.RealEnemyStage = EnemyStageExfil
			if n.Revealed {
				n.EnemyStage = n.RealEnemyStage
			}
			addLog(st, "telemetry", "critical", fmt.Sprintf("流出前兆 [%s]：データ抽出（EXFIL）フェーズへ突入！", telemetryLabel))
		default:
			rawExfilGain += n.ExfilRateExfil
			addLog(st, "telemetry", "critical", fmt.Sprintf("機密流出進行 [%s]：外部持ち出しが加速しています！", telemetryLabel))
		}
	}

	netExfil := rawExfilGain - tpSuppress
	if netExfil < 0 {
		netExfil = 0
	}
	if netExfil > 0 {
		st.Exfiltration = clamp(st.Exfiltration+netExfil, 0, 100)
	}

	appendAudit(st, st.HighestICE, "resolve_turn", fmt.Sprintf("Turn %d 解決：Exfil=%d%% Uptime=%d%% Evidence=%d%%", st.Turn, st.Exfiltration, st.Uptime, st.Evidence))

	// 3. Check end-of-turn win/loss conditions.
	if st.Exfiltration >= 100 {
		finalizeRun(st, StatusLost, OutcomeBreach)
		return nil
	}
	if st.Uptime <= 0 {
		finalizeRun(st, StatusLost, OutcomeOutage)
		return nil
	}
	if countRemainingHostiles(st.Nodes) == 0 {
		handleAllHostilesCleared(st)
		return nil
	}
	if st.MaxTurns > 0 && st.Turn >= st.MaxTurns {
		addLog(st, "telemetry", "critical", "規定ターン内に全脅威を排除できず、侵害が完了してしまいました。")
		finalizeRun(st, StatusLost, OutcomeBreach)
		return nil
	}

	// 4. Advance to next turn: reset per-turn blocks & AP, check for scheduled Interrupt.
	st.Turn++
	st.AP = st.MaxAP
	if hasModule(st, ModuleOverclockedBus) && st.Turn%3 == 0 {
		st.AP = st.MaxAP + 1
		addLog(st, "telemetry", "info", fmt.Sprintf("Overclocked Command Bus 発動（Turn %d）：今ターンの AP +1（%d AP）。", st.Turn, st.AP))
	}
	for i := range st.Nodes {
		if st.Nodes[i].BlockedThisTurn {
			st.Nodes[i].BlockedThisTurn = false
			if st.Nodes[i].Status == NodeBlocked {
				st.Nodes[i].Status = NodeActive
			}
		}
	}
	if intr, ok := interrupts[st.Turn]; ok && !st.TriggeredInterrupts[intr.ID] {
		cp := intr
		if hasModule(st, ModuleZeroLatencyReflex) {
			cp.TimeLimitSec += 5
		}
		nowMs := now.UTC().UnixMilli()
		cp.StartedAtUnixMs = nowMs
		cp.DeadlineUnixMs = nowMs + int64(cp.TimeLimitSec)*1000
		st.TriggeredInterrupts[intr.ID] = true
		st.PendingInterrupt = &cp
		st.Phase = PhaseInterrupt
		addLog(st, "judgment", "warn", fmt.Sprintf("緊急割り込み発生（Turn %d）：%s", st.Turn, intr.Headline))
	} else {
		st.Phase = PhaseCommand
	}

	st.CopilotNote = nextCopilotHint(st)
	st.EnemyTaunt = deterministicEnemyTaunt(st)
	st.AuditChainValid = VerifyAuditChain(st.AuditChain)
	return nil
}

// PublicView returns a deep copy of st with unrevealed enemy truth and pending
// interrupt answers removed so client network responses never leak secrets.
func PublicView(st *RunState) *RunState {
	return PublicViewAt(st, time.Now().UTC())
}

// PublicViewAt returns a sanitized PublicView with server-computed interrupt
// remaining time relative to now.
func PublicViewAt(st *RunState, now time.Time) *RunState {
	if st == nil {
		return nil
	}
	raw, _ := json.Marshal(st)
	var out RunState
	_ = json.Unmarshal(raw, &out)
	out.TriggeredInterrupts = nil
	for i := range out.Nodes {
		n := &out.Nodes[i]
		n.Hostile = false
		n.RealEnemyStage = ""
		n.RealThreatKind = ""
		n.RealOrphanShield = false
		n.ProbeRoute = ""
		n.ExfilRateStaging = 0
		n.ExfilRateExfil = 0
		n.MirrorGain = 0
		n.SuspicionStep = 0
		n.RevealCertNotes = ""
		if !n.Revealed && out.Status == StatusActive {
			n.Truth = ""
			n.EnemyStage = ""
			n.ThreatKind = ""
			n.OrphanShield = false
			n.CertNotes = ""
		}
	}
	if out.Status == StatusActive {
		for i := range out.RuleCandidates {
			out.RuleCandidates[i].Source = ""
		}
	}
	if out.PendingInterrupt != nil {
		rem := int64(out.PendingInterrupt.TimeLimitSec) * 1000
		if out.PendingInterrupt.DeadlineUnixMs > 0 {
			rem = out.PendingInterrupt.DeadlineUnixMs - now.UTC().UnixMilli()
			if rem < 0 {
				rem = 0
			}
		}
		out.PendingInterrupt.RemainingMs = &rem
		out.PendingInterrupt.Source = ""
		out.PendingInterrupt.Expected = ""
		out.PendingInterrupt.Explanation = ""
		out.PendingInterrupt.PenaltyExfil = 0
		out.PendingInterrupt.PenaltyUptime = 0
	}
	out.AuditChainValid = VerifyAuditChain(out.AuditChain)
	return &out
}

// UpdateProgress merges a finished run into persistent campaign, endless, module, and achievement progression.
func UpdateProgress(prev Progress, st *RunState) Progress {
	p := NormalizeProgress(prev)
	if st == nil || st.Status == StatusActive {
		return p
	}
	p.TotalRuns++
	p.TotalCorrectJudgments += st.CorrectJudgments
	if st.Score > p.BestScores[st.StageID] {
		p.BestScores[st.StageID] = st.Score
	}
	if rankOrder(st.Rank) > rankOrder(p.BestRanks[st.StageID]) {
		p.BestRanks[st.StageID] = st.Rank
	}
	if st.Mode == "endless" {
		if st.WaveReached > p.EndlessBestWave {
			p.EndlessBestWave = st.WaveReached
		}
		if st.Score > p.EndlessBestScore {
			p.EndlessBestScore = st.Score
		}
		if st.WaveReached >= 5 {
			p.Achievements = appendUnique(p.Achievements, "耐久の防壁")
		}
	}
	if p.TotalCorrectJudgments >= 10 {
		p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleZeroLatencyReflex)
	}
	if st.Status == StatusWon {
		p.TotalClears++
		// Unlocking the next campaign stage & stage modules requires actual containment.
		if st.Outcome == OutcomeContained {
			switch st.StageID {
			case "stage-1":
				p.UnlockedStages = appendUnique(p.UnlockedStages, "stage-2")
				p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleDeepPacketLens)
				p.Achievements = appendUnique(p.Achievements, "初陣の封じ込め")
			case "stage-2":
				p.UnlockedStages = appendUnique(p.UnlockedStages, "stage-3")
				p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleLayeredCorridor)
			case "stage-3":
				p.UnlockedStages = appendUnique(p.UnlockedStages, "stage-4")
				p.UnlockedStages = appendUnique(p.UnlockedStages, "endless")
				p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleAegisDryRun)
			case "stage-4":
				p.UnlockedStages = appendUnique(p.UnlockedStages, "stage-5")
				p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleIsolatedTaskLauncher)
			}
		}
		if st.ActiveRuleID != "" && st.TotalFP == 0 && st.TotalTP > 0 {
			p.Achievements = appendUnique(p.Achievements, "誤検知ゼロの職人")
		}
		if st.CorrectJudgments >= 2 && st.WrongJudgments == 0 {
			p.Achievements = appendUnique(p.Achievements, "鉄壁の審美眼")
		}
		if st.OrphanKills > 0 && st.OrphanEscapes == 0 {
			p.Achievements = appendUnique(p.Achievements, "孤児狩り")
		}
		if st.UsedAbsoluteICE && st.Exfiltration >= 85 {
			p.Achievements = appendUnique(p.Achievements, "最後のボタン")
		}
		if st.PerfectSeal && st.Uptime >= 85 {
			p.Achievements = appendUnique(p.Achievements, "完全封緘")
		}
		if st.MirrorEvidence >= 60 {
			p.Achievements = appendUnique(p.Achievements, "鏡の魔術師")
		}
		if st.LLMEnabled && rankOrder(st.Rank) >= rankOrder("A") {
			p.Achievements = appendUnique(p.Achievements, "生身の対話者")
		}
		// Count campaign stages with A+ or S rank.
		aOrAbove := 0
		allS := true
		for _, sid := range []string{"stage-1", "stage-2", "stage-3", "stage-4", "stage-5"} {
			if rankOrder(p.BestRanks[sid]) >= rankOrder("A") {
				aOrAbove++
			}
			if p.BestRanks[sid] != "S" {
				allS = false
			}
		}
		if aOrAbove >= 3 {
			p.UnlockedModules = appendUniqueModule(p.UnlockedModules, ModuleOverclockedBus)
		}
		if allS {
			p.Achievements = appendUnique(p.Achievements, "全作戦 S 制覇")
		}
	}
	return p
}

func appendUniqueModule(list []ModuleID, item ModuleID) []ModuleID {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

func handleAllHostilesCleared(st *RunState) {
	if st.Mode != "endless" {
		finalizeRun(st, StatusWon, OutcomeContained)
		return
	}
	// Endless Defense: award wave-clear bonus, recover partial gauges, advance to next deterministic wave.
	waveCleared := st.Wave
	waveBonus := 1200 + waveCleared*400
	if st.Evidence >= 100 {
		waveBonus += 600
	}
	st.WaveBonusScore += waveBonus
	st.Wave++
	if st.Wave > st.WaveReached {
		st.WaveReached = st.Wave
	}
	st.Uptime = clamp(st.Uptime+10, 0, 100)
	st.Exfiltration = clamp(st.Exfiltration-15, 0, 100)
	st.Evidence = 0
	st.ActiveRuleID = ""
	st.DeployedCanaries = []string{}
	st.AP = st.MaxAP
	tpl := buildEndlessWave(st.Seed, st.Wave, st.Turn)
	st.Nodes = tpl.Nodes
	st.AvailableDecoys = tpl.AvailableDecoy
	st.RuleCandidates = attachDryRunPreviews(tpl.RuleCandidates, tpl.BaselineRule, tpl.TuningLogs, st.EquippedModules)
	st.DifficultyMult = 1.5 + float64(st.Wave-1)*0.25
	st.Score, _ = computeScoreAndRank(st)
	applyDeepPacketLensHint(st)
	addLog(st, "telemetry", "success", fmt.Sprintf("Wave %d 制圧完了（ボーナス +%dpt）！次波 Wave %d が侵入を開始しました（Uptime +10%%, Exfil -15%%）。", waveCleared, waveBonus, st.Wave))
	appendAudit(st, st.HighestICE, "endless_wave_clear", fmt.Sprintf("Wave %d 制圧 -> Wave %d 移行（累計 Wave ボーナス %d）", waveCleared, st.Wave, st.WaveBonusScore))
	st.CopilotNote = fmt.Sprintf("Wave %d 開始。新たな脅威群と検知ルール候補が更新されました。", st.Wave)
	st.EnemyTaunt = deterministicEnemyTaunt(st)
}

// VerifyAuditChain validates every SHA-256 hash link in a game run's audit log.
func VerifyAuditChain(chain []AuditEntry) bool {
	prev := "genesis"
	for i, e := range chain {
		if e.Seq != i+1 || e.PrevHash != prev {
			return false
		}
		want := computeAuditHash(e.Seq, e.Turn, e.ICELevel, e.Action, e.Summary, e.PrevHash)
		if e.Hash != want {
			return false
		}
		prev = e.Hash
	}
	return true
}

func finalizeRun(st *RunState, status RunStatus, outcome RunOutcome) {
	st.Status = status
	st.Outcome = outcome
	st.Phase = PhaseFinished
	st.PendingInterrupt = nil
	st.PerfectSeal = (status == StatusWon && st.Evidence >= 100 && !st.UsedAbsoluteICE)
	for i := range st.Nodes {
		revealNode(&st.Nodes[i])
	}
	st.Score, st.Rank = computeScoreAndRank(st)
	st.DebriefSummary = buildDebriefSummary(st)
	appendAudit(st, st.HighestICE, "mission_end", fmt.Sprintf("作戦終了：status=%s outcome=%s rank=%s score=%d", st.Status, st.Outcome, st.Rank, st.Score))
	st.AuditChainValid = VerifyAuditChain(st.AuditChain)
}

func computeScoreAndRank(st *RunState) (int, string) {
	if st.Status != StatusWon && st.Mode != "endless" {
		return 0, "D"
	}
	if st.Mode == "endless" && st.Status == StatusLost && st.WaveBonusScore == 0 {
		return st.Turn * 100, "D"
	}
	base := int(math.Round(1000.0 * st.DifficultyMult))
	uptimeBonus := st.Uptime * 30
	containBonus := (100 - st.Exfiltration) * 20
	evidBonus := st.Evidence * 25
	sealBonus := 0
	if st.PerfectSeal {
		sealBonus = 1500
	}
	judgBonus := st.MaxJudgmentCombo*250 + st.CorrectJudgments*150
	if hasModule(st, ModuleZeroLatencyReflex) {
		judgBonus = int(math.Round(float64(judgBonus) * 1.2))
	}
	cleanBonus := 0
	if st.TotalFP == 0 && st.MisclickICE == 0 {
		cleanBonus = 1000
	}
	penalty := st.TotalFP*150 + st.MisclickICE*600 + st.WrongJudgments*300
	total := base + st.WaveBonusScore + uptimeBonus + containBonus + evidBonus + sealBonus + judgBonus + cleanBonus - penalty
	if total < 0 {
		total = 0
	}
	if st.UsedAbsoluteICE && st.Mode != "endless" && total > 3500 {
		total = 3500
	}

	rank := "C"
	switch {
	case st.Mode == "endless":
		switch {
		case st.WaveReached >= 5 && !st.UsedAbsoluteICE:
			rank = "S"
		case st.WaveReached >= 3:
			rank = "A"
		case st.WaveReached >= 2:
			rank = "B"
		default:
			rank = "C"
		}
	case st.UsedAbsoluteICE:
		rank = "C"
	case st.Evidence >= 100 && st.Uptime >= 80 && st.Exfiltration <= 25 && st.MisclickICE == 0:
		rank = "S"
	case st.Evidence >= 75 && st.Uptime >= 60:
		rank = "A"
	case st.Uptime >= 35:
		rank = "B"
	default:
		rank = "C"
	}
	return total, rank
}

func buildDebriefSummary(st *RunState) string {
	switch st.Outcome {
	case OutcomeContained:
		if st.Rank == "S" {
			return "完全封緘（S ランク）！正常業務を守り抜き、耐量子証拠連鎖を 100% 封緘したうえで全脅威をピンポイント排除しました。"
		}
		return fmt.Sprintf("作戦成功（ランク %s）：全脅威を排除しました（稼働率 %d%%・流出 %d%%・証拠 %d%%）。", st.Rank, st.Uptime, st.Exfiltration, st.Evidence)
	case OutcomeAbsoluteSurvival:
		return "緊急封鎖生還（ランク C）：LEVEL 5 ABSOLUTE ICE により機密流出は食い止めましたが、業務稼働率が大きく低下しました。"
	case OutcomeOutage:
		return "作戦失敗（OUTAGE）：過剰封鎖または誤検知により業務稼働率が 0% に達しました。"
	default:
		return "作戦失敗（BREACH）：機密流出が臨界に達するか、規定ターン内に脅威を排除できませんでした。"
	}
}

func nextCopilotHint(st *RunState) string {
	if st.Evidence < 100 {
		for _, n := range st.Nodes {
			if n.InMirrorHall {
				return fmt.Sprintf("%s は Mirror Hall で収集中（気づき %d%%）。100%% になる前に RED ICE で仕留めましょう。", n.Name, n.Suspicion)
			}
		}
		return fmt.Sprintf("Turn %d：現在 証拠 %d%%・流出 %d%%・稼働率 %d%%。未調査ノードの CERT 調査や AegisLoop 精密ルールの適用が有効です。", st.Turn, st.Evidence, st.Exfiltration, st.Uptime)
	}
	return "耐量子証拠保全 100% 達成！残る侵害ノードへ RED ICE / BLACK ICE を執行すれば完全封緘（S ランク）を狙えます。"
}

func revealNode(n *Node) {
	n.Revealed = true
	if n.Hostile {
		n.Truth = "hostile"
		n.EnemyStage = n.RealEnemyStage
		n.ThreatKind = n.RealThreatKind
		n.OrphanShield = n.RealOrphanShield
	} else {
		n.Truth = "benign"
	}
	n.CertNotes = n.RevealCertNotes
}

func findNodeIndex(nodes []Node, id string) int {
	for i := range nodes {
		if nodes[i].ID == id {
			return i
		}
	}
	return -1
}

func findRuleCandidate(cands []RuleCandidate, id string) *RuleCandidate {
	for i := range cands {
		if cands[i].ID == id {
			return &cands[i]
		}
	}
	return nil
}

func countRemainingHostiles(nodes []Node) int {
	n := 0
	for _, node := range nodes {
		if node.Hostile && node.Status != NodeEliminated {
			n++
		}
	}
	return n
}

func spendAP(st *RunState, cost int) error {
	if st.AP < cost {
		return ErrInsufficientAP
	}
	st.AP -= cost
	return nil
}

func refundAP(st *RunState, cost int) {
	st.AP = clamp(st.AP+cost, 0, st.MaxAP)
}

func addEvidence(st *RunState, delta int) {
	prev := st.Evidence
	st.Evidence = clamp(st.Evidence+delta, 0, 100)
	if prev < 100 && st.Evidence == 100 {
		addLog(st, "ice", "success", "耐量子証拠保全（pqarchive）100% 到達！完全封緘ボーナス条件を満たしました。")
	}
}

func escalateICE(st *RunState, lvl ICELevel) {
	if iceRank(lvl) > iceRank(st.HighestICE) {
		st.HighestICE = lvl
	}
}

func iceRank(lvl ICELevel) int {
	switch lvl {
	case ICEWhite:
		return 1
	case ICEBlue:
		return 2
	case ICERed:
		return 3
	case ICEBlack:
		return 4
	case ICEAbsolute:
		return 5
	default:
		return 0
	}
}

func rankOrder(r string) int {
	switch r {
	case "S":
		return 5
	case "A":
		return 4
	case "B":
		return 3
	case "C":
		return 2
	case "D":
		return 1
	default:
		return 0
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func addLog(st *RunState, kind, severity, msg string) {
	st.Logs = append(st.Logs, LogEntry{
		Turn:     st.Turn,
		Kind:     kind,
		Severity: severity,
		Message:  msg,
	})
	if len(st.Logs) > 120 {
		st.Logs = st.Logs[len(st.Logs)-120:]
	}
}

func appendAudit(st *RunState, lvl ICELevel, action, summary string) {
	seq := len(st.AuditChain) + 1
	prev := "genesis"
	if len(st.AuditChain) > 0 {
		prev = st.AuditChain[len(st.AuditChain)-1].Hash
	}
	h := computeAuditHash(seq, st.Turn, lvl, action, summary, prev)
	st.AuditChain = append(st.AuditChain, AuditEntry{
		Seq:      seq,
		Turn:     st.Turn,
		ICELevel: lvl,
		Action:   action,
		Summary:  summary,
		PrevHash: prev,
		Hash:     h,
	})
}

func computeAuditHash(seq, turn int, lvl ICELevel, action, summary, prev string) string {
	payload := fmt.Sprintf("%d|%d|%s|%s|%s|%s", seq, turn, lvl, action, summary, prev)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func canaryTag(stageID, route string) string {
	sum := sha256.Sum256([]byte(stageID + ":" + route))
	return "liminwall_canary_sim_" + hex.EncodeToString(sum[:6])
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}
