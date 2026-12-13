package game

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"
)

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
	return "kurogaki_canary_sim_" + hex.EncodeToString(sum[:6])
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}
