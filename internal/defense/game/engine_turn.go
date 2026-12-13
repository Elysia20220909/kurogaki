package game

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/Elysia20220909/kurogaki/internal/defense/closedloop"
)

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
