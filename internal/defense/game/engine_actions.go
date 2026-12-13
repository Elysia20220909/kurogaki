package game

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Elysia20220909/kurogaki/internal/defense/closedloop"
)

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
