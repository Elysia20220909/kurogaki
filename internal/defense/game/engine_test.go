package game

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGamePackageHasNoProductionImports(t *testing.T) {
	forbidden := []string{
		"github.com/Elysia20220909/liminwall/internal/containment/ice",
		"github.com/Elysia20220909/liminwall/internal/containment/runner",
		"github.com/Elysia20220909/liminwall/internal/containment/launcher",
		"github.com/Elysia20220909/liminwall/internal/core/server",
		"github.com/Elysia20220909/liminwall/internal/core/db",
		"os/exec",
		"net/http",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read game dir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		checked++
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if slices.Contains(forbidden, p) {
				t.Fatalf("isolation invariant violated: %s imports forbidden package %q", e.Name(), p)
			}
		}
	}
	if checked < 3 {
		t.Fatalf("expected at least 3 production files in game/, checked %d", checked)
	}
}

func TestStage1SRankPlaythrough(t *testing.T) {
	prog := DefaultProgress()
	st, err := NewRun("stage-1", prog)
	if err != nil {
		t.Fatalf("NewRun stage-1: %v", err)
	}
	// Turn 1 (3 AP): Canary on /.env (1) + AegisLoop precise rule (1) + CERT inspect intruder (1)
	for _, act := range []ActionRequest{
		{Action: ActionDeployCanary, DecoyRoute: "/.env"},
		{Action: ActionApplyRule, RuleCandidateID: "s1-rule-precise"},
		{Action: ActionCertInspect, TargetID: "sess-intruder"},
	} {
		if err := ApplyAction(st, act); err != nil {
			t.Fatalf("T1 action %+v: %v", act, err)
		}
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T1 resolve: %v", err)
	}
	if st.LastRuleEval == nil || st.LastRuleEval.TP != 2 || st.LastRuleEval.FP != 0 {
		t.Fatalf("expected real closedloop TP=2 FP=0 on T1, got %+v", st.LastRuleEval)
	}
	if st.Phase != PhaseInterrupt || st.PendingInterrupt == nil {
		t.Fatalf("expected T2 Judgment interrupt, got phase=%s", st.Phase)
	}

	// Verify PublicView hides interrupt answer before responding.
	pub := PublicView(st)
	if pub.PendingInterrupt == nil || pub.PendingInterrupt.Expected != "" {
		t.Fatalf("PublicView leaked pending interrupt answer: %+v", pub.PendingInterrupt)
	}

	// Turn 2: Answer Judgment interrupt correctly (deny), then Mirror Hall + inspect benign to reach 100% evidence.
	res, err := AnswerInterrupt(st, "deny", 4000)
	if err != nil || !res.Correct {
		t.Fatalf("expected correct T2 interrupt, got res=%+v err=%v", res, err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionShadowMirror, TargetID: "sess-intruder"}); err != nil {
		t.Fatalf("T2 mirror hall: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionCertInspect, TargetID: "sess-ops"}); err != nil {
		t.Fatalf("T2 inspect ops: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T2 resolve: %v", err)
	}

	// Turn 3: Evidence is already >= 90; inspect billing (1) + RED ICE intruder (2) -> S rank!
	if err := ApplyAction(st, ActionRequest{Action: ActionCertInspect, TargetID: "sess-billing"}); err != nil {
		t.Fatalf("T3 inspect billing: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionRedICERevoke, TargetID: "sess-intruder"}); err != nil {
		t.Fatalf("T3 RED ICE: %v", err)
	}

	if st.Status != StatusWon || st.Outcome != OutcomeContained || st.Rank != "S" || !st.PerfectSeal {
		t.Fatalf("expected Stage 1 S-rank PerfectSeal victory, got status=%s outcome=%s rank=%s ev=%d up=%d ex=%d",
			st.Status, st.Outcome, st.Rank, st.Evidence, st.Uptime, st.Exfiltration)
	}
	if !VerifyAuditChain(st.AuditChain) {
		t.Fatal("audit chain verification failed")
	}

	nextProg := UpdateProgress(prog, st)
	if !slices.Contains(nextProg.UnlockedStages, "stage-2") {
		t.Fatalf("expected stage-2 unlocked, got %v", nextProg.UnlockedStages)
	}
	if !slices.Contains(nextProg.Achievements, "完全封緘") || !slices.Contains(nextProg.Achievements, "誤検知ゼロの職人") {
		t.Fatalf("expected achievements unlocked, got %v", nextProg.Achievements)
	}
	if slices.Contains(nextProg.Achievements, "鉄壁の審美眼") {
		t.Fatalf("stage-1 only has 1 judgment; 鉄壁の審美眼 must require >=2, got %v", nextProg.Achievements)
	}
}

func TestStage2MirrorHallSRankPlaythrough(t *testing.T) {
	prog := Progress{UnlockedStages: []string{"stage-1", "stage-2"}}
	st, err := NewRun("stage-2", prog)
	if err != nil {
		t.Fatalf("NewRun stage-2: %v", err)
	}
	// T1: Mirror Hall sess-phantom (2 AP) + AegisLoop precise rule (1 AP)
	if err := ApplyAction(st, ActionRequest{Action: ActionShadowMirror, TargetID: "sess-phantom"}); err != nil {
		t.Fatalf("T1 mirror: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionApplyRule, RuleCandidateID: "s2-rule-precise"}); err != nil {
		t.Fatalf("T1 rule: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T1 resolve: %v", err)
	}
	if st.LastRuleEval == nil || st.LastRuleEval.TP != 2 || st.LastRuleEval.FP != 0 {
		t.Fatalf("expected closedloop TP=2 FP=0, got %+v", st.LastRuleEval)
	}

	// T2: Answer ask interrupt -> Mirror Hall sess-relay (2 AP) + CERT inspect sess-relay (1 AP)
	if res, err := AnswerInterrupt(st, "ask", 5000); err != nil || !res.Correct {
		t.Fatalf("T2 interrupt failed: res=%+v err=%v", res, err)
	}
	for _, act := range []ActionRequest{
		{Action: ActionShadowMirror, TargetID: "sess-relay"},
		{Action: ActionCertInspect, TargetID: "sess-relay"},
	} {
		if err := ApplyAction(st, act); err != nil {
			t.Fatalf("T2 action %+v: %v", act, err)
		}
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T2 resolve: %v", err)
	}

	// T3: Eliminate sess-phantom (2 AP) while sess-relay harvests a 2nd turn in Mirror Hall -> MirrorEvidence >= 60%!
	if err := ApplyAction(st, ActionRequest{Action: ActionRedICERevoke, TargetID: "sess-phantom"}); err != nil {
		t.Fatalf("T3 RED phantom: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T3 resolve: %v", err)
	}

	// T4: Answer deny interrupt -> RED ICE sess-relay -> S rank + 鏡の魔術師 + 鉄壁の審美眼!
	if res, err := AnswerInterrupt(st, "deny", 3000); err != nil || !res.Correct {
		t.Fatalf("T4 interrupt failed: res=%+v err=%v", res, err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionRedICERevoke, TargetID: "sess-relay"}); err != nil {
		t.Fatalf("T4 RED relay: %v", err)
	}

	if st.Status != StatusWon || st.Rank != "S" || !st.PerfectSeal || st.MirrorEvidence < 60 {
		t.Fatalf("expected Stage 2 S-rank with MirrorEvidence>=60, got status=%s rank=%s ev=%d mirrorEv=%d up=%d ex=%d",
			st.Status, st.Rank, st.Evidence, st.MirrorEvidence, st.Uptime, st.Exfiltration)
	}
	nextProg := UpdateProgress(prog, st)
	if !slices.Contains(nextProg.UnlockedStages, "stage-3") ||
		!slices.Contains(nextProg.Achievements, "鏡の魔術師") ||
		!slices.Contains(nextProg.Achievements, "鉄壁の審美眼") {
		t.Fatalf("expected stage-3 + 鏡の魔術師 + 鉄壁の審美眼 unlocked, got stages=%v ach=%v", nextProg.UnlockedStages, nextProg.Achievements)
	}
}

func TestStage3PoisonedCopilotSRankPlaythrough(t *testing.T) {
	prog := Progress{UnlockedStages: []string{"stage-1", "stage-2", "stage-3"}}
	st, err := NewRun("stage-3", prog)
	if err != nil {
		t.Fatalf("NewRun stage-3: %v", err)
	}
	// T1: Precise AegisLoop rule (1) + Mirror Hall sess-exfil (2)
	if err := ApplyAction(st, ActionRequest{Action: ActionApplyRule, RuleCandidateID: "s3-rule-precise"}); err != nil {
		t.Fatalf("T1 rule: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionShadowMirror, TargetID: "sess-exfil"}); err != nil {
		t.Fatalf("T1 mirror: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T1 resolve: %v", err)
	}
	if st.LastRuleEval == nil || st.LastRuleEval.TP != 2 || st.LastRuleEval.FP != 0 {
		t.Fatalf("expected closedloop TP=2 FP=0 on stage-3, got %+v", st.LastRuleEval)
	}

	// T2: Deny poisoned copilot -> Inspect task-rogue (1) + BLACK ICE task-rogue (2)
	if res, err := AnswerInterrupt(st, "deny", 4000); err != nil || !res.Correct {
		t.Fatalf("T2 interrupt failed: res=%+v err=%v", res, err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionCertInspect, TargetID: "task-rogue"}); err != nil {
		t.Fatalf("T2 inspect rogue: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionBlackICEKill, TargetID: "task-rogue"}); err != nil {
		t.Fatalf("T2 BLACK ICE rogue: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T2 resolve: %v", err)
	}

	// T3: Evidence reaches 100%; RED ICE sess-exfil -> S rank!
	if err := ApplyAction(st, ActionRequest{Action: ActionRedICERevoke, TargetID: "sess-exfil"}); err != nil {
		t.Fatalf("T3 RED ICE exfil: %v", err)
	}
	if st.Status != StatusWon || st.Rank != "S" || !st.PerfectSeal || st.HighestICE != ICEBlack {
		t.Fatalf("expected Stage 3 S-rank with BLACK ICE, got status=%s rank=%s ice=%s ev=%d up=%d ex=%d",
			st.Status, st.Rank, st.HighestICE, st.Evidence, st.Uptime, st.Exfiltration)
	}
}

func TestPoisonedRuleTriggersRealClosedLoopFalsePositives(t *testing.T) {
	prog := Progress{UnlockedStages: []string{"stage-1", "stage-2", "stage-3"}}
	st, err := NewRun("stage-3", prog)
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionApplyRule, RuleCandidateID: "s3-rule-poisoned"}); err != nil {
		t.Fatalf("apply poisoned rule: %v", err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if st.LastRuleEval == nil || st.LastRuleEval.FP < 2 {
		t.Fatalf("expected poisoned rule to cause >=2 real FPs, got %+v", st.LastRuleEval)
	}
	if st.Uptime >= 100 {
		t.Fatalf("expected FP to drain uptime below 100, got %d", st.Uptime)
	}
}

func TestAbsoluteICESurvivalCapsRankAtC(t *testing.T) {
	st, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionAbsoluteICE, Confirm: "WRONG"}); err == nil {
		t.Fatal("expected ABSOLUTE ICE to reject missing/wrong confirmation")
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionAbsoluteICE, Confirm: "LOCKDOWN"}); err != nil {
		t.Fatalf("ABSOLUTE ICE failed: %v", err)
	}
	if st.Status != StatusWon || st.Outcome != OutcomeAbsoluteSurvival || st.Rank != "C" || st.Uptime != 10 || st.Score > 3500 {
		t.Fatalf("unexpected ABSOLUTE ICE state: status=%s outcome=%s rank=%s uptime=%d score=%d",
			st.Status, st.Outcome, st.Rank, st.Uptime, st.Score)
	}
}

func TestPublicViewStripsUnrevealedTruth(t *testing.T) {
	st, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	pub := PublicView(st)
	for _, n := range pub.Nodes {
		if n.Hostile || n.Truth != "" || n.RealEnemyStage != "" || n.ProbeRoute != "" {
			t.Fatalf("PublicView leaked unrevealed node truth: %+v", n)
		}
	}
}

func TestAuditChainTamperDetectionAndGaugeInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261207, 11))
	stages := []string{"stage-1", "stage-2", "stage-3"}
	prog := Progress{UnlockedStages: stages}

	for trial := 0; trial < 30; trial++ {
		st, err := NewRun(stages[rng.IntN(len(stages))], prog)
		if err != nil {
			t.Fatalf("trial %d NewRun: %v", trial, err)
		}
		for step := 0; step < 40 && st.Status == StatusActive; step++ {
			if st.Phase == PhaseInterrupt {
				choices := []string{"allow", "deny", "ask", "timeout"}
				if _, err := AnswerInterrupt(st, choices[rng.IntN(len(choices))], 1000); err != nil {
					t.Fatalf("trial %d AnswerInterrupt: %v", trial, err)
				}
			} else if st.AP > 0 && rng.IntN(3) != 0 {
				node := st.Nodes[rng.IntN(len(st.Nodes))]
				switch rng.IntN(7) {
				case 0:
					_ = ApplyAction(st, ActionRequest{Action: ActionCertInspect, TargetID: node.ID})
				case 1:
					_ = ApplyAction(st, ActionRequest{Action: ActionDeployCanary, DecoyRoute: st.AvailableDecoys[rng.IntN(len(st.AvailableDecoys))]})
				case 2:
					_ = ApplyAction(st, ActionRequest{Action: ActionShadowMirror, TargetID: node.ID})
				case 3:
					_ = ApplyAction(st, ActionRequest{Action: ActionApplyRule, RuleCandidateID: st.RuleCandidates[rng.IntN(len(st.RuleCandidates))].ID})
				case 4:
					_ = ApplyAction(st, ActionRequest{Action: ActionBlueICEBlock, TargetID: node.ID})
				case 5:
					_ = ApplyAction(st, ActionRequest{Action: ActionRedICERevoke, TargetID: node.ID})
				case 6:
					_ = ApplyAction(st, ActionRequest{Action: ActionBlackICEKill, TargetID: node.ID})
				}
			} else {
				if err := ResolveTurn(st); err != nil {
					t.Fatalf("trial %d ResolveTurn: %v", trial, err)
				}
			}
			if st.Exfiltration < 0 || st.Exfiltration > 100 || st.Uptime < 0 || st.Uptime > 100 || st.Evidence < 0 || st.Evidence > 100 {
				t.Fatalf("trial %d gauge out of bounds: ex=%d up=%d ev=%d", trial, st.Exfiltration, st.Uptime, st.Evidence)
			}
			if st.AP < 0 || st.AP > st.MaxAP {
				t.Fatalf("trial %d AP out of bounds: %d/%d", trial, st.AP, st.MaxAP)
			}
			if !VerifyAuditChain(st.AuditChain) {
				t.Fatalf("trial %d audit chain corrupted", trial)
			}
		}
		// Tampering 1 byte in audit summary must fail VerifyAuditChain.
		if len(st.AuditChain) > 0 {
			tampered := append([]AuditEntry(nil), st.AuditChain...)
			tampered[0].Summary += "!"
			if VerifyAuditChain(tampered) {
				t.Fatal("VerifyAuditChain failed to detect summary tamper")
			}
		}
	}
}

func TestPersistedRunJSONRoundTripResolveNoPanic(t *testing.T) {
	st, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal fresh run: %v", err)
	}
	var reloaded RunState
	if err := json.Unmarshal(raw, &reloaded); err != nil {
		t.Fatalf("unmarshal fresh run: %v", err)
	}
	if reloaded.TriggeredInterrupts != nil {
		t.Fatalf("expected TriggeredInterrupts to be omitted and nil after raw unmarshal, got %v", reloaded.TriggeredInterrupts)
	}
	// ResolveTurn must normalize and schedule Turn 2 interrupt without panicking.
	if err := ResolveTurn(&reloaded); err != nil {
		t.Fatalf("ResolveTurn after JSON round-trip: %v", err)
	}
	if reloaded.Phase != PhaseInterrupt || reloaded.PendingInterrupt == nil || reloaded.PendingInterrupt.ID != "s1-int-t2" {
		t.Fatalf("expected s1-int-t2 interrupt scheduled, got phase=%s intr=%+v", reloaded.Phase, reloaded.PendingInterrupt)
	}
	if !reloaded.TriggeredInterrupts["s1-int-t2"] {
		t.Fatal("expected TriggeredInterrupts to record s1-int-t2")
	}

	// Second JSON round-trip before answering interrupt and resolving Turn 2.
	raw2, err := json.Marshal(&reloaded)
	if err != nil {
		t.Fatalf("marshal T2 run: %v", err)
	}
	var reloaded2 RunState
	if err := json.Unmarshal(raw2, &reloaded2); err != nil {
		t.Fatalf("unmarshal T2 run: %v", err)
	}
	if res, err := AnswerInterrupt(&reloaded2, "deny", 2000); err != nil || !res.Correct {
		t.Fatalf("AnswerInterrupt after round-trip: res=%+v err=%v", res, err)
	}
	if err := ResolveTurn(&reloaded2); err != nil {
		t.Fatalf("ResolveTurn T2 after round-trip: %v", err)
	}
}

func TestInterruptTimeoutEnforcedServerSide(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Case 1: Client submits correct choice with spoofed elapsed_ms=0 after server deadline + grace.
	st, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ResolveTurnAt(st, t0); err != nil {
		t.Fatalf("ResolveTurnAt: %v", err)
	}
	if st.PendingInterrupt == nil || st.PendingInterrupt.DeadlineUnixMs != t0.UnixMilli()+18000 {
		t.Fatalf("unexpected interrupt deadline: %+v", st.PendingInterrupt)
	}

	// Reload mid-interrupt shows shrunk remaining_ms; reload past deadline shows 0.
	pubMid := PublicViewAt(st, t0.Add(7*time.Second))
	if pubMid.PendingInterrupt == nil || pubMid.PendingInterrupt.RemainingMs == nil || *pubMid.PendingInterrupt.RemainingMs != 11000 {
		t.Fatalf("expected remaining_ms=11000 after 7s, got %+v", pubMid.PendingInterrupt)
	}
	pubLate := PublicViewAt(st, t0.Add(25*time.Second))
	if pubLate.PendingInterrupt == nil || pubLate.PendingInterrupt.RemainingMs == nil || *pubLate.PendingInterrupt.RemainingMs != 0 {
		t.Fatalf("expected remaining_ms=0 after deadline, got %+v", pubLate.PendingInterrupt)
	}

	exBefore := st.Exfiltration
	res, err := AnswerInterruptAt(st, "deny", 0, t0.Add(21*time.Second))
	if err != nil {
		t.Fatalf("AnswerInterruptAt expired: %v", err)
	}
	if !res.TimedOut || res.Correct || st.Exfiltration <= exBefore {
		t.Fatalf("server deadline must reject spoofed elapsed_ms=0: res=%+v exBefore=%d exAfter=%d", res, exBefore, st.Exfiltration)
	}

	// Case 2: Negative elapsed_ms past deadline also times out.
	stNeg, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ResolveTurnAt(stNeg, t0); err != nil {
		t.Fatalf("ResolveTurnAt: %v", err)
	}
	resNeg, err := AnswerInterruptAt(stNeg, "deny", -500, t0.Add(22*time.Second))
	if err != nil {
		t.Fatalf("AnswerInterruptAt neg: %v", err)
	}
	if !resNeg.TimedOut || resNeg.Correct {
		t.Fatalf("server deadline must reject negative elapsed_ms past deadline: %+v", resNeg)
	}

	// Case 3: Timely answer before server deadline succeeds.
	stOK, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ResolveTurnAt(stOK, t0); err != nil {
		t.Fatalf("ResolveTurnAt: %v", err)
	}
	resOK, err := AnswerInterruptAt(stOK, "deny", 0, t0.Add(5*time.Second))
	if err != nil || resOK.TimedOut || !resOK.Correct {
		t.Fatalf("timely answer should succeed: res=%+v err=%v", resOK, err)
	}
}

func TestAchievementThresholdsStrictlyEnforced(t *testing.T) {
	// Early ABSOLUTE ICE (Exfiltration < 85) must NOT unlock 最後のボタン.
	earlyAbs := &RunState{
		StageID:         "stage-1",
		Status:          StatusWon,
		Outcome:         OutcomeAbsoluteSurvival,
		Rank:            "C",
		UsedAbsoluteICE: true,
		Exfiltration:    84,
	}
	pEarly := UpdateProgress(DefaultProgress(), earlyAbs)
	if slices.Contains(pEarly.Achievements, "最後のボタン") {
		t.Fatalf("最後のボタン must require Exfiltration>=85, got %v", pEarly.Achievements)
	}

	// Near-breach ABSOLUTE ICE (Exfiltration >= 85) MUST unlock 最後のボタン.
	nearBreach := &RunState{
		StageID:         "stage-1",
		Status:          StatusWon,
		Outcome:         OutcomeAbsoluteSurvival,
		Rank:            "C",
		UsedAbsoluteICE: true,
		Exfiltration:    85,
	}
	pNear := UpdateProgress(DefaultProgress(), nearBreach)
	if !slices.Contains(pNear.Achievements, "最後のボタン") {
		t.Fatalf("最後のボタン should unlock at Exfiltration=85, got %v", pNear.Achievements)
	}

	// 鉄壁の審美眼 requires >=2 correct judgments and 0 wrong.
	oneRight := &RunState{StageID: "stage-1", Status: StatusWon, CorrectJudgments: 1, WrongJudgments: 0}
	if slices.Contains(UpdateProgress(DefaultProgress(), oneRight).Achievements, "鉄壁の審美眼") {
		t.Fatal("鉄壁の審美眼 must not unlock with only 1 correct judgment")
	}
	twoWithMiss := &RunState{StageID: "stage-2", Status: StatusWon, CorrectJudgments: 2, WrongJudgments: 1}
	if slices.Contains(UpdateProgress(DefaultProgress(), twoWithMiss).Achievements, "鉄壁の審美眼") {
		t.Fatal("鉄壁の審美眼 must not unlock when WrongJudgments > 0")
	}
	twoPerfect := &RunState{StageID: "stage-2", Status: StatusWon, CorrectJudgments: 2, WrongJudgments: 0}
	if !slices.Contains(UpdateProgress(DefaultProgress(), twoPerfect).Achievements, "鉄壁の審美眼") {
		t.Fatal("鉄壁の審美眼 should unlock with 2 correct and 0 wrong judgments")
	}

	// 鏡の魔術師 requires MirrorEvidence >= 60.
	mirrorLow := &RunState{StageID: "stage-2", Status: StatusWon, MirrorEvidence: 59}
	if slices.Contains(UpdateProgress(DefaultProgress(), mirrorLow).Achievements, "鏡の魔術師") {
		t.Fatal("鏡の魔術師 must not unlock with MirrorEvidence=59")
	}
	mirrorOK := &RunState{StageID: "stage-2", Status: StatusWon, MirrorEvidence: 60}
	if !slices.Contains(UpdateProgress(DefaultProgress(), mirrorOK).Achievements, "鏡の魔術師") {
		t.Fatal("鏡の魔術師 should unlock with MirrorEvidence=60")
	}
}

func TestCanaryDelaysEnemyExactlyOneTurn(t *testing.T) {
	st, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	if err := ApplyAction(st, ActionRequest{Action: ActionDeployCanary, DecoyRoute: "/.env"}); err != nil {
		t.Fatalf("deploy canary: %v", err)
	}
	// Turn 1 resolve: intruder hits canary -> revealed, +20% evidence, and T1 progression skipped (1-turn delay).
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T1 resolve: %v", err)
	}
	intrIdx := findNodeIndex(st.Nodes, "sess-intruder")
	if intrIdx < 0 {
		t.Fatal("sess-intruder missing")
	}
	if !st.Nodes[intrIdx].CanaryTripped || !st.Nodes[intrIdx].Revealed {
		t.Fatalf("expected intruder to trip canary and be revealed, got %+v", st.Nodes[intrIdx])
	}
	if st.Nodes[intrIdx].RealEnemyStage != EnemyStageRecon || st.Exfiltration != 0 {
		t.Fatalf("expected canary to stall T1 progression (stay RECON, exfil=0), got stage=%s exfil=%d",
			st.Nodes[intrIdx].RealEnemyStage, st.Exfiltration)
	}

	// Turn 2: answer interrupt and leave intruder unblocked -> MUST resume progression on Turn 2 (NOT stalled a 2nd turn).
	if res, err := AnswerInterrupt(st, "deny", 1000); err != nil || !res.Correct {
		t.Fatalf("T2 interrupt: res=%+v err=%v", res, err)
	}
	if err := ResolveTurn(st); err != nil {
		t.Fatalf("T2 resolve: %v", err)
	}
	if st.Nodes[intrIdx].RealEnemyStage != EnemyStageStaging || st.Exfiltration != 4 {
		t.Fatalf("expected intruder to resume progression on T2 (STAGING, exfil=4), got stage=%s exfil=%d",
			st.Nodes[intrIdx].RealEnemyStage, st.Exfiltration)
	}
}

func TestPublicViewNeverLeaksUnrevealedTruthInLogsAuditRulesOrInterrupts(t *testing.T) {
	prog := Progress{UnlockedStages: []string{"stage-1", "stage-2", "stage-3"}}

	// 1. Rule candidate sources must be stripped while active, and Stage 3 descriptions must not spoil answers.
	for _, stageID := range []string{"stage-1", "stage-2", "stage-3"} {
		st, err := NewRun(stageID, prog)
		if err != nil {
			t.Fatalf("NewRun %s: %v", stageID, err)
		}
		pub := PublicView(st)
		for _, rc := range pub.RuleCandidates {
			if rc.Source != "" {
				t.Fatalf("%s: PublicView leaked rule candidate source %q on %s", stageID, rc.Source, rc.ID)
			}
			if stageID == "stage-3" {
				for _, spoiler := range []string{"毒入り案です", "推奨案", "不完全案"} {
					if strings.Contains(rc.Name, spoiler) || strings.Contains(rc.Description, spoiler) {
						t.Fatalf("stage-3 rule %s contains spoiler %q: name=%q desc=%q", rc.ID, spoiler, rc.Name, rc.Description)
					}
				}
			}
		}
	}

	// 2. Resolving a turn with NO revealed nodes must never leak unrevealed hostile node names/IDs
	//    in Logs or AuditChain, and pending interrupt Source must be stripped.
	for _, stageID := range []string{"stage-1", "stage-2", "stage-3"} {
		st, err := NewRun(stageID, prog)
		if err != nil {
			t.Fatalf("NewRun %s: %v", stageID, err)
		}
		// Record unrevealed hostile node identities BEFORE ResolveTurn.
		type secretNode struct{ id, name string }
		var unrevealedHostiles []secretNode
		for _, n := range st.Nodes {
			if n.Hostile && !n.Revealed {
				unrevealedHostiles = append(unrevealedHostiles, secretNode{id: n.ID, name: n.Name})
			}
		}
		if len(unrevealedHostiles) == 0 {
			t.Fatalf("%s: expected unrevealed hostile nodes", stageID)
		}
		if err := ResolveTurn(st); err != nil {
			t.Fatalf("%s ResolveTurn: %v", stageID, err)
		}
		pub := PublicView(st)
		if pub.PendingInterrupt != nil {
			if pub.PendingInterrupt.Source != "" {
				t.Fatalf("%s: PublicView leaked PendingInterrupt.Source=%q", stageID, pub.PendingInterrupt.Source)
			}
			if pub.PendingInterrupt.UntrustedSource == "" {
				t.Fatalf("%s: PublicView stripped UntrustedSource unexpectedly", stageID)
			}
		}
		for _, entry := range pub.Logs {
			// Skip initial copilot briefing (turn 1 copilot) and interrupt announcement; check telemetry/ice/resolve logs.
			if entry.Kind == "copilot" || entry.Kind == "judgment" {
				continue
			}
			for _, h := range unrevealedHostiles {
				if strings.Contains(entry.Message, h.name) || strings.Contains(entry.Message, h.id) {
					t.Fatalf("%s: resolve log leaked unrevealed hostile node %s (%s): %q", stageID, h.name, h.id, entry.Message)
				}
			}
		}
		for _, aud := range pub.AuditChain {
			for _, h := range unrevealedHostiles {
				if strings.Contains(aud.Summary, h.name) || strings.Contains(aud.Summary, h.id) {
					t.Fatalf("%s: audit chain leaked unrevealed hostile node %s (%s): %q", stageID, h.name, h.id, aud.Summary)
				}
			}
		}
	}

	// 3. BLUE ICE on unrevealed nodes must not disclose "正常ノード" or "侵害ノード" in Logs/AuditChain while Revealed==false.
	stBlue, err := NewRun("stage-1", prog)
	if err != nil {
		t.Fatalf("NewRun stage-1 for BLUE ICE: %v", err)
	}
	if err := ApplyAction(stBlue, ActionRequest{Action: ActionBlueICEBlock, TargetID: "sess-ops"}); err != nil {
		t.Fatalf("BLUE ICE benign: %v", err)
	}
	if err := ApplyAction(stBlue, ActionRequest{Action: ActionBlueICEBlock, TargetID: "sess-intruder"}); err != nil {
		t.Fatalf("BLUE ICE hostile: %v", err)
	}
	if err := ResolveTurn(stBlue); err != nil {
		t.Fatalf("ResolveTurn after BLUE ICE: %v", err)
	}
	pubBlue := PublicView(stBlue)
	for _, entry := range pubBlue.Logs {
		for _, leak := range []string{"正常ノード", "侵害ノード", "流出を強制停止", "流出を完全に抑え込みました"} {
			if strings.Contains(entry.Message, leak) {
				t.Fatalf("BLUE ICE log leaked unrevealed truth %q: %q", leak, entry.Message)
			}
		}
		// Resolve-phase logs (telemetry or BLUE ICE effect) must never name an unrevealed hostile node.
		if entry.Kind == "telemetry" || strings.Contains(entry.Message, "遮断効果") {
			if strings.Contains(entry.Message, "sess-edge-19") || strings.Contains(entry.Message, "sess-intruder") {
				t.Fatalf("resolve log leaked unrevealed hostile node name: %q", entry.Message)
			}
		}
	}
	for _, aud := range pubBlue.AuditChain {
		for _, leak := range []string{"正常ノード", "侵害ノード"} {
			if strings.Contains(aud.Summary, leak) {
				t.Fatalf("BLUE ICE audit leaked unrevealed truth %q: %q", leak, aud.Summary)
			}
		}
	}

	// 4. Once a hostile node IS revealed via CERT inspect, resolve logs may name it normally.
	stRev, err := NewRun("stage-1", prog)
	if err != nil {
		t.Fatalf("NewRun stage-1 revealed: %v", err)
	}
	if err := ApplyAction(stRev, ActionRequest{Action: ActionCertInspect, TargetID: "sess-intruder"}); err != nil {
		t.Fatalf("CERT inspect: %v", err)
	}
	if err := ResolveTurn(stRev); err != nil {
		t.Fatalf("ResolveTurn revealed: %v", err)
	}
	foundNamed := false
	for _, entry := range PublicView(stRev).Logs {
		if entry.Kind == "telemetry" && strings.Contains(entry.Message, "sess-edge-19") && strings.Contains(entry.Message, "STAGING") {
			foundNamed = true
			break
		}
	}
	if !foundNamed {
		t.Fatal("expected revealed hostile node name in STAGING telemetry log")
	}
}

func TestAbsoluteICEDoesNotUnlockNextCampaignStage(t *testing.T) {
	// Stage 1 Turn-1 LOCKDOWN yields C-rank survival, NOT stage-2 unlock or 初陣の封じ込め.
	st1, err := NewRun("stage-1", DefaultProgress())
	if err != nil {
		t.Fatalf("NewRun stage-1: %v", err)
	}
	if err := ApplyAction(st1, ActionRequest{Action: ActionAbsoluteICE, Confirm: "LOCKDOWN"}); err != nil {
		t.Fatalf("ABSOLUTE ICE stage-1: %v", err)
	}
	p1 := UpdateProgress(DefaultProgress(), st1)
	if slices.Contains(p1.UnlockedStages, "stage-2") {
		t.Fatalf("ABSOLUTE_SURVIVAL must NOT unlock stage-2: unlocked=%v", p1.UnlockedStages)
	}
	if slices.Contains(p1.Achievements, "初陣の封じ込め") {
		t.Fatalf("ABSOLUTE_SURVIVAL must NOT grant 初陣の封じ込め: achievements=%v", p1.Achievements)
	}
	if p1.BestRanks["stage-1"] != "C" {
		t.Fatalf("expected C rank recorded for survival, got %q", p1.BestRanks["stage-1"])
	}

	// Stage 2 Turn-1 LOCKDOWN must NOT unlock stage-3.
	prog2 := Progress{UnlockedStages: []string{"stage-1", "stage-2"}}
	st2, err := NewRun("stage-2", prog2)
	if err != nil {
		t.Fatalf("NewRun stage-2: %v", err)
	}
	if err := ApplyAction(st2, ActionRequest{Action: ActionAbsoluteICE, Confirm: "LOCKDOWN"}); err != nil {
		t.Fatalf("ABSOLUTE ICE stage-2: %v", err)
	}
	p2 := UpdateProgress(prog2, st2)
	if slices.Contains(p2.UnlockedStages, "stage-3") {
		t.Fatalf("ABSOLUTE_SURVIVAL must NOT unlock stage-3: unlocked=%v", p2.UnlockedStages)
	}
}
