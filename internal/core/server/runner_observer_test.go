package server

import (
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
)

func TestRunnerObserverFeedsDeduplicatedEventsInto5bContainment(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	pol := containment.New(containment.Limits{
		Window:       10 * time.Minute,
		Denials:      3,
		Cooldown:     5 * time.Minute,
		RepeatWindow: 60 * time.Minute,
		Repeats:      2,
		During:       5,
	}, func() time.Time { return now })

	m := &Manager{
		containment: pol,
		tasks: map[string]*Task{
			"1": {ID: "1"},
			"2": {ID: "2"},
		},
	}
	s := &Server{
		m:         m,
		ice:       ice.New(t.TempDir(), nil),
		runnerObs: newRunnerObserverState(),
	}

	// 1. 1,000 repeats of the same (task=1, kind, target) collapse into 1 denial (must NOT cool task 1).
	for i := 0; i < 1000; i++ {
		s.handleRunnerObserveEvent(runner.ObserveEvent{
			TaskID: 1,
			Kind:   runner.ObserveEgressBypass,
			Target: "1.1.1.1:443",
			Comm:   "nmap",
			PID:    100,
		}, now.Add(time.Duration(i)*time.Millisecond))
	}
	if err := pol.Admit(1, nil); err != nil {
		t.Fatalf("1000 deduplicated repeats unexpectedly cooled/quarantined task 1: %v", err)
	}

	// 2. Two more distinct suspicious targets push task 1 to Denials=3 -> Cooling, leaving task 2 normal.
	s.handleRunnerObserveEvent(runner.ObserveEvent{TaskID: 1, Kind: runner.ObserveListener, Target: "0.0.0.0:4444", Comm: "nc", PID: 101}, now.Add(2*time.Second))
	s.handleRunnerObserveEvent(runner.ObserveEvent{TaskID: 1, Kind: runner.ObserveAPIProbe, Target: "172.31.255.2:8787", Comm: "curl", PID: 102}, now.Add(3*time.Second))
	if err := pol.Admit(1, nil); err != containment.ErrCooling {
		t.Fatalf("task 1 Admit = %v, want ErrCooling after 3 distinct suspicious events", err)
	}
	if err := pol.Admit(2, nil); err != nil {
		t.Fatalf("unrelated task 2 was affected by task 1 observer events: %v", err)
	}

	// 3. Observer stoppage is surfaced clearly in iceStatusPayload().
	s.runnerObs.setStatus(false, "connection refused")
	payload := s.iceStatusPayload()
	if !payload.RunnerObserver.Configured || payload.RunnerObserver.Active || payload.RunnerObserver.LastError != "connection refused" {
		t.Fatalf("unexpected RunnerObserver status: %+v", payload.RunnerObserver)
	}
	if payload.RunnerObserver.EventsSeen != 3 {
		t.Fatalf("EventsSeen = %d, want 3", payload.RunnerObserver.EventsSeen)
	}
}
