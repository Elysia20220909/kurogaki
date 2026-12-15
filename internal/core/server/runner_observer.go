package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/runner"
)

// RunnerObserverStatus reports live health of the RFC 0005 5d (#249) runner
// suspicious-process observation loop so operators immediately see when
// observation has stopped.
type RunnerObserverStatus struct {
	Configured  bool   `json:"configured"`
	Active      bool   `json:"active"`
	EventsSeen  uint64 `json:"events_seen"`
	LastError   string `json:"last_error,omitempty"`
	LastEventAt string `json:"last_event_at,omitempty"`
}

type runnerObserverState struct {
	mu          sync.Mutex
	configured  bool
	active      bool
	eventsSeen  uint64
	lastError   string
	lastEventAt string
	dedup       *runner.ObserveDeduper
}

func newRunnerObserverState() *runnerObserverState {
	return &runnerObserverState{
		dedup: runner.NewObserveDeduper(60 * time.Second),
	}
}

func (o *runnerObserverState) snapshot() RunnerObserverStatus {
	if o == nil {
		return RunnerObserverStatus{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return RunnerObserverStatus{
		Configured:  o.configured,
		Active:      o.active,
		EventsSeen:  o.eventsSeen,
		LastError:   o.lastError,
		LastEventAt: o.lastEventAt,
	}
}

func (o *runnerObserverState) setStatus(active bool, errMsg string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	o.configured = true
	o.active = active
	o.lastError = errMsg
	o.mu.Unlock()
}

func observeKindReason(kind runner.ObserveKind, comm string) string {
	var base string
	switch kind {
	case runner.ObserveRelayProbe:
		base = "ランナー中継ポート (:8790) への異常接続を検知"
	case runner.ObserveAPIProbe:
		base = "サーバー API (:8787) への異常接続を検知"
	case runner.ObserveEgressBypass:
		base = "プロキシ外への直接外向き接続試行を検知"
	case runner.ObserveListener:
		base = "ランナー内の想定外 TCP 待ち受けを検知"
	default:
		base = "ランナー内の異常プロセス挙動を検知"
	}
	if c := strings.TrimSpace(comm); c != "" && len(c) <= 32 {
		return base + " (" + c + ")"
	}
	return base
}

// handleRunnerObserveEvent deduplicates (taskID, kind, target) within the
// observer window and feeds accepted events into RFC 0005 5b noteDenial (#249).
// It never triggers instant 1-hit quarantine, preventing noisy scans or
// cross-task spoofing from DoSing tasks.
func (s *Server) handleRunnerObserveEvent(ev runner.ObserveEvent, now time.Time) bool {
	if ev.TaskID <= 0 || s == nil || s.m == nil {
		return false
	}
	if s.runnerObs == nil {
		s.runnerObs = newRunnerObserverState()
	}
	if !s.runnerObs.dedup.Allow(ev, now) {
		return false
	}
	s.runnerObs.mu.Lock()
	s.runnerObs.eventsSeen++
	s.runnerObs.lastEventAt = now.UTC().Format(time.RFC3339)
	s.runnerObs.mu.Unlock()

	if _, ok := s.m.Task(strconv.FormatInt(ev.TaskID, 10)); !ok {
		return false
	}
	if s.m.containment != nil {
		s.m.noteDenial(ev.TaskID, "runner_"+string(ev.Kind), ev.Target, observeKindReason(ev.Kind, ev.Comm))
	}
	return true
}

// startRunnerObserver subscribes to the remote runner's kWatch stream (#249)
// when LIMINWALL_RUNNER_ADDR is configured in offensive builds.
func (s *Server) startRunnerObserver(ctx context.Context) {
	if s.runnerObs == nil {
		s.runnerObs = newRunnerObserverState()
	}
	addr := strings.TrimSpace(os.Getenv(runner.AddrVar))
	if ctx == nil || addr == "" || DefenseOnly {
		return
	}
	s.runnerObs.mu.Lock()
	s.runnerObs.configured = true
	s.runnerObs.mu.Unlock()
	token := runner.DefaultToken()
	go runner.WatchEvents(ctx, addr, token, func(ev runner.ObserveEvent) {
		now := ev.ObservedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if s.handleRunnerObserveEvent(ev, now) {
			log.Printf("[runner-observer] task #%d suspicious %s target=%s comm=%s pid=%d", ev.TaskID, ev.Kind, ev.Target, ev.Comm, ev.PID)
		}
	}, func(active bool, errMsg string) {
		s.runnerObs.setStatus(active, errMsg)
		if !active && errMsg != "" {
			log.Printf("[runner-observer] 観測停止 (%s): %s", addr, errMsg)
		}
	})
}
