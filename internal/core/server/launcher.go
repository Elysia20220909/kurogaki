package server

import (
	"context"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/containment/launcher"
)

// taskLauncherClient abstracts launcher.Client for deterministic unit testing.
type taskLauncherClient interface {
	StartTaskRunner(ctx context.Context, taskID string) (launcher.Endpoint, error)
	StopTaskRunner(ctx context.Context, taskID string) error
	ListTaskRunners(ctx context.Context) ([]launcher.EndpointSummary, error)
}

type taskLauncherState struct {
	client    taskLauncherClient
	globalMu  sync.RWMutex // RLock for per-task resolve/stop; Lock for stopAllTaskRunners (ABSOLUTE ICE)
	mu        sync.Mutex
	taskLocks map[string]*sync.Mutex
	tracked   map[string]bool // task IDs started by this server, as fallback if ListTaskRunners fails
}

func newTaskLauncherState(cl taskLauncherClient) *taskLauncherState {
	if cl == nil {
		return nil
	}
	return &taskLauncherState{
		client:    cl,
		taskLocks: make(map[string]*sync.Mutex),
		tracked:   make(map[string]bool),
	}
}

func (tl *taskLauncherState) taskLock(taskID string) *sync.Mutex {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	m := tl.taskLocks[taskID]
	if m == nil {
		m = &sync.Mutex{}
		tl.taskLocks[taskID] = m
	}
	return m
}

// initTaskLauncher configures the opt-in per-task runner container client when
// LIMINWALL_LAUNCHER_ADDR is set (#245). If LIMINWALL_LAUNCHER_ADDR is set but client
// setup fails (e.g. unreadable token file), it installs a failing client so
// task execution fails closed (exit 126) instead of falling back to shared runner.
func (s *Server) initTaskLauncher() {
	if DefenseOnly || strings.TrimSpace(os.Getenv(launcher.AddrVar)) == "" {
		return
	}
	cl, err := launcher.NewClientFromEnv()
	if err != nil {
		log.Printf("[launcher] init failed (failing closed for task commands): %v", err)
		s.taskLauncher = newTaskLauncherState(failingLauncherClient{err: err})
		return
	}
	if cl != nil {
		s.taskLauncher = newTaskLauncherState(cl)
		log.Printf("[launcher] per-task runner containers enabled (%s)", strings.TrimSpace(os.Getenv(launcher.AddrVar)))
	}
}

type failingLauncherClient struct{ err error }

func (f failingLauncherClient) StartTaskRunner(context.Context, string) (launcher.Endpoint, error) {
	return launcher.Endpoint{}, f.err
}
func (f failingLauncherClient) StopTaskRunner(context.Context, string) error { return f.err }
func (f failingLauncherClient) ListTaskRunners(context.Context) ([]launcher.EndpointSummary, error) {
	return nil, f.err
}

// resolveTaskRunner asks the launcher for the authoritative runner endpoint of
// taskID on each agent run (#245).
//
// Design invariants:
//   - No stale server-side endpoint cache: the launcher's StartTask is idempotent
//     and O(1) when the container is already running, and transparently recreates
//     the container after `docker compose restart launcher` + CleanupOrphans.
//   - Serialized per task with stopTaskRunner (and globally with stopAllTaskRunners)
//     so an in-flight start cannot race past quarantine, delete, or ABSOLUTE ICE.
//   - Fail-closed: if ctx is cancelled or the launcher is unavailable / at cap,
//     returns RunnerTarget{Override: true, Addr: "", Token: ""} so the relay exits
//     with code 126 instead of falling back to shared runner:8790 or host exec.
func (s *Server) resolveTaskRunner(ctx context.Context, taskID string) agent.RunnerTarget {
	if s == nil || s.taskLauncher == nil {
		return agent.RunnerTarget{}
	}
	tl := s.taskLauncher
	tl.globalMu.RLock()
	defer tl.globalMu.RUnlock()

	tmu := tl.taskLock(taskID)
	tmu.Lock()
	defer tmu.Unlock()

	if ctx.Err() != nil || (s.ice != nil && s.ice.IsLockedDown()) {
		return agent.RunnerTarget{Override: true}
	}
	startCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ep, err := tl.client.StartTaskRunner(startCtx, taskID)
	if err != nil || ep.Addr == "" || ep.Token == "" {
		log.Printf("[launcher] task #%s runner unavailable (fail-closed exit 126): %v", taskID, err)
		return agent.RunnerTarget{Override: true}
	}

	tl.mu.Lock()
	tl.tracked[taskID] = true
	tl.mu.Unlock()
	return agent.RunnerTarget{Override: true, Addr: ep.Addr, Token: ep.Token}
}

// stopTaskRunner stops and removes the dedicated container for taskID (if any),
// serialized with any concurrent resolveTaskRunner for the same task.
func (s *Server) stopTaskRunner(taskID string) {
	if s == nil || s.taskLauncher == nil || taskID == "" {
		return
	}
	tl := s.taskLauncher
	tl.globalMu.RLock()
	defer tl.globalMu.RUnlock()

	tmu := tl.taskLock(taskID)
	tmu.Lock()
	defer tmu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tl.client.StopTaskRunner(ctx, taskID); err != nil {
		log.Printf("[launcher] stop task #%s runner warning: %v", taskID, err)
		return
	}
	tl.mu.Lock()
	delete(tl.tracked, taskID)
	tl.mu.Unlock()
}

// stopAllTaskRunners stops every per-task runner container on LEVEL 5 ABSOLUTE
// ICE lockdown. Acquires globalMu exclusively so any in-flight resolveTaskRunner
// completes before teardown and cannot leave an unstopped container behind.
func (s *Server) stopAllTaskRunners() {
	if s == nil || s.taskLauncher == nil {
		return
	}
	tl := s.taskLauncher
	tl.globalMu.Lock()
	defer tl.globalMu.Unlock()

	tl.mu.Lock()
	trackedIDs := make([]string, 0, len(tl.tracked))
	for id := range tl.tracked {
		trackedIDs = append(trackedIDs, id)
	}
	tl.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	seen := make(map[string]bool, len(trackedIDs))
	for _, id := range trackedIDs {
		seen[id] = true
		if err := tl.client.StopTaskRunner(ctx, id); err != nil {
			log.Printf("[launcher] ABSOLUTE ICE stop task #%s warning: %v", id, err)
		} else {
			tl.mu.Lock()
			delete(tl.tracked, id)
			tl.mu.Unlock()
		}
	}
	if list, err := tl.client.ListTaskRunners(ctx); err == nil {
		for _, item := range list {
			if item.TaskID == "" || seen[item.TaskID] {
				continue
			}
			if err := tl.client.StopTaskRunner(ctx, item.TaskID); err != nil {
				log.Printf("[launcher] ABSOLUTE ICE stop listed task #%s warning: %v", item.TaskID, err)
			}
		}
	}
}
