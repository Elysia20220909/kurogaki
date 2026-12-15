package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func makeFakeTask(id int64, expID int64, status string, completedAt int64) *Task {
	t := &Task{
		ID:    fmt.Sprintf("%d", id),
		ExpID: expID,
	}
	t.updateLifecycle(func(st *taskLifecycleState) {
		st.Status = status
		st.CompletedAt = completedAt
	})
	return t
}

func TestTaskListMetricsCacheQueriesOnlyLiveTasks(t *testing.T) {
	var cache taskListMetricsCache
	const nTerminal = 50
	list := make([]*Task, 0, nTerminal+1)
	dbState := make(map[int64]db.TaskListMetrics, nTerminal+1)
	for i := 1; i <= nTerminal; i++ {
		expID := int64(1000 + i)
		list = append(list, makeFakeTask(int64(i), expID, "done", 1700000000+int64(i)))
		dbState[expID] = db.TaskListMetrics{
			Tokens:       db.TokenUsage{InputTokens: i * 100},
			LastActivity: 1700000000 + int64(i),
			Goals:        db.GoalCounts{Total: 2, Met: 2},
			Findings:     db.FindingSeverityCounts{High: i % 3},
		}
	}
	liveExpID := int64(9999)
	liveTask := makeFakeTask(999, liveExpID, "running", 0)
	list = append(list, liveTask)
	dbState[liveExpID] = db.TaskListMetrics{
		Tokens:         db.TokenUsage{InputTokens: 50},
		LastActivity:   1700009000,
		RunningIntents: 1,
	}

	var fetchedCounts []int
	var fetchedIDs [][]int64
	fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
		cp := slices.Clone(ids)
		fetchedCounts = append(fetchedCounts, len(cp))
		fetchedIDs = append(fetchedIDs, cp)
		out := make(map[int64]db.TaskListMetrics, len(ids))
		for _, id := range ids {
			if m, ok := dbState[id]; ok {
				out[id] = m
			}
		}
		return out, nil
	}
	statusOf := func(tk *Task) string { return tk.lifecycleSnapshot().Status }
	noLiveHB := func(string) int64 { return 0 }

	// Poll 1 (cold): fetches all 51 tasks.
	got1, err := cache.Resolve(list, statusOf, noLiveHB, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetchedCounts) != 1 || fetchedCounts[0] != nTerminal+1 {
		t.Fatalf("cold poll fetched %v, want [%d]", fetchedCounts, nTerminal+1)
	}
	if got1[1001] != dbState[1001] || got1[liveExpID] != dbState[liveExpID] {
		t.Fatalf("cold poll metrics mismatch")
	}

	// Update live task tokens; Polls 2..5 must query ONLY the 1 live task.
	dbState[liveExpID] = db.TaskListMetrics{
		Tokens:         db.TokenUsage{InputTokens: 777},
		LastActivity:   1700009500,
		RunningIntents: 1,
	}
	for poll := 2; poll <= 5; poll++ {
		got, err := cache.Resolve(list, statusOf, noLiveHB, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if last := fetchedIDs[len(fetchedIDs)-1]; !slices.Equal(last, []int64{liveExpID}) {
			t.Fatalf("poll %d queried %v, want only live [%d]", poll, last, liveExpID)
		}
		if got[liveExpID].Tokens.InputTokens != 777 {
			t.Fatalf("poll %d stale live tokens: %+v", poll, got[liveExpID])
		}
		if got[1050] != dbState[1050] {
			t.Fatalf("poll %d terminal metrics mismatch", poll)
		}
	}

	// Once the live task finishes with 0 running intents, subsequent polls issue 0 DB queries.
	liveTask.updateLifecycle(func(st *taskLifecycleState) {
		st.Status = "done"
		st.CompletedAt = 1700009999
	})
	dbState[liveExpID] = db.TaskListMetrics{
		Tokens:       db.TokenUsage{InputTokens: 900},
		LastActivity: 1700009999,
	}
	if _, err := cache.Resolve(list, statusOf, noLiveHB, fetch); err != nil {
		t.Fatal(err)
	}
	beforeIdle := len(fetchedCounts)
	gotIdle, err := cache.Resolve(list, statusOf, noLiveHB, fetch)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetchedCounts) != beforeIdle {
		t.Fatalf("all-terminal poll issued unexpected DB query (calls %d -> %d)", beforeIdle, len(fetchedCounts))
	}
	if gotIdle[liveExpID].Tokens.InputTokens != 900 {
		t.Fatalf("all-terminal poll mismatch: %+v", gotIdle[liveExpID])
	}
}

func TestTaskListMetricsCacheInvalidatesAcrossLifecyclePaths(t *testing.T) {
	statusOf := func(tk *Task) string { return tk.lifecycleSnapshot().Status }

	t.Run("delete_prunes_and_never_serves_stale", func(t *testing.T) {
		var cache taskListMetricsCache
		t1 := makeFakeTask(1, 101, "done", 1000)
		t2 := makeFakeTask(2, 102, "done", 1000)
		dbState := map[int64]db.TaskListMetrics{
			101: {Tokens: db.TokenUsage{InputTokens: 10}, LastActivity: 1000},
			102: {Tokens: db.TokenUsage{InputTokens: 20}, LastActivity: 1000},
		}
		fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
			out := map[int64]db.TaskListMetrics{}
			for _, id := range ids {
				out[id] = dbState[id]
			}
			return out, nil
		}
		if _, err := cache.Resolve([]*Task{t1, t2}, statusOf, nil, fetch); err != nil {
			t.Fatal(err)
		}
		// Delete t1: list no longer includes t1.
		delete(dbState, 101)
		got, err := cache.Resolve([]*Task{t2}, statusOf, nil, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := got[101]; exists {
			t.Fatalf("deleted task 101 leaked into resolved metrics")
		}
		cache.mu.RLock()
		_, stillCached := cache.entries[101]
		cache.mu.RUnlock()
		if stillCached {
			t.Fatalf("deleted task 101 remained in cache")
		}
	})

	t.Run("archive_and_restore_refreshes_metrics", func(t *testing.T) {
		var cache taskListMetricsCache
		tk := makeFakeTask(1, 201, "done", 2000)
		dbState := map[int64]db.TaskListMetrics{
			201: {Tokens: db.TokenUsage{InputTokens: 100}, LastActivity: 2000, Findings: db.FindingSeverityCounts{High: 1}},
		}
		fetchCalls := 0
		fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
			fetchCalls++
			out := map[int64]db.TaskListMetrics{}
			for _, id := range ids {
				out[id] = dbState[id]
			}
			return out, nil
		}
		if _, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch); err != nil {
			t.Fatal(err)
		}
		// Archive removes task from live list and triggers InvalidateAll.
		cache.InvalidateAll()
		if got, err := cache.Resolve(nil, statusOf, nil, fetch); err != nil || len(got) != 0 {
			t.Fatalf("archived empty list failed: got=%+v err=%v", got, err)
		}
		// Restore brings back task with updated metrics (e.g. finding edited/restored).
		dbState[201] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 100}, LastActivity: 2000, Findings: db.FindingSeverityCounts{Critical: 2}}
		cache.InvalidateAll()
		got, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if got[201].Findings.Critical != 2 || got[201].Findings.High != 0 {
			t.Fatalf("restored task served stale metrics: %+v", got[201])
		}
		if fetchCalls != 2 {
			t.Fatalf("expected 2 fetch calls (cold + post-restore), got %d", fetchCalls)
		}
	})

	t.Run("resume_bypasses_and_re_populates_fresh_on_recompletion", func(t *testing.T) {
		var cache taskListMetricsCache
		tk := makeFakeTask(1, 301, "done", 3000)
		dbState := map[int64]db.TaskListMetrics{
			301: {Tokens: db.TokenUsage{InputTokens: 100}, LastActivity: 3000},
		}
		fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
			out := map[int64]db.TaskListMetrics{}
			for _, id := range ids {
				out[id] = dbState[id]
			}
			return out, nil
		}
		if _, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch); err != nil {
			t.Fatal(err)
		}
		// Resume transitions status to running & clears CompletedAt.
		tk.updateLifecycle(func(st *taskLifecycleState) {
			st.Status = "running"
			st.CompletedAt = 0
		})
		dbState[301] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 250}, LastActivity: 3100, RunningIntents: 1}
		gotRunning, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if gotRunning[301].Tokens.InputTokens != 250 {
			t.Fatalf("resumed task served stale metrics: %+v", gotRunning[301])
		}
		// Task completes again with new tokens & completedAt.
		tk.updateLifecycle(func(st *taskLifecycleState) {
			st.Status = "done"
			st.CompletedAt = 3200
		})
		dbState[301] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 400}, LastActivity: 3200}
		gotDone, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if gotDone[301].Tokens.InputTokens != 400 {
			t.Fatalf("re-completed task served stale metrics: %+v", gotDone[301])
		}
	})

	t.Run("live_activity_heartbeat_bypasses_terminal_cache", func(t *testing.T) {
		var cache taskListMetricsCache
		tk := makeFakeTask(1, 401, "done", 4000)
		dbState := map[int64]db.TaskListMetrics{
			401: {Tokens: db.TokenUsage{InputTokens: 100}, LastActivity: 4000},
		}
		fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
			out := map[int64]db.TaskListMetrics{}
			for _, id := range ids {
				out[id] = dbState[id]
			}
			return out, nil
		}
		if _, err := cache.Resolve([]*Task{tk}, statusOf, func(string) int64 { return 4000 }, fetch); err != nil {
			t.Fatal(err)
		}
		// Chat/retest emits a newer heartbeat (4050 > 4000).
		dbState[401] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 180}, LastActivity: 4050}
		got, err := cache.Resolve([]*Task{tk}, statusOf, func(string) int64 { return 4050 }, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if got[401].Tokens.InputTokens != 180 {
			t.Fatalf("newer live activity failed to bypass terminal cache: %+v", got[401])
		}
	})

	t.Run("concurrent_invalidation_during_fetch_never_poisons_cache", func(t *testing.T) {
		var cache taskListMetricsCache
		tk := makeFakeTask(1, 501, "done", 5000)
		inFetch := make(chan struct{})
		releaseFetch := make(chan struct{})
		var mu sync.Mutex
		version := 1
		fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
			mu.Lock()
			v := version
			mu.Unlock()
			if v == 1 {
				close(inFetch)
				<-releaseFetch
				return map[int64]db.TaskListMetrics{501: {Tokens: db.TokenUsage{InputTokens: 111}, LastActivity: 5000}}, nil
			}
			return map[int64]db.TaskListMetrics{501: {Tokens: db.TokenUsage{InputTokens: 222}, LastActivity: 5000}}, nil
		}

		done := make(chan error, 1)
		go func() {
			_, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch)
			done <- err
		}()
		<-inFetch
		// Concurrent mutation invalidates while poll 1's DB query is in flight.
		mu.Lock()
		version = 2
		mu.Unlock()
		cache.InvalidateAll()
		close(releaseFetch)
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		// Next poll MUST miss cache and read v2 (222), never stale v1 (111).
		got, err := cache.Resolve([]*Task{tk}, statusOf, nil, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if got[501].Tokens.InputTokens != 222 {
			t.Fatalf("TOCTOU cache poisoning: got %d, want 222", got[501].Tokens.InputTokens)
		}
	})

	t.Run("http_write_middleware_invalidates_cache", func(t *testing.T) {
		var cache taskListMetricsCache
		tk := makeFakeTask(1, 601, "done", 6000)
		if _, err := cache.Resolve([]*Task{tk}, statusOf, nil, func([]int64) (map[int64]db.TaskListMetrics, error) {
			return map[int64]db.TaskListMetrics{601: {Findings: db.FindingSeverityCounts{High: 1}}}, nil
		}); err != nil {
			t.Fatal(err)
		}
		// Simulate the Handler write wrapper.
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				inner.ServeHTTP(w, r)
			default:
				cache.InvalidateAll()
				defer cache.InvalidateAll()
				inner.ServeHTTP(w, r)
			}
		})
		// GET keeps cache warm.
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/tasks", nil))
		cache.mu.RLock()
		warmAfterGet := len(cache.entries)
		cache.mu.RUnlock()
		if warmAfterGet != 1 {
			t.Fatalf("GET cleared cache unexpectedly")
		}
		// DELETE (e.g. finding delete) invalidates cache.
		wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/api/findings/1", nil))
		cache.mu.RLock()
		warmAfterDelete := len(cache.entries)
		cache.mu.RUnlock()
		if warmAfterDelete != 0 {
			t.Fatalf("DELETE did not invalidate cache")
		}
	})
}

func BenchmarkTaskListMetricsCacheResolve(b *testing.B) {
	for _, nTerminal := range []int{50, 500} {
		b.Run(fmt.Sprintf("terminal_%d_live_1", nTerminal), func(b *testing.B) {
			var cache taskListMetricsCache
			list := make([]*Task, 0, nTerminal+1)
			dbState := make(map[int64]db.TaskListMetrics, nTerminal+1)
			for i := 1; i <= nTerminal; i++ {
				expID := int64(1000 + i)
				list = append(list, makeFakeTask(int64(i), expID, "done", 1700000000))
				dbState[expID] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 100}, LastActivity: 1700000000}
			}
			liveExpID := int64(99999)
			list = append(list, makeFakeTask(9999, liveExpID, "running", 0))
			dbState[liveExpID] = db.TaskListMetrics{Tokens: db.TokenUsage{InputTokens: 10}, RunningIntents: 1}
			statusOf := func(tk *Task) string { return tk.lifecycleSnapshot().Status }
			fetch := func(ids []int64) (map[int64]db.TaskListMetrics, error) {
				out := make(map[int64]db.TaskListMetrics, len(ids))
				for _, id := range ids {
					out[id] = dbState[id]
				}
				return out, nil
			}
			// Warmup
			if _, err := cache.Resolve(list, statusOf, nil, fetch); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := cache.Resolve(list, statusOf, nil, fetch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
