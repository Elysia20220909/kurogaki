package server

import (
	"sync"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type cachedTaskListMetrics struct {
	status      string
	completedAt int64
	metrics     db.TaskListMetrics
}

// taskListMetricsCache caches TaskListMetrics for terminal tasks (done/failed/timeout)
// whose worker intents have drained (RunningIntents == 0), so periodic /api/tasks polls
// only evaluate the 5 LATERAL subqueries for live or invalidated tasks.
//
// Consistency guarantees:
//   - Non-terminal tasks are never cached.
//   - Tasks removed from the live task list (deleted or archived) are pruned automatically.
//   - Any newer in-memory heartbeat (liveLastActivity > cached.LastActivity) bypasses the cache.
//   - Any status/completedAt change (e.g. resume/revive) misses the cache automatically.
//   - InvalidateAll increments gen so an in-flight DB fetch started before a mutation
//     never populates the cache with pre-mutation metrics (prevents TOCTOU poisoning).
type taskListMetricsCache struct {
	mu      sync.RWMutex
	gen     uint64
	entries map[int64]cachedTaskListMetrics
}

// InvalidateAll drops all cached terminal task metrics and bumps the generation counter.
func (c *taskListMetricsCache) InvalidateAll() {
	c.mu.Lock()
	c.gen++
	clear(c.entries)
	c.mu.Unlock()
}

// Invalidate drops one task's cached metrics and bumps the generation counter.
func (c *taskListMetricsCache) Invalidate(expID int64) {
	c.mu.Lock()
	c.gen++
	delete(c.entries, expID)
	c.mu.Unlock()
}

// Resolve returns TaskListMetrics for all tasks in list, serving terminal tasks from cache
// when fresh and querying only the remaining exploration IDs via fetch.
func (c *taskListMetricsCache) Resolve(
	list []*Task,
	statusOf func(*Task) string,
	liveLastActivity func(string) int64,
	fetch func(explorationIDs []int64) (map[int64]db.TaskListMetrics, error),
) (map[int64]db.TaskListMetrics, error) {
	out := make(map[int64]db.TaskListMetrics, len(list))
	if len(list) == 0 {
		c.mu.Lock()
		if len(c.entries) > 0 {
			clear(c.entries)
		}
		c.mu.Unlock()
		return out, nil
	}

	type taskMeta struct {
		expID       int64
		status      string
		completedAt int64
		terminal    bool
	}
	metas := make([]taskMeta, len(list))
	present := make(map[int64]struct{}, len(list))
	var needIDs []int64
	seenNeed := map[int64]struct{}{}

	c.mu.RLock()
	snapGen := c.gen
	cachedCount := len(c.entries)
	for i, t := range list {
		lc := t.lifecycleSnapshot()
		st := statusOf(t)
		term := isTerminalStatus(st)
		metas[i] = taskMeta{expID: t.ExpID, status: st, completedAt: lc.CompletedAt, terminal: term}
		present[t.ExpID] = struct{}{}

		if term {
			if ent, ok := c.entries[t.ExpID]; ok &&
				ent.status == st &&
				ent.completedAt == lc.CompletedAt &&
				ent.metrics.RunningIntents == 0 &&
				(liveLastActivity == nil || liveLastActivity(t.ID) <= ent.metrics.LastActivity) {
				out[t.ExpID] = ent.metrics
				continue
			}
		}
		if _, dup := seenNeed[t.ExpID]; !dup {
			seenNeed[t.ExpID] = struct{}{}
			needIDs = append(needIDs, t.ExpID)
		}
	}
	c.mu.RUnlock()

	var fetched map[int64]db.TaskListMetrics
	if len(needIDs) > 0 {
		var err error
		fetched, err = fetch(needIDs)
		if err != nil {
			return out, err
		}
		for expID, m := range fetched {
			out[expID] = m
		}
	}

	needsPrune := cachedCount > len(present)
	if !needsPrune && len(needIDs) == 0 {
		return out, nil
	}

	c.mu.Lock()
	// Always prune cached entries for tasks no longer present (deleted/archived).
	for expID := range c.entries {
		if _, ok := present[expID]; !ok {
			delete(c.entries, expID)
		}
	}
	// Populate cache only if no invalidation occurred while fetch was in flight.
	if c.gen == snapGen && len(fetched) > 0 {
		if c.entries == nil {
			c.entries = make(map[int64]cachedTaskListMetrics, len(list))
		}
		for _, meta := range metas {
			if !meta.terminal {
				delete(c.entries, meta.expID)
				continue
			}
			m, ok := fetched[meta.expID]
			if ok && m.RunningIntents == 0 {
				c.entries[meta.expID] = cachedTaskListMetrics{
					status:      meta.status,
					completedAt: meta.completedAt,
					metrics:     m,
				}
			}
		}
	}
	c.mu.Unlock()
	return out, nil
}
