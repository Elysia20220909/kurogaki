package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type metricsFakeState struct {
	mu      sync.Mutex
	queries []string
	rows    map[int64]TaskListMetrics
}

var (
	metricsFakeRegOnce sync.Once
	metricsFakeMu      sync.Mutex
	metricsFakeStates  = map[string]*metricsFakeState{}
)

type metricsFakeDriver struct{}

func (metricsFakeDriver) Open(name string) (driver.Conn, error) {
	metricsFakeMu.Lock()
	st := metricsFakeStates[name]
	metricsFakeMu.Unlock()
	return &metricsFakeConn{st: st}, nil
}

type metricsFakeConn struct{ st *metricsFakeState }

func (c *metricsFakeConn) Prepare(string) (driver.Stmt, error)      { return nil, driver.ErrSkip }
func (c *metricsFakeConn) Close() error                             { return nil }
func (c *metricsFakeConn) Begin() (driver.Tx, error)                { return nil, driver.ErrSkip }
func (c *metricsFakeConn) CheckNamedValue(*driver.NamedValue) error { return nil }

func (c *metricsFakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	c.st.queries = append(c.st.queries, query)
	var out [][]driver.Value
	for expID, m := range c.st.rows {
		out = append(out, []driver.Value{
			expID,
			int64(m.Tokens.InputTokens), int64(m.Tokens.OutputTokens), int64(m.Tokens.CacheReadTokens), int64(m.Tokens.CacheWriteTokens),
			m.LastActivity,
			int64(m.Goals.Total), int64(m.Goals.Met),
			int64(m.RunningIntents),
			int64(m.Findings.Critical), int64(m.Findings.High), int64(m.Findings.Medium), int64(m.Findings.Low),
		})
	}
	c.st.mu.Unlock()
	return &metricsFakeRows{data: out}, nil
}

type metricsFakeRows struct {
	data [][]driver.Value
	idx  int
}

func (r *metricsFakeRows) Columns() []string {
	return []string{"exp", "in", "out", "cr", "cw", "last", "gt", "gm", "ri", "fc", "fh", "fm", "fl"}
}
func (r *metricsFakeRows) Close() error { return nil }
func (r *metricsFakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func openMetricsFakeDB(t *testing.T, st *metricsFakeState) *DB {
	t.Helper()
	metricsFakeRegOnce.Do(func() { sql.Register("metrics_fake_driver", metricsFakeDriver{}) })
	name := t.Name()
	metricsFakeMu.Lock()
	metricsFakeStates[name] = st
	metricsFakeMu.Unlock()
	t.Cleanup(func() {
		metricsFakeMu.Lock()
		delete(metricsFakeStates, name)
		metricsFakeMu.Unlock()
	})
	raw, err := sql.Open("metrics_fake_driver", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return &DB{DB: raw}
}

func TestTaskListMetricsByExplorationIDsSkipsQueryWhenEmpty(t *testing.T) {
	st := &metricsFakeState{}
	d := openMetricsFakeDB(t, st)
	got, err := d.TaskListMetricsByExplorationIDs(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty map, got %+v", got)
	}
	if len(st.queries) != 0 {
		t.Fatalf("expected 0 SQL queries for empty explorationIDs, got %d", len(st.queries))
	}
}

func TestTaskListMetricsByExplorationIDsFiltersByIDs(t *testing.T) {
	want := TaskListMetrics{
		Tokens:         TokenUsage{InputTokens: 100, OutputTokens: 50, CacheReadTokens: 25, CacheWriteTokens: 10},
		LastActivity:   1700000123,
		Goals:          GoalCounts{Total: 4, Met: 3},
		RunningIntents: 2,
		Findings:       FindingSeverityCounts{Critical: 1, High: 2, Medium: 3, Low: 4},
	}
	st := &metricsFakeState{rows: map[int64]TaskListMetrics{77: want}}
	d := openMetricsFakeDB(t, st)
	got, err := d.TaskListMetricsByExplorationIDs([]int64{77})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.queries) != 1 {
		t.Fatalf("expected 1 SQL query, got %d", len(st.queries))
	}
	if !strings.Contains(st.queries[0], "ANY($1::bigint[])") {
		t.Fatalf("expected ANY($1::bigint[]) filter in query, got %s", st.queries[0])
	}
	if got[77] != want {
		t.Fatalf("scanned metrics mismatch:\n got: %+v\nwant: %+v", got[77], want)
	}
}

func TestTaskListMetricsByExplorationIDsMatchesAllPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	t1, err := d.CreateTask("metrics-subset-1", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(t1.ID) }()
	t2, err := d.CreateTask("metrics-subset-2", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(t2.ID) }()

	now := time.Now().Truncate(time.Second)
	for i, tk := range []*Task{t1, t2} {
		if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens, created_at) VALUES ($1,'result',$2,$3,$4)`,
			tk.ExplorationID, (i+1)*100, (i+1)*20, now); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES ($1,'goal','{}','met')`,
			tk.ExplorationID); err != nil {
			t.Fatal(err)
		}
	}

	all, err := d.TaskListMetricsAll()
	if err != nil {
		t.Fatal(err)
	}
	sub, err := d.TaskListMetricsByExplorationIDs([]int64{t2.ExplorationID})
	if err != nil {
		t.Fatal(err)
	}
	if len(sub) != 1 || sub[t2.ExplorationID] != all[t2.ExplorationID] {
		t.Fatalf("subset mismatch: sub=%+v all[t2]=%+v", sub, all[t2.ExplorationID])
	}
}

// TestBenchmarkTaskListMetricsScalePG measures TaskListMetricsAll vs
// TaskListMetricsByExplorationIDs on CI PostgreSQL with 40 terminal tasks
// (each with 100 result rows) plus 1 active task.
func TestBenchmarkTaskListMetricsScalePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	const nTasks = 41
	const resultsPerTask = 100
	created := make([]*Task, 0, nTasks)
	defer func() {
		for _, tk := range created {
			_ = d.DeleteTask(tk.ID)
		}
	}()
	for i := 0; i < nTasks; i++ {
		tk, err := d.CreateTask(fmt.Sprintf("metrics-bench-%d", i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, tk)
		if _, err := d.Exec(`
			INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
			SELECT $1, 'result', 100, 40, 20, 5, NOW() - (g || ' seconds')::interval
			FROM generate_series(1, $2) AS g`, tk.ExplorationID, resultsPerTask); err != nil {
			t.Fatal(err)
		}
	}
	liveExpID := created[len(created)-1].ExplorationID

	// Warmup
	if _, err := d.TaskListMetricsAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.TaskListMetricsByExplorationIDs([]int64{liveExpID}); err != nil {
		t.Fatal(err)
	}

	const runs = 5
	var allDurs, subDurs []time.Duration
	for i := 0; i < runs; i++ {
		t0 := time.Now()
		all, err := d.TaskListMetricsAll()
		allDurs = append(allDurs, time.Since(t0))
		if err != nil {
			t.Fatal(err)
		}
		t1 := time.Now()
		sub, err := d.TaskListMetricsByExplorationIDs([]int64{liveExpID})
		subDurs = append(subDurs, time.Since(t1))
		if err != nil {
			t.Fatal(err)
		}
		if sub[liveExpID] != all[liveExpID] {
			t.Fatalf("live metrics mismatch: sub=%+v all=%+v", sub[liveExpID], all[liveExpID])
		}
	}
	t.Logf("PG scale (%d tasks x %d result rows): TaskListMetricsAll=%v TaskListMetricsByExplorationIDs(1)=%v",
		nTasks, resultsPerTask, allDurs, subDurs)
}
