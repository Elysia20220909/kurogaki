package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
)

type covFakeState struct {
	mu           sync.Mutex
	queries      int
	subdomains   int
	realRoots    map[string]struct{ id, companyID int64 }
	companyNames map[int64]string
}

type covFakeDriver struct {
	mu     sync.Mutex
	states map[string]*covFakeState
}

var (
	covDriverOnce sync.Once
	covDriverInst = &covFakeDriver{states: map[string]*covFakeState{}}
)

func (d *covFakeDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[name]
	d.mu.Unlock()
	return &covFakeConn{st: st}, nil
}

type covFakeConn struct{ st *covFakeState }

func (c *covFakeConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *covFakeConn) Close() error                        { return nil }
func (c *covFakeConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *covFakeConn) CheckNamedValue(*driver.NamedValue) error {
	return nil
}

func (c *covFakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	c.st.queries++
	c.st.mu.Unlock()

	switch {
	case strings.Contains(query, "FROM assets a"):
		rows := make([][]driver.Value, 0, c.st.subdomains)
		for i := 1; i <= c.st.subdomains; i++ {
			root := fmt.Sprintf("r%d.example", i)
			sub := fmt.Sprintf("app.%s", root)
			rows = append(rows, []driver.Value{
				int64(1000 + i), "subdomain", int64(0), sub, root, "", "", int64(0), "", "", "", int64(0), false,
			})
		}
		return &covFakeRows{cols: make([]string, 13), rows: rows}, nil

	case strings.Contains(query, "type='root_domain' AND domain = ANY"):
		domains, ok := args[0].Value.([]string)
		if !ok {
			return nil, fmt.Errorf("expected []string arg, got %T", args[0].Value)
		}
		var rows [][]driver.Value
		for _, dom := range domains {
			if hit, exists := c.st.realRoots[dom]; exists {
				rows = append(rows, []driver.Value{dom, hit.id, hit.companyID})
			}
		}
		return &covFakeRows{cols: []string{"domain", "id", "company_id"}, rows: rows}, nil

	case strings.Contains(query, "FROM companies WHERE id = ANY"):
		ids, ok := args[0].Value.([]int64)
		if !ok {
			return nil, fmt.Errorf("expected []int64 arg, got %T", args[0].Value)
		}
		var rows [][]driver.Value
		for _, id := range ids {
			if name, exists := c.st.companyNames[id]; exists {
				rows = append(rows, []driver.Value{id, name})
			}
		}
		return &covFakeRows{cols: []string{"id", "name"}, rows: rows}, nil
	default:
		return nil, fmt.Errorf("unexpected query: %s", query)
	}
}

type covFakeRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *covFakeRows) Columns() []string { return r.cols }
func (r *covFakeRows) Close() error      { return nil }
func (r *covFakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

// TestBuildCoverageGraphQueryCountIsConstant verifies that BuildCoverageGraph issues
// O(1) SQL queries (3 total) regardless of how many missing root_domains and companies
// are referenced, and builds real + synthetic connector nodes and edges identically.
func TestBuildCoverageGraphQueryCountIsConstant(t *testing.T) {
	covDriverOnce.Do(func() { sql.Register("covfake", covDriverInst) })

	for _, n := range []int{1, 10, 50} {
		t.Run(fmt.Sprintf("missing_%d", n), func(t *testing.T) {
			st := &covFakeState{
				subdomains:   n,
				realRoots:    map[string]struct{ id, companyID int64 }{},
				companyNames: map[int64]string{},
			}
			// Half of missing root domains exist as real assets with companies; half are synthetic.
			for i := 1; i <= n; i++ {
				if i%2 == 1 {
					cid := int64(500 + i)
					st.realRoots[fmt.Sprintf("r%d.example", i)] = struct{ id, companyID int64 }{
						id: int64(2000 + i), companyID: cid,
					}
					st.companyNames[cid] = fmt.Sprintf("Corp %d", i)
				}
			}
			dsn := fmt.Sprintf("cov-%d", n)
			covDriverInst.mu.Lock()
			covDriverInst.states[dsn] = st
			covDriverInst.mu.Unlock()
			t.Cleanup(func() {
				covDriverInst.mu.Lock()
				delete(covDriverInst.states, dsn)
				covDriverInst.mu.Unlock()
			})

			sqldb, err := sql.Open("covfake", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer sqldb.Close()

			store := &AssetStore{db: &DB{DB: sqldb}}
			g, err := store.BuildCoverageGraph(42, 0)
			if err != nil {
				t.Fatalf("BuildCoverageGraph: %v", err)
			}
			if st.queries != 3 {
				t.Fatalf("n=%d: issued %d SQL queries, want constant 3 (1 main + 1 batched roots + 1 batched companies)", n, st.queries)
			}

			realCount := (n + 1) / 2
			wantNodes := n + n + realCount // subdomains + root_domains + companies
			if len(g.Nodes) != wantNodes {
				t.Fatalf("n=%d: nodes = %d, want %d", n, len(g.Nodes), wantNodes)
			}
			wantEdges := n + realCount // sub->root + realRoot->company
			if len(g.Edges) != wantEdges {
				t.Fatalf("n=%d: edges = %d, want %d", n, len(g.Edges), wantEdges)
			}

			// Verify synthetic placeholder key and real asset key both linked properly.
			nodeByKey := map[string]CoverageGraphNode{}
			for _, nd := range g.Nodes {
				nodeByKey[nd.Key] = nd
			}
			if nd, ok := nodeByKey[assetKey(2001)]; !ok || nd.Domain != "r1.example" || nd.InScope {
				t.Fatalf("missing real connector root node for r1.example: %+v", nd)
			}
			if n >= 2 {
				if nd, ok := nodeByKey["r:r2.example"]; !ok || nd.Domain != "r2.example" || nd.InScope {
					t.Fatalf("missing synthetic connector root node for r2.example: %+v", nd)
				}
			}
		})
	}
}

// TestBuildCoverageGraphBatchedMatchesReferencePG runs against PostgreSQL in CI to
// confirm the ANY($1::text[]) / ANY($1::bigint[]) batched queries execute cleanly and
// produce the exact same nodes and edges as per-row lookups.
func TestBuildCoverageGraphBatchedMatchesReferencePG(t *testing.T) {
	d, as, cs := testSetup(t)
	defer d.Close()
	cid, _, err := cs.UpsertCompany("CovBatchCorp", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, cid) })

	task, err := d.CreateTask("covbatch", "covbatch goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := task.ID
	root1 := fmt.Sprintf("covbatch1-%d.invalid", taskID)
	root2 := fmt.Sprintf("covbatch2-%d.invalid", taskID)
	sub1 := "a." + root1
	sub2 := "b." + root2
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain = ANY($1::text[])`, []string{root1, sub1, sub2})
		_ = d.DeleteTask(taskID)
	})

	// Insert one real root_domain (NOT directly in task scope, linked to company)
	// and two in-scope subdomains: one under that real root, one under a missing synthetic root.
	var realRootID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,company_id) VALUES ('root_domain',$1,$1,$2) RETURNING id`, root1, cid).Scan(&realRootID); err != nil {
		t.Fatal(err)
	}
	var sub1ID, sub2ID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES ('subdomain',$1,$2,ARRAY[$3]::bigint[]) RETURNING id`, sub1, root1, taskID).Scan(&sub1ID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES ('subdomain',$1,$2,ARRAY[$3]::bigint[]) RETURNING id`, sub2, root2, taskID).Scan(&sub2ID); err != nil {
		t.Fatal(err)
	}
	for _, dom := range []string{sub1, sub2} {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES ($1,'subdomain',$2,'auto')`, taskID, dom); err != nil {
			t.Fatal(err)
		}
	}

	g, err := as.BuildCoverageGraph(taskID, 0)
	if err != nil {
		t.Fatalf("BuildCoverageGraph: %v", err)
	}
	var keys []string
	for _, nd := range g.Nodes {
		keys = append(keys, nd.Key)
	}
	sort.Strings(keys)
	wantKeys := []string{assetKey(realRootID), assetKey(sub1ID), assetKey(sub2ID), companyKey(cid), "r:" + root2}
	sort.Strings(wantKeys)
	if strings.Join(keys, ",") != strings.Join(wantKeys, ",") {
		t.Fatalf("node keys = %v, want %v", keys, wantKeys)
	}
	wantEdges := map[string]bool{
		assetKey(sub1ID) + "->" + assetKey(realRootID): true,
		assetKey(realRootID) + "->" + companyKey(cid):  true,
		assetKey(sub2ID) + "->" + "r:" + root2:         true,
	}
	if len(g.Edges) != len(wantEdges) {
		t.Fatalf("edges = %+v, want %d", g.Edges, len(wantEdges))
	}
	for _, e := range g.Edges {
		if !wantEdges[e.Src+"->"+e.Dst] {
			t.Fatalf("unexpected edge %+v", e)
		}
	}
}
