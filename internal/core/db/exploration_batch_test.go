package db

import (
	"os"
	"reflect"
	"sort"
	"testing"
)

func explorationBatchDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("LIMINWALL_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// The findings and graph handlers read many explorations at once through the batch readers.
// Each batch reader must return, per exploration, exactly what the per-exploration reader it
// replaced returns: the same rows in the same order under the same limit, with NULL text
// columns read as "". Edges have no natural order, so the batch edge reader returns them in
// primary-key order and cuts its limit from that order.
func TestExplorationBatchReadersMatchPerExplorationReaders(t *testing.T) {
	d := explorationBatchDB(t)

	newExploration := func(name string) *ExplorationStore {
		t.Helper()
		id, err := d.CreateExploration(name, "batch reader parity")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, id) })
		return d.Exploration(id)
	}
	addNode := func(s *ExplorationStore, kind, state, origin string) int64 {
		t.Helper()
		id, err := s.AddNode(kind, map[string]any{"summary": kind + " " + state}, 1, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	link := func(s *ExplorationStore, from int64, rel string, to int64) {
		t.Helper()
		if err := s.Link(from, rel, to); err != nil {
			t.Fatal(err)
		}
	}

	a := newExploration("batch a")
	b := newExploration("batch b")
	empty := newExploration("batch empty")
	ids := []int64{a.ID(), b.ID(), empty.ID()}

	aIntent := addNode(a, KindIntent, "blocked", "planner")
	aFact := addNode(a, KindFact, "confirmed", "worker")
	aFinding1 := addNode(a, KindFinding, "confirmed", "worker")
	aFinding2 := addNode(a, KindFinding, "dismissed", "worker")
	aFinding3 := addNode(a, KindFinding, "confirmed", "worker")
	bFinding := addNode(b, KindFinding, "confirmed", "worker")
	bIntent := addNode(b, KindIntent, "deleted", "planner")
	exec(`UPDATE exploration_nodes SET blocked_reason='needs auth' WHERE id=$1`, aIntent)
	exec(`UPDATE exploration_nodes SET origin=NULL WHERE id=$1`, aFinding2)
	exec(`UPDATE exploration_nodes SET owner='worker-7' WHERE id=$1`, aFinding3)
	exec(`UPDATE exploration_nodes SET delete_reason='duplicate' WHERE id=$1`, bIntent)

	// Inserted out of primary-key order on purpose.
	link(a, aFinding1, RelDerivedFrom, aFact)
	link(a, aIntent, RelYields, aFact)
	link(a, aFact, RelYields, aFinding3)
	link(a, aIntent, RelSpawns, aFinding1)
	link(b, bIntent, RelYields, bFinding)

	t.Run("findings", func(t *testing.T) {
		const limit = 2
		got, err := d.ListByKindForExplorations(ids, KindFinding, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []*ExplorationStore{a, b, empty} {
			want, err := s.ListByKind(KindFinding, limit)
			if err != nil {
				t.Fatal(err)
			}
			assertSameNodes(t, s.ID(), got[s.ID()], want)
		}
		assertNodeIDs(t, got[a.ID()], aFinding3, aFinding2)
		assertNodeIDs(t, got[b.ID()], bFinding)
		assertNodeIDs(t, got[empty.ID()])
		if n := got[a.ID()][1]; n.Origin != "" {
			t.Errorf("NULL origin read as %q, want empty", n.Origin)
		}
		if n := got[a.ID()][0]; n.Owner != "worker-7" || n.Origin != "worker" {
			t.Errorf("owner, origin = %q, %q; want worker-7, worker", n.Owner, n.Origin)
		}
	})

	t.Run("graph nodes", func(t *testing.T) {
		const limit = 3
		got, err := d.NodesForExplorations(ids, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []*ExplorationStore{a, b, empty} {
			want, err := s.Nodes(limit)
			if err != nil {
				t.Fatal(err)
			}
			assertSameNodes(t, s.ID(), got[s.ID()], want)
		}
		assertNodeIDs(t, got[a.ID()], aIntent, aFact, aFinding1)
		assertNodeIDs(t, got[b.ID()], bFinding, bIntent)
		assertNodeIDs(t, got[empty.ID()])
		if n := got[a.ID()][0]; n.BlockedReason != "needs auth" {
			t.Errorf("blocked reason = %q, want needs auth", n.BlockedReason)
		}
		if n := got[b.ID()][1]; n.DeleteReason != "duplicate" {
			t.Errorf("delete reason = %q, want duplicate", n.DeleteReason)
		}
	})

	t.Run("graph edges", func(t *testing.T) {
		wantA := []Edge{
			{aIntent, RelSpawns, aFinding1},
			{aIntent, RelYields, aFact},
			{aFact, RelYields, aFinding3},
			{aFinding1, RelDerivedFrom, aFact},
		}
		wantB := []Edge{{bIntent, RelYields, bFinding}}

		all, err := a.Edges(0)
		if err != nil {
			t.Fatal(err)
		}
		sort.Slice(all, func(i, j int) bool {
			x, y := all[i], all[j]
			if x.From != y.From {
				return x.From < y.From
			}
			if x.Rel != y.Rel {
				return x.Rel < y.Rel
			}
			return x.To < y.To
		})
		if !reflect.DeepEqual(all, wantA) {
			t.Fatalf("per-exploration edges = %v, want %v", all, wantA)
		}

		got, err := d.EdgesForExplorations(ids, 0)
		if err != nil {
			t.Fatal(err)
		}
		assertEdges(t, "default limit", got[a.ID()], wantA)
		assertEdges(t, "default limit", got[b.ID()], wantB)
		assertEdges(t, "default limit", got[empty.ID()], nil)

		got, err = d.EdgesForExplorations(ids, 2)
		if err != nil {
			t.Fatal(err)
		}
		assertEdges(t, "limit 2", got[a.ID()], wantA[:2])
		assertEdges(t, "limit 2", got[b.ID()], wantB)
	})
}

func assertSameNodes(t *testing.T, expID int64, got, want []*Node) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("exploration %d: batch read %d nodes, per-exploration read %d", expID, len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(*got[i], *want[i]) {
			t.Errorf("exploration %d, node %d:\n batch %+v\n  want %+v", expID, i, *got[i], *want[i])
		}
	}
}

func assertNodeIDs(t *testing.T, got []*Node, want ...int64) {
	t.Helper()
	ids := make([]int64, 0, len(got))
	for _, n := range got {
		ids = append(ids, n.ID)
	}
	if len(ids) != len(want) || (len(want) > 0 && !reflect.DeepEqual(ids, want)) {
		t.Errorf("node ids = %v, want %v", ids, want)
	}
}

func assertEdges(t *testing.T, what string, got, want []Edge) {
	t.Helper()
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
		t.Errorf("%s: edges = %v, want %v", what, got, want)
	}
}
