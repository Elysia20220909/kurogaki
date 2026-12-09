package server

import (
	"math/rand"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"testing/quick"
)

// listOracle は、並べる前に鍵を取り出す形にする前の Manager.List をそのまま写したもの。
// 比較のたびに lifecycleSnapshot を呼ぶので遅いが、並び順の基準として差分の試験に使う。
func listOracle(m *Manager) []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// listOracleLess は、旧実装の比較の規則（置顶が先、置顶どうしは PinnedAt の降順、
// それ以外は数値の ID の降順）を、二つのタスクについて返す。
func listOracleLess(a, b *Task) bool {
	ap, bp := a.lifecycleSnapshot().PinnedAt, b.lifecycleSnapshot().PinnedAt
	if (ap > 0) != (bp > 0) {
		return ap > 0
	}
	if ap != bp {
		return ap > bp
	}
	ai, _ := strconv.ParseInt(a.ID, 10, 64)
	bi, _ := strconv.ParseInt(b.ID, 10, 64)
	return ai > bi
}

// listTaskSeed は testing/quick が作る一件分の入力。ID と PinnedAt の範囲を狭くして、
// 置顶時刻の重なり、0 と負の値、ID の大小の入れ替わりが頻繁に起きるようにする。
type listTaskSeed struct {
	ID       int64
	PinnedAt int64
}

type listTaskSeeds []listTaskSeed

func (listTaskSeeds) Generate(r *rand.Rand, size int) reflect.Value {
	n := r.Intn(size*8 + 1)
	seeds := make(listTaskSeeds, n)
	for i := range seeds {
		seeds[i].ID = r.Int63n(4096) - 64
		switch r.Intn(4) {
		case 0, 1:
			seeds[i].PinnedAt = 0
		case 2:
			seeds[i].PinnedAt = r.Int63n(8) - 2
		default:
			seeds[i].PinnedAt = r.Int63()
		}
	}
	return reflect.ValueOf(seeds)
}

// newListManager は seeds からタスクを並べた Manager を作る。ID は map の鍵なので、
// 同じ ID は後のものが残る（実際の Manager でも ID は一意）。
func newListManager(ids []string, pinned []int64) *Manager {
	m := &Manager{tasks: make(map[string]*Task, len(ids))}
	for i, id := range ids {
		m.tasks[id] = &Task{ID: id, PinnedAt: pinned[i]}
	}
	return m
}

func sameTaskOrder(a, b []*Task) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// 数値の ID が一意なら並び順は全順序で決まるので、新旧の出力は要素ごとに一致する。
func TestManagerListMatchesOracle(t *testing.T) {
	check := func(seeds listTaskSeeds) bool {
		ids := make([]string, len(seeds))
		pinned := make([]int64, len(seeds))
		for i, s := range seeds {
			ids[i] = strconv.FormatInt(s.ID, 10)
			pinned[i] = s.PinnedAt
		}
		m := newListManager(ids, pinned)
		return sameTaskOrder(m.List(), listOracle(m))
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatal(err)
	}
}

// 数値として読めない ID（ParseInt が 0 を返す）が混じると、旧実装でも同順位の並びは
// 決まらない。そのため出力の一致ではなく、同じタスクを過不足なく含み、隣り合う二件が
// 旧実装の比較の規則に反しないことを確かめる。
func TestManagerListOrderedWithArbitraryIDs(t *testing.T) {
	check := func(rawIDs []string, rawPinned []int64) bool {
		ids := make([]string, 0, len(rawIDs))
		pinned := make([]int64, 0, len(rawIDs))
		seen := map[string]bool{}
		for i, id := range rawIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
			p := int64(0)
			if len(rawPinned) > 0 {
				p = rawPinned[i%len(rawPinned)] % 5
			}
			pinned = append(pinned, p)
		}
		m := newListManager(ids, pinned)
		got := m.List()
		if len(got) != len(m.tasks) {
			return false
		}
		listed := map[*Task]bool{}
		for _, task := range got {
			if m.tasks[task.ID] != task || listed[task] {
				return false
			}
			listed[task] = true
		}
		for i := 1; i < len(got); i++ {
			if listOracleLess(got[i], got[i-1]) {
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatal(err)
	}
}

func TestManagerListEmpty(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{}}
	if got := m.List(); got == nil || len(got) != 0 {
		t.Fatalf("空の Manager の List は空のスライスを返すはず: %#v", got)
	}
}

// List は並べる前に各タスクの鍵を一度だけ取り出し、比較の中では状態の複製も ID の
// 解析もしない。比較のたびに lifecycleSnapshot を呼ぶ形に戻ると、割り当ての回数が
// 件数とともに（比較の回数に比例して）増えるので、ここで落ちる。
func TestManagerListAllocsDoNotGrowWithTasks(t *testing.T) {
	const maxAllocs = 8
	small := benchListManager(16)
	large := benchListManager(2000)
	smallAllocs := testing.AllocsPerRun(20, func() { _ = small.List() })
	largeAllocs := testing.AllocsPerRun(20, func() { _ = large.List() })
	if largeAllocs > maxAllocs || largeAllocs > smallAllocs {
		t.Fatalf("List の割り当てが件数とともに増えている: 16 件で %.0f 回、2000 件で %.0f 回（上限 %d 回）",
			smallAllocs, largeAllocs, maxAllocs)
	}
}

// benchListManager は件数だけを変えた固定のシナリオ。50 件に 1 件を置顶にする。
func benchListManager(n int) *Manager {
	ids := make([]string, n)
	pinned := make([]int64, n)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
		if (i+1)%50 == 0 {
			pinned[i] = int64(i + 1)
		}
	}
	m := newListManager(ids, pinned)
	for _, t := range m.tasks {
		t.SourceTaskIDs = []int64{1, 2}
		t.CompanyIDs = []int64{3}
	}
	return m
}

func BenchmarkManagerList(b *testing.B) {
	for _, n := range []int{50, 500, 5000} {
		m := benchListManager(n)
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = m.List()
			}
		})
	}
}
