package db

// The one-time seeds of the built-in intercept rules, run against a small model of
// the database instead of PostgreSQL, so that a start can be stopped after any one
// of its writes.
//
// The model keeps only what the seeds touch, with the schema's meaning:
//   - settings(key PRIMARY KEY, value)
//   - intercept_rules / asset_intercept_rules: an id and no other unique key
//     (db/schema.sql), so "ON CONFLICT DO NOTHING" never skips a row.
//
// A write outside a transaction is kept at once. A transaction's writes are kept
// only when it commits. A stopped start (a lost connection, a killed process) is a
// write that fails: what was kept before it stays, an open transaction is dropped.

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
)

type seedState struct {
	settings map[string]string
	rules    map[string][]string // table -> one entry per row
}

func (s seedState) clone() seedState {
	c := seedState{settings: maps.Clone(s.settings), rules: map[string][]string{}}
	for table, rows := range s.rules {
		c.rules[table] = slices.Clone(rows)
	}
	return c
}

type seedModel struct {
	mu     sync.Mutex
	kept   seedState
	writes int // writes so far
	failAt int // the write that fails (0-based); <0: none
}

var seedModels sync.Map // DSN -> *seedModel

type seedDriver struct{}

func (seedDriver) Open(name string) (driver.Conn, error) {
	m, _ := seedModels.Load(name)
	return &seedConn{m: m.(*seedModel)}, nil
}

type seedConn struct {
	m  *seedModel
	tx *seedState // the open transaction's view; nil outside one
}

func (c *seedConn) Prepare(q string) (driver.Stmt, error) { return &seedStmt{c: c, q: q}, nil }
func (c *seedConn) Close() error                          { return nil }

func (c *seedConn) Begin() (driver.Tx, error) {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	view := c.m.kept.clone()
	c.tx = &view
	return seedTx{c}, nil
}

type seedTx struct{ c *seedConn }

func (t seedTx) Commit() error {
	t.c.m.mu.Lock()
	defer t.c.m.mu.Unlock()
	if t.c.tx == nil {
		return errors.New("model: no transaction")
	}
	t.c.m.kept, t.c.tx = *t.c.tx, nil
	return nil
}

func (t seedTx) Rollback() error {
	t.c.tx = nil
	return nil
}

type seedStmt struct {
	c *seedConn
	q string
}

func (s *seedStmt) Close() error  { return nil }
func (s *seedStmt) NumInput() int { return -1 }

// state is what a statement sees: the open transaction's view, or what is kept.
func (s *seedStmt) state() *seedState {
	if s.c.tx != nil {
		return s.c.tx
	}
	return &s.c.m.kept
}

func (s *seedStmt) Exec(args []driver.Value) (driver.Result, error) {
	m := s.c.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writes == m.failAt {
		s.c.tx = nil // the connection is gone, and its transaction with it
		return nil, errors.New("model: the start stopped here")
	}
	m.writes++
	st := s.state()
	switch {
	case strings.Contains(s.q, "INSERT INTO settings"):
		st.settings[args[0].(string)] = args[1].(string)
	case strings.Contains(s.q, "INSERT INTO intercept_rules"), strings.Contains(s.q, "INSERT INTO asset_intercept_rules"):
		table, row := "intercept_rules", fmt.Sprint(args[0])
		if strings.Contains(s.q, "asset_intercept_rules") {
			table, row = "asset_intercept_rules", fmt.Sprint(args[0], "|", args[1])
		}
		if strings.Contains(s.q, "WHERE NOT EXISTS") && slices.Contains(st.rules[table], row) {
			return driver.RowsAffected(0), nil
		}
		st.rules[table] = append(st.rules[table], row)
	default:
		return nil, fmt.Errorf("model: unexpected statement %q", s.q)
	}
	return driver.RowsAffected(1), nil
}

func (s *seedStmt) Query(args []driver.Value) (driver.Rows, error) {
	m := s.c.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !strings.Contains(s.q, "SELECT value FROM settings") {
		return nil, fmt.Errorf("model: unexpected query %q", s.q)
	}
	v, ok := s.state().settings[args[0].(string)]
	return &seedRows{has: ok, v: v}, nil
}

type seedRows struct {
	has, done bool
	v         string
}

func (r *seedRows) Columns() []string { return []string{"value"} }
func (r *seedRows) Close() error      { return nil }
func (r *seedRows) Next(dest []driver.Value) error {
	if !r.has || r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.v
	return nil
}

var registerSeedDriver sync.Once

func seedModelDB(t *testing.T, m *seedModel) *DB {
	t.Helper()
	registerSeedDriver.Do(func() { sql.Register("liminwall-seed-model", seedDriver{}) })
	seedModels.Store(t.Name(), m)
	t.Cleanup(func() { seedModels.Delete(t.Name()) })
	sqlDB, err := sql.Open("liminwall-seed-model", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	// One connection that is never reused after a failure keeps the model simple.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(0)
	t.Cleanup(func() { sqlDB.Close() })
	return &DB{DB: sqlDB}
}

func newSeedModel(failAt int) *seedModel {
	return &seedModel{kept: seedState{settings: map[string]string{}, rules: map[string][]string{}}, failAt: failAt}
}

var oneTimeSeeds = []struct {
	name string
	run  func(*DB) error
}{
	{"v1", (*DB).seedDefaultInterceptRules},
	{"v2", (*DB).seedDefaultInterceptRulesV2},
	{"v3", (*DB).seedDefaultInterceptRulesV3},
	{"asset", (*DB).seedDefaultAssetInterceptRules},
}

// A first start that stops after any number of a seed's writes, then a start that
// completes it, leaves every built-in rule exactly once.
func TestOneTimeSeedsStoppedMidwayDoNotDuplicateRules(t *testing.T) {
	for _, seed := range oneTimeSeeds {
		// An uninterrupted run, to know how many writes the seed makes and what it leaves.
		whole := newSeedModel(-1)
		if err := seed.run(seedModelDB(t, whole)); err != nil {
			t.Fatalf("%s: uninterrupted seed: %v", seed.name, err)
		}
		for stopAt := 0; stopAt < whole.writes; stopAt++ {
			t.Run(fmt.Sprintf("%s/stop_at_write_%d", seed.name, stopAt), func(t *testing.T) {
				m := newSeedModel(stopAt)
				if err := seed.run(seedModelDB(t, m)); err == nil {
					t.Fatal("the stopped start reported no error")
				}
				m.failAt = -1
				if err := seed.run(seedModelDB(t, m)); err != nil {
					t.Fatalf("the next start: %v", err)
				}
				for table, rows := range m.kept.rules {
					if want := whole.kept.rules[table]; !slices.Equal(rows, want) {
						t.Errorf("%s after a stop at write %d:\n got %q\nwant %q", table, stopAt, rows, want)
					}
				}
				if !maps.Equal(m.kept.settings, whole.kept.settings) {
					t.Errorf("settings = %v, want %v", m.kept.settings, whole.kept.settings)
				}
			})
		}
	}
}

// A seed that already ran changes nothing: rows the person deleted stay deleted, and
// duplicates an earlier version left behind are neither added to nor removed.
func TestOneTimeSeedsThatRanLeaveTheRulesAlone(t *testing.T) {
	m := newSeedModel(-1)
	d := seedModelDB(t, m)
	for _, seed := range oneTimeSeeds {
		if err := seed.run(d); err != nil {
			t.Fatalf("%s: %v", seed.name, err)
		}
	}
	m.kept.rules["intercept_rules"] = []string{"[内置] 递归强制删除 rm -rf", "[内置] 递归强制删除 rm -rf"}
	m.kept.rules["asset_intercept_rules"] = nil
	before := m.kept.clone()
	for _, seed := range oneTimeSeeds {
		if err := seed.run(d); err != nil {
			t.Fatalf("%s again: %v", seed.name, err)
		}
	}
	for table, rows := range before.rules {
		if !slices.Equal(m.kept.rules[table], rows) {
			t.Errorf("%s changed on a later start:\n got %q\nwant %q", table, m.kept.rules[table], rows)
		}
	}
}
