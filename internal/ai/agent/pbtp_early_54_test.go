package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp54FailStage int

const (
	pbtp54FailGlobalQuery pbtp54FailStage = iota
	pbtp54FailGlobalScan
	pbtp54FailTaskQuery
	pbtp54FailTaskScan
	pbtp54FailOwnerQuery
	pbtp54FailOwnerScan
)

type pbtp54DBState struct {
	mu         sync.Mutex
	stage      pbtp54FailStage
	writeCount int
	writeSQLs  []string
}

func (st *pbtp54DBState) openDB() *db.DB {
	return &db.DB{DB: sql.OpenDB(&pbtp54Connector{st: st})}
}

type pbtp54Connector struct{ st *pbtp54DBState }

func (c *pbtp54Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp54Conn{st: c.st}, nil
}
func (c *pbtp54Connector) Driver() driver.Driver { return pbtp54Driver{} }

type pbtp54Driver struct{}

func (pbtp54Driver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

type pbtp54Conn struct{ st *pbtp54DBState }

func (c *pbtp54Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pbtp54Conn) Close() error                        { return nil }
func (c *pbtp54Conn) Begin() (driver.Tx, error)           { return pbtp54Tx{}, nil }

type pbtp54Tx struct{}

func (pbtp54Tx) Commit() error   { return nil }
func (pbtp54Tx) Rollback() error { return nil }

func (c *pbtp54Conn) recordWrite(query string) {
	u := strings.ToUpper(strings.TrimSpace(query))
	if strings.HasPrefix(u, "INSERT") || strings.HasPrefix(u, "UPDATE") || strings.HasPrefix(u, "DELETE") {
		c.st.mu.Lock()
		c.st.writeCount++
		c.st.writeSQLs = append(c.st.writeSQLs, query)
		c.st.mu.Unlock()
	}
}

func (c *pbtp54Conn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.recordWrite(query)
	return driver.RowsAffected(1), nil
}

func (c *pbtp54Conn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.recordWrite(query)
	c.st.mu.Lock()
	stage := c.st.stage
	c.st.mu.Unlock()

	now := time.Now()
	switch {
	case strings.Contains(query, "FROM asset_intercept_rules"):
		if stage == pbtp54FailGlobalQuery {
			return nil, errors.New("pbtp54: simulated global rules read error")
		}
		if stage == pbtp54FailGlobalScan {
			return &pbtp54Rows{
				cols:    []string{"id", "enabled", "kind", "pattern", "note", "builtin", "created_at", "updated_at"},
				rows:    [][]driver.Value{{int64(1), true, "exact_domain", "blocked.example", "", false, now, now}},
				failAt:  1,
				failErr: errors.New("pbtp54: simulated global rules mid-scan error"),
			}, nil
		}
		return &pbtp54Rows{cols: []string{"id", "enabled", "kind", "pattern", "note", "builtin", "created_at", "updated_at"}}, nil

	case strings.Contains(query, "FROM task_intercept_rules"):
		if stage == pbtp54FailTaskQuery {
			return nil, errors.New("pbtp54: simulated task rules read error")
		}
		if stage == pbtp54FailTaskScan {
			return &pbtp54Rows{
				cols:    []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
				rows:    [][]driver.Value{{int64(1), true, "allow", "fuzzy_domain", "example.test", "", now, now}},
				failAt:  1,
				failErr: errors.New("pbtp54: simulated task rules mid-scan error"),
			}, nil
		}
		// Return one enabled allow rule so AssetGateRules proceeds to VerifiedOwnerships.
		return &pbtp54Rows{
			cols: []string{"id", "enabled", "action", "kind", "pattern", "note", "created_at", "updated_at"},
			rows: [][]driver.Value{{int64(1), true, "allow", "fuzzy_domain", "example.test", "", now, now}},
		}, nil

	case strings.Contains(query, "FROM target_ownership"):
		if stage == pbtp54FailOwnerQuery {
			return nil, errors.New("pbtp54: simulated ownership read error")
		}
		if stage == pbtp54FailOwnerScan {
			return &pbtp54Rows{
				cols:    []string{"id", "kind", "target", "method", "token", "created_at", "verified_at", "expires_at", "note"},
				failAt:  0,
				failErr: errors.New("pbtp54: simulated ownership mid-scan error"),
			}, nil
		}
		return &pbtp54Rows{cols: []string{"id", "kind", "target", "method", "token", "created_at", "verified_at", "expires_at", "note"}}, nil
	}

	// If pre-fix code swallows the rule error and attempts to insert an asset via QueryRow(... RETURNING id),
	// return an id so insert_assets would falsely report registered assets!
	if strings.Contains(strings.ToUpper(query), "RETURNING") {
		return &pbtp54Rows{cols: []string{"id"}, rows: [][]driver.Value{{int64(99)}}}, nil
	}
	return &pbtp54Rows{cols: []string{"v"}}, nil
}

type pbtp54Rows struct {
	cols    []string
	rows    [][]driver.Value
	idx     int
	failAt  int
	failErr error
}

func (r *pbtp54Rows) Columns() []string { return r.cols }
func (r *pbtp54Rows) Close() error      { return nil }
func (r *pbtp54Rows) Next(dest []driver.Value) error {
	if r.failErr != nil && r.idx == r.failAt {
		return r.failErr
	}
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func pbtp54RandAssets(rng *rand.Rand) []map[string]any {
	count := 1 + rng.IntN(6)
	items := make([]map[string]any, 0, count)
	for i := range count {
		host := fmt.Sprintf("h%d-%x.example.test", i, rng.Uint32())
		switch rng.IntN(5) {
		case 0:
			items = append(items, map[string]any{"type": "root_domain", "domain": host})
		case 1:
			items = append(items, map[string]any{"type": "subdomain", "domain": "sub." + host})
		case 2:
			items = append(items, map[string]any{
				"type": "ip",
				"ip":   fmt.Sprintf("10.%d.%d.%d", rng.IntN(255), rng.IntN(255), 1+rng.IntN(254)),
			})
		case 3:
			items = append(items, map[string]any{"type": "service", "url": "https://" + host + "/api"})
		case 4:
			items = append(items, map[string]any{"type": "endpoint", "url": "https://" + host + "/v1", "method": "GET"})
		}
	}
	return items
}

// PR #54 (775769f): Regardless of which stage of rule loading fails (global rules,
// task rules, or ownership verification, at query time or mid-scan) and regardless
// of taskID or asset batch composition, insert_assets must fail closed: register
// 0 assets (0 DB writes) and return an error result.
func TestPBTP54InsertAssetsFailsClosedAtEveryRuleReadStage(t *testing.T) {
	rng := rand.New(rand.NewPCG(54001, 54002))

	for trial := range 90 {
		var taskID int64
		var stage pbtp54FailStage
		if rng.IntN(3) == 0 {
			// taskID == 0 skips task_intercept_rules; fail at global or ownership stage.
			taskID = 0
			stages := []pbtp54FailStage{
				pbtp54FailGlobalQuery, pbtp54FailGlobalScan,
				pbtp54FailOwnerQuery, pbtp54FailOwnerScan,
			}
			stage = stages[rng.IntN(len(stages))]
		} else {
			taskID = 1 + rng.Int64N(50000)
			stages := []pbtp54FailStage{
				pbtp54FailGlobalQuery, pbtp54FailGlobalScan,
				pbtp54FailTaskQuery, pbtp54FailTaskScan,
				pbtp54FailOwnerQuery, pbtp54FailOwnerScan,
			}
			stage = stages[rng.IntN(len(stages))]
		}

		st := &pbtp54DBState{stage: stage}
		d := st.openDB()
		ts := NewToolSet(nil, "")
		ts.SetAssetStore(d.Assets(), d.Companies())
		if taskID > 0 {
			ts.SetTaskID(taskID)
		}

		raw, err := json.Marshal(map[string]any{"assets": pbtp54RandAssets(rng)})
		if err != nil {
			t.Fatal(err)
		}
		res, callErr := ts.insertAssets().Call(context.Background(), raw, nil)
		_ = d.Close()

		if callErr != nil {
			t.Fatalf("trial %d (stage=%d taskID=%d): unexpected Go error: %v", trial, stage, taskID, callErr)
		}
		if !res.IsError {
			t.Fatalf("trial %d (stage=%d taskID=%d): expected error result on unreadable gate rules, got ok: %s",
				trial, stage, taskID, res.Flatten())
		}
		if st.writeCount != 0 {
			t.Fatalf("trial %d (stage=%d taskID=%d): fail-open wrote %d DB statement(s): %v",
				trial, stage, taskID, st.writeCount, st.writeSQLs)
		}
	}
}
