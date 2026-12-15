package guard

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/hook"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp103GuardRecorder struct {
	mu      sync.Mutex
	sources []string
}

type pbtp103GuardConnector struct{ rec *pbtp103GuardRecorder }

func (c pbtp103GuardConnector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp103GuardConn{rec: c.rec}, nil
}
func (c pbtp103GuardConnector) Driver() driver.Driver { return pbtp103GuardDriver{} }

type pbtp103GuardDriver struct{}

func (pbtp103GuardDriver) Open(string) (driver.Conn, error) { return nil, io.EOF }

type pbtp103GuardConn struct{ rec *pbtp103GuardRecorder }

func (c *pbtp103GuardConn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (c *pbtp103GuardConn) Close() error                        { return nil }
func (c *pbtp103GuardConn) Begin() (driver.Tx, error)           { return nil, io.EOF }

func (c *pbtp103GuardConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "INSERT INTO intercept_pending") && len(args) >= 8 {
		src, _ := args[7].Value.(string)
		c.rec.mu.Lock()
		c.rec.sources = append(c.rec.sources, src)
		c.rec.mu.Unlock()
		// Stop HandleAsk immediately after capturing the persisted decision_source.
		return nil, errors.New("pbtp103-stop-after-capture")
	}
	return nil, errors.New("pbtp103-unexpected-query")
}

// #103: alwaysAsk の道具（delete_assets_by_host）は、任意の入力で承認待ちを作るとき、
// 常に decision_source="policy" を渡して記録する（"unknown" にならない）。
func TestPBTPMid103AlwaysAskRecordsPolicySource(t *testing.T) {
	rng := rand.New(rand.NewPCG(10303, 10304))
	rec := &pbtp103GuardRecorder{}
	sqlDB := sql.OpenDB(pbtp103GuardConnector{rec: rec})
	t.Cleanup(func() { _ = sqlDB.Close() })

	ic := intercept.New(&db.DB{DB: sqlDB})
	g := NewWithInterceptor(ic)

	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789-"
	for trial := range 25 {
		buf := make([]byte, 4+rng.IntN(12))
		for i := range buf {
			buf[i] = alpha[rng.IntN(len(alpha))]
		}
		payload, _ := json.Marshal(map[string]any{
			"host":  string(buf) + ".example.test",
			"trial": trial,
		})
		res := g.applyIntercept(context.Background(), hook.Event{
			ToolName: "delete_assets_by_host",
			Input:    payload,
		})
		if res.Decision != "block" {
			t.Fatalf("trial %d: expected block when HandleAsk DB write stops, got %+v", trial, res)
		}
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.sources) != 25 {
		t.Fatalf("captured %d CreateInterceptPending calls, want 25", len(rec.sources))
	}
	for i, src := range rec.sources {
		if src != "policy" {
			t.Fatalf("trial %d: recorded decision_source=%q, want \"policy\"", i, src)
		}
	}
}
