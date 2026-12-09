package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type pbtp103StoredRow struct {
	id             int64
	ruleID         *int64
	taskID         *string
	agentName      string
	toolName       string
	toolInput      []byte
	status         string
	reason         string
	decisionSource string
	createdAt      time.Time
}

type pbtp103Store struct {
	mu     sync.Mutex
	nextID int64
	rows   []pbtp103StoredRow
}

func (s *pbtp103Store) effectiveSource(r pbtp103StoredRow) string {
	// Mirrors approvalDecisionSource SQL expression in db/intercept.go.
	if r.decisionSource != "" {
		return r.decisionSource
	}
	if r.ruleID != nil {
		return "rule"
	}
	if strings.HasPrefix(r.reason, "[模型]") {
		return "model"
	}
	return "unknown"
}

func (s *pbtp103Store) filtered(taskID, status, decisionSource string) []pbtp103StoredRow {
	var out []pbtp103StoredRow
	for _, r := range s.rows {
		if taskID != "" && (r.taskID == nil || *r.taskID != taskID) {
			continue
		}
		if status != "" && r.status != status {
			continue
		}
		if decisionSource != "" && s.effectiveSource(r) != decisionSource {
			continue
		}
		out = append(out, r)
	}
	return out
}

type pbtp103Connector struct{ store *pbtp103Store }

func (c pbtp103Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp103Conn{store: c.store}, nil
}
func (c pbtp103Connector) Driver() driver.Driver { return pbtp103Driver{} }

type pbtp103Driver struct{}

func (pbtp103Driver) Open(string) (driver.Conn, error) { return nil, io.EOF }

type pbtp103Conn struct{ store *pbtp103Store }

func (c *pbtp103Conn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (c *pbtp103Conn) Close() error                        { return nil }
func (c *pbtp103Conn) Begin() (driver.Tx, error)           { return nil, io.EOF }

func (c *pbtp103Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()

	if strings.Contains(query, "INSERT INTO intercept_pending") {
		c.store.nextID++
		id := c.store.nextID
		row := pbtp103StoredRow{
			id:        id,
			status:    "pending",
			createdAt: time.Unix(1700000000+id, 0).UTC(),
		}
		if args[0].Value != nil {
			v := args[0].Value.(int64)
			row.ruleID = &v
		}
		if args[2].Value != nil {
			v := args[2].Value.(string)
			row.taskID = &v
		}
		row.agentName = args[3].Value.(string)
		row.toolName = args[4].Value.(string)
		if b, ok := args[5].Value.([]byte); ok {
			row.toolInput = append([]byte(nil), b...)
		}
		row.reason = args[6].Value.(string)
		row.decisionSource = args[7].Value.(string)
		c.store.rows = append(c.store.rows, row)
		return &pbtp103Rows{
			cols: []string{"id"},
			data: [][]driver.Value{{id}},
		}, nil
	}

	if strings.Contains(query, "SELECT COUNT(*) FROM intercept_pending") {
		taskID, status, src := pbtp103ExtractFilterArgs(query, args)
		matched := c.store.filtered(taskID, status, src)
		return &pbtp103Rows{
			cols: []string{"count"},
			data: [][]driver.Value{{int64(len(matched))}},
		}, nil
	}

	if strings.Contains(query, "FROM intercept_pending ip") {
		taskID, status, src := pbtp103ExtractFilterArgs(query, args)
		matched := c.store.filtered(taskID, status, src)
		data := make([][]driver.Value, 0, len(matched))
		for _, r := range matched {
			var ruleVal any
			if r.ruleID != nil {
				ruleVal = *r.ruleID
			}
			var taskVal any
			if r.taskID != nil {
				taskVal = *r.taskID
			}
			data = append(data, []driver.Value{
				r.id, ruleVal, nil, taskVal, r.agentName,
				r.toolName, r.toolInput, r.status, r.reason, nil, r.createdAt,
				c.store.effectiveSource(r), "", "", "",
			})
		}
		return &pbtp103Rows{
			cols: []string{
				"id", "rule_id", "conversation_id", "task_id", "agent_name",
				"tool_name", "tool_input", "status", "reason", "decided_at", "created_at",
				"decision_source", "conv_title", "conv_agent_key", "rule_name",
			},
			data: data,
		}, nil
	}
	return &pbtp103Rows{}, nil
}

func pbtp103ExtractFilterArgs(query string, args []driver.NamedValue) (taskID, status, decisionSource string) {
	idx := 0
	if strings.Contains(query, "ip.task_id=$") && idx < len(args) {
		taskID, _ = args[idx].Value.(string)
		idx++
	}
	if strings.Contains(query, "ip.status=$") && idx < len(args) {
		status, _ = args[idx].Value.(string)
		idx++
	}
	if strings.Contains(query, approvalDecisionSource+"=$") && idx < len(args) {
		decisionSource, _ = args[idx].Value.(string)
	}
	return
}

type pbtp103Rows struct {
	cols []string
	data [][]driver.Value
	pos  int
}

func (r *pbtp103Rows) Columns() []string { return r.cols }
func (r *pbtp103Rows) Close() error      { return nil }
func (r *pbtp103Rows) Next(dest []driver.Value) error {
	if r.pos >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.pos])
	r.pos++
	return nil
}

func pbtp103RandString(rng *rand.Rand, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789_- "
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[rng.IntN(len(alpha))]
	}
	return string(b)
}

func pbtp103ExpectedFallback(ruleID int64, reason string) string {
	if ruleID != 0 {
		return "rule"
	}
	if strings.HasPrefix(reason, "[模型]") {
		return "model"
	}
	return "unknown"
}

// #103: source が空でなければ rule_id・理由にかかわらずその値が出典になり、
// source が空なら変更前の interceptSource(ruleID, reason) と一致する。
// また policy と unknown の絞り込み結果は互いに重ならない。
func TestPBTPMid103CreateInterceptPendingSourceAndDisjointFilters(t *testing.T) {
	rng := rand.New(rand.NewPCG(10301, 10302))
	store := &pbtp103Store{}
	sqlDB := sql.OpenDB(pbtp103Connector{store: store})
	t.Cleanup(func() { _ = sqlDB.Close() })
	d := &DB{DB: sqlDB}

	const taskID = "pbtp-103-task"
	var wantPolicyIDs, wantUnknownIDs []int64

	for trial := range 100 {
		var ruleID int64
		switch rng.IntN(4) {
		case 0:
			ruleID = 0
		case 1:
			ruleID = int64(1 + rng.IntN(1000))
		case 2:
			ruleID = -int64(1 + rng.IntN(100))
		default:
			ruleID = 0
		}

		var reason string
		switch rng.IntN(5) {
		case 0:
			reason = ""
		case 1:
			reason = "[模型]" + pbtp103RandString(rng, 10)
		case 2:
			reason = " [模型] leading space"
		case 3:
			reason = "always ask " + pbtp103RandString(rng, 8)
		case 4:
			reason = "規則: " + pbtp103RandString(rng, 6)
		}

		var source string
		switch rng.IntN(6) {
		case 0, 1:
			source = ""
		case 2:
			source = DecisionSourcePolicy
		case 3:
			source = "rule"
		case 4:
			source = "model"
		case 5:
			source = "custom_" + strings.TrimSpace(pbtp103RandString(rng, 6))
			if source == "custom_" {
				source = "custom_src"
			}
		}

		id, err := d.CreateInterceptPending(ruleID, 0, taskID, "worker", "delete_assets_by_host", []byte(`{"host":"a.test"}`), reason, source)
		if err != nil {
			t.Fatalf("trial %d: CreateInterceptPending: %v", trial, err)
		}

		stored := store.rows[len(store.rows)-1]
		want := source
		if want == "" {
			want = pbtp103ExpectedFallback(ruleID, reason)
		}
		if stored.decisionSource != want {
			t.Fatalf("trial %d (ruleID=%d reason=%q source=%q): stored decision_source=%q, want %q",
				trial, ruleID, reason, source, stored.decisionSource, want)
		}
		if source == "" && stored.decisionSource != interceptSource(ruleID, reason) {
			t.Fatalf("trial %d: empty source diverged from interceptSource: got %q, want %q",
				trial, stored.decisionSource, interceptSource(ruleID, reason))
		}

		if want == DecisionSourcePolicy {
			wantPolicyIDs = append(wantPolicyIDs, id)
		}
		if want == "unknown" {
			wantUnknownIDs = append(wantUnknownIDs, id)
		}
	}

	policyRows, policyTotal, err := d.ListTaskInterceptsPage(taskID, 1, 100, InterceptApprovalFilter{DecisionSource: DecisionSourcePolicy})
	if err != nil {
		t.Fatalf("list policy: %v", err)
	}
	unknownRows, unknownTotal, err := d.ListTaskInterceptsPage(taskID, 1, 100, InterceptApprovalFilter{DecisionSource: "unknown"})
	if err != nil {
		t.Fatalf("list unknown: %v", err)
	}

	policySet := map[int64]bool{}
	var gotPolicyIDs []int64
	for _, r := range policyRows {
		policySet[r.ID] = true
		gotPolicyIDs = append(gotPolicyIDs, r.ID)
	}
	var gotUnknownIDs []int64
	for _, r := range unknownRows {
		if policySet[r.ID] {
			t.Fatalf("id %d appeared in both policy and unknown filter results", r.ID)
		}
		gotUnknownIDs = append(gotUnknownIDs, r.ID)
	}
	if policyTotal != len(wantPolicyIDs) || !slices.Equal(gotPolicyIDs, wantPolicyIDs) {
		t.Fatalf("policy filter got (%d, %v), want (%d, %v)", policyTotal, gotPolicyIDs, len(wantPolicyIDs), wantPolicyIDs)
	}
	if unknownTotal != len(wantUnknownIDs) || !slices.Equal(gotUnknownIDs, wantUnknownIDs) {
		t.Fatalf("unknown filter got (%d, %v), want (%d, %v)", unknownTotal, gotUnknownIDs, len(wantUnknownIDs), wantUnknownIDs)
	}
}
