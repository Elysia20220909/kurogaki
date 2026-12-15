package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/quick"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The tests in this file pin the conditional polling rules: an unchanged poll
// is answered with 304 only after authentication, every write path that feeds a
// polled response changes its validator (including writes to an inherited
// source task), and a 304 does not run the response's own reads.

// pollQueryLog records every statement the server sends to PostgreSQL.
type pollQueryLog struct {
	mu   sync.Mutex
	sqls []string
}

func (l *pollQueryLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.mu.Lock()
	l.sqls = append(l.sqls, data.SQL)
	l.mu.Unlock()
	return ctx
}

func (l *pollQueryLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (l *pollQueryLog) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sqls)
}

func (l *pollQueryLog) since(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.sqls[n:]...)
}

type pollFixture struct {
	t       testing.TB
	m       *Manager
	s       *Server
	token   string
	owner   *Task
	source  *Task
	queries *pollQueryLog
}

// newPollFixture builds a server over a fresh owner task that inherits from one
// source task. The manager's connection pool is replaced by one that records
// every statement, and the server's background loops are stopped so the
// recorded statements belong to the requests under test.
func newPollFixture(t testing.TB) *pollFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	queries := &pollQueryLog{}
	cfg.Tracer = queries
	untraced := m.pg.DB
	m.pg.DB = stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = untraced.Close() })

	source, err := m.CreateTaskWithOptions("poll source", "source goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := m.CreateTaskWithOptions("poll owner", "owner goal",
		db.TaskCreateOptions{SourceTaskIDs: []int64{pollTaskID(t, source.ID)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(owner.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(source.ID, DeleteTaskOptions{})
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	cancel()
	hash, _, err := m.pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signSessionJWT(s.jwtKey, hash)
	if err != nil {
		t.Fatal(err)
	}
	return &pollFixture{t: t, m: m, s: s, token: token, owner: owner, source: source, queries: queries}
}

// request sends one GET. ifNoneMatch is sent when non-empty; auth=false sends
// no token at all.
func (f *pollFixture) request(path, ifNoneMatch string, auth bool) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if auth {
		req.Header.Set("Authorization", "Bearer "+f.token)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	return rec
}

// fresh is an unconditional, authenticated GET that must succeed.
func (f *pollFixture) fresh(path string) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := f.request(path, "", true)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s: status=%d body=%s", path, rec.Code, rec.Body.String())
	}
	return rec
}

// validator returns the ETag of a fresh response and fails when there is none.
func (f *pollFixture) validator(path string) (etag, body string) {
	f.t.Helper()
	rec := f.fresh(path)
	etag = rec.Header().Get("ETag")
	if etag == "" {
		f.t.Fatalf("GET %s: no ETag on a polled response", path)
	}
	return etag, rec.Body.String()
}

// waitQuiet waits until no statement has been sent for a short while, so that
// statements of a request are not mixed with the server's start-up work.
func (f *pollFixture) waitQuiet() {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	last, quietSince := f.queries.len(), time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if n := f.queries.len(); n != last {
			last, quietSince = n, time.Now()
			continue
		}
		if time.Since(quietSince) >= 300*time.Millisecond {
			return
		}
	}
	f.t.Fatal("the server kept querying the database after start-up")
}

func (f *pollFixture) addFinding(task *Task, name string, assetIDs []int64) (nodeID, findingID int64) {
	f.t.Helper()
	nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"vulnclass": "xss", "name": name, "severity": "high",
		"summary": name + " summary", "evidence": "evidence for " + name,
	}, 1, "confirmed", "worker", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	findingID, err = f.m.pg.AddFinding(pollTaskID(f.t, task.ID), nodeID, "xss", name, "high",
		name+" summary", "evidence for "+name, "worker", assetIDs)
	if err != nil {
		f.t.Fatal(err)
	}
	return nodeID, findingID
}

func (f *pollFixture) addRootDomain(task *Task, domain string) int64 {
	f.t.Helper()
	id, err := f.m.pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain, TaskID: pollTaskID(f.t, task.ID)})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *pollFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.m.pg.Exec(query, args...); err != nil {
		f.t.Fatal(err)
	}
}

// expectChanged asserts that a poll revalidated with a validator issued before
// change() returns the full, current response with a new validator.
func (f *pollFixture) expectChanged(path string, change func()) {
	f.t.Helper()
	before, oldBody := f.validator(path)
	change()
	rec := f.request(path, before, true)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s after a change: status=%d, want 200 (stale view kept)", path, rec.Code)
	}
	after := rec.Header().Get("ETag")
	if after == "" || after == before {
		f.t.Fatalf("GET %s after a change: ETag %q, want a new one (was %q)", path, after, before)
	}
	if rec.Body.String() == oldBody {
		f.t.Fatalf("GET %s after a change: body did not change; the test change does not reach this response", path)
	}
	if want := f.fresh(path).Body.String(); rec.Body.String() != want {
		f.t.Fatalf("GET %s after a change: revalidated body differs from a fresh response\n got: %s\nwant: %s", path, rec.Body.String(), want)
	}
}

func (f *pollFixture) findingsPath() string { return "/api/exploration/findings?task=" + f.owner.ID }
func (f *pollFixture) graphPath() string    { return "/api/exploration/graph?task=" + f.owner.ID }
func (f *pollFixture) intentsPath() string  { return "/api/exploration/intents?task=" + f.owner.ID }
func (f *pollFixture) intentsPagePath() string {
	return "/api/exploration/intents?limit=300&task=" + f.owner.ID + "&before=0&page=1"
}
func (f *pollFixture) tokensPath() string { return "/api/exploration/tokens?task=" + f.owner.ID }

func (f *pollFixture) polledPaths() []string {
	return []string{
		f.findingsPath(), f.graphPath(), f.intentsPath(), f.intentsPagePath(), f.tokensPath(),
		"/api/exploration/findings",
		"/api/exploration/findings?page=1&limit=20",
	}
}

func TestPollETagUnchangedPollIsNotModified(t *testing.T) {
	f := newPollFixture(t)
	f.addFinding(f.owner, "unchanged", nil)
	for _, path := range f.polledPaths() {
		etag, _ := f.validator(path)
		rec := f.request(path, etag, true)
		if rec.Code != http.StatusNotModified {
			t.Fatalf("GET %s with its own ETag: status=%d, want 304", path, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("GET %s: 304 carried a body of %d bytes", path, rec.Body.Len())
		}
		if got := rec.Header().Get("ETag"); got != etag {
			t.Fatalf("GET %s: 304 ETag=%q, want %q", path, got, etag)
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-cache") || !strings.Contains(cc, "private") {
			t.Fatalf("GET %s: Cache-Control=%q, want private and no-cache", path, cc)
		}
	}
}

func TestPollETagRequiresAuthentication(t *testing.T) {
	f := newPollFixture(t)
	path := f.findingsPath()
	etag, _ := f.validator(path)
	if rec := f.request(path, etag, false); rec.Code != http.StatusUnauthorized || rec.Header().Get("ETag") != "" {
		t.Fatalf("no token with a valid ETag: status=%d ETag=%q, want 401 without ETag", rec.Code, rec.Header().Get("ETag"))
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer not-a-token")
	req.Header.Set("If-None-Match", etag)
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("ETag") != "" {
		t.Fatalf("bad token with a valid ETag: status=%d ETag=%q, want 401 without ETag", rec.Code, rec.Header().Get("ETag"))
	}
}

func TestPollETagFindingsChangePaths(t *testing.T) {
	f := newPollFixture(t)
	path := f.findingsPath()
	domain := f.addRootDomain(f.owner, "poll-before.example")
	_, ownFinding := f.addFinding(f.owner, "own", []int64{domain})
	_, sourceFinding := f.addFinding(f.source, "inherited", nil)

	t.Run("own finding node added", func(t *testing.T) {
		f.expectChanged(path, func() { f.addFinding(f.owner, "own second", nil) })
	})
	t.Run("own finding status changed", func(t *testing.T) {
		f.expectChanged(path, func() {
			if _, err := f.m.pg.SetFindingStatus(ownFinding, db.FindingConfirmed); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("anchored asset relabelled", func(t *testing.T) {
		f.expectChanged(path, func() { f.exec(`UPDATE assets SET domain=$1 WHERE id=$2`, "poll-after.example", domain) })
	})
	t.Run("source task finding added", func(t *testing.T) {
		f.expectChanged(path, func() { f.addFinding(f.source, "inherited second", nil) })
	})
	t.Run("source task finding status changed", func(t *testing.T) {
		f.expectChanged(path, func() {
			if _, err := f.m.pg.SetFindingStatus(sourceFinding, db.FindingIgnored); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("source task description changed", func(t *testing.T) {
		f.expectChanged(path, func() {
			f.exec(`UPDATE tasks SET description=$1 WHERE id=$2`, "poll source renamed", mustTaskID(t, f.source.ID))
		})
	})
	t.Run("relation to the source removed", func(t *testing.T) {
		f.expectChanged(path, func() {
			f.exec(`DELETE FROM task_relations WHERE task_id=$1`, mustTaskID(t, f.owner.ID))
		})
	})
}

func TestPollETagGlobalFindingsChangePaths(t *testing.T) {
	f := newPollFixture(t)
	_, finding := f.addFinding(f.owner, "global", nil)
	for _, path := range []string{"/api/exploration/findings", "/api/exploration/findings?page=1&limit=20"} {
		t.Run(path, func(t *testing.T) {
			f.expectChanged(path, func() { f.addFinding(f.source, "global added "+path, nil) })
			f.expectChanged(path, func() {
				status := db.FindingFixed
				if strings.Contains(path, "page") {
					status = db.FindingResolved
				}
				if _, err := f.m.pg.SetFindingStatus(finding, status); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestPollETagGraphChangePaths(t *testing.T) {
	f := newPollFixture(t)
	path := f.graphPath()
	first, err := f.owner.Store.AddIntent(map[string]any{"summary": "graph first"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.owner.Store.AddIntent(map[string]any{"summary": "graph second"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	sourceIntent, err := f.source.Store.AddIntent(map[string]any{"summary": "source graph"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("own edge added", func(t *testing.T) {
		f.expectChanged(path, func() {
			if err := f.owner.Store.Link(first, "spawns", second); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("own node state changed", func(t *testing.T) {
		f.expectChanged(path, func() {
			if err := f.owner.Store.SetIntentState(first, "done"); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("source intent finished", func(t *testing.T) {
		f.expectChanged(path, func() {
			if err := f.source.Store.SetIntentState(sourceIntent, "done"); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func TestPollETagIntentsChangePaths(t *testing.T) {
	f := newPollFixture(t)
	own, err := f.owner.Store.AddIntent(map[string]any{"summary": "intent own"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	sourceIntent, err := f.source.Store.AddIntent(map[string]any{"summary": "intent source"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{f.intentsPath(), f.intentsPagePath()} {
		t.Run(path, func(t *testing.T) {
			f.expectChanged(path, func() {
				if _, err := f.owner.Store.AddIntent(map[string]any{"summary": "intent added " + path}, 1, nil, "planner"); err != nil {
					t.Fatal(err)
				}
			})
			state := "blocked"
			if strings.Contains(path, "page") {
				state = "done"
			}
			f.expectChanged(path, func() {
				if err := f.owner.Store.SetIntentState(own, state); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
	t.Run("source intent finished", func(t *testing.T) {
		f.expectChanged(f.intentsPagePath(), func() {
			if err := f.source.Store.SetIntentState(sourceIntent, "done"); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func TestPollETagTokensChangePaths(t *testing.T) {
	f := newPollFixture(t)
	f.expectChanged(f.tokensPath(), func() {
		if _, err := f.owner.Store.AppendActivity(db.Activity{
			Worker: "planner", Kind: "result", Summary: "tokens", InputTokens: pollInt(120), OutputTokens: pollInt(30),
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestPollETagIsBoundToTheRequest(t *testing.T) {
	f := newPollFixture(t)
	f.addFinding(f.owner, "bound owner", nil)
	f.addFinding(f.source, "bound source", nil)
	etag, _ := f.validator(f.findingsPath())

	if rec := f.request("/api/exploration/findings?task="+f.source.ID, etag, true); rec.Code != http.StatusOK {
		t.Fatalf("another task's findings with this ETag: status=%d, want 200", rec.Code)
	}
	if rec := f.request(f.graphPath(), etag, true); rec.Code != http.StatusOK {
		t.Fatalf("another route with this ETag: status=%d, want 200", rec.Code)
	}

	// "active" and an empty task resolve to an in-memory choice; switching it
	// must not keep the previous task's view.
	if !f.m.SetActive(f.owner.ID) {
		t.Fatal("set active owner")
	}
	activeTag, _ := f.validator("/api/exploration/findings?task=active")
	tokensTag, _ := f.validator("/api/exploration/tokens")
	if !f.m.SetActive(f.source.ID) {
		t.Fatal("set active source")
	}
	if rec := f.request("/api/exploration/findings?task=active", activeTag, true); rec.Code != http.StatusOK {
		t.Fatalf("active task switched: findings status=%d, want 200", rec.Code)
	}
	if rec := f.request("/api/exploration/tokens", tokensTag, true); rec.Code != http.StatusOK {
		t.Fatalf("active task switched: tokens status=%d, want 200", rec.Code)
	}

	// A validator from another server instance (a restart) is never accepted.
	otherCtx, stopOther := context.WithCancel(context.Background())
	other := New(otherCtx, f.m, t.TempDir(), t.TempDir(), t.TempDir())
	stopOther()
	other.jwtKey = f.s.jwtKey
	req := httptest.NewRequest(http.MethodGet, f.findingsPath(), nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("If-None-Match", etag)
	rec := httptest.NewRecorder()
	other.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("validator from another server instance: status=%d, want 200", rec.Code)
	}
}

func pollInt(v int) *int { return &v }

func pollTaskID(tb testing.TB, raw string) int64 {
	tb.Helper()
	var id int64
	if _, err := fmt.Sscan(raw, &id); err != nil || id <= 0 {
		tb.Fatalf("bad task id %q: %v", raw, err)
	}
	return id
}

// statementsTouching counts statements that mention any of the given tables.
func statementsTouching(sqls []string, tables ...string) int {
	n := 0
	for _, q := range sqls {
		for _, table := range tables {
			if strings.Contains(q, table) {
				n++
				break
			}
		}
	}
	return n
}

// pollDataTables are the tables the polled responses are built from.
var pollDataTables = []string{"exploration_nodes", "exploration_edges", "findings", "assets", "task_relations", "activity"}

func TestPollETagNotModifiedSkipsTheResponseReads(t *testing.T) {
	f := newPollFixture(t)
	f.addFinding(f.owner, "reads owner", nil)
	f.addFinding(f.source, "reads source", nil)
	if _, err := f.owner.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", Summary: "reads", InputTokens: pollInt(1)}); err != nil {
		t.Fatal(err)
	}
	for _, path := range f.polledPaths() {
		f.waitQuiet()
		start := f.queries.len()
		etag, _ := f.validator(path)
		full := f.queries.since(start)

		f.waitQuiet()
		start = f.queries.len()
		rec := f.request(path, etag, true)
		conditional := f.queries.since(start)
		// A background PostgreSQL transaction (e.g. autovacuum/analyze after seeding)
		// during waitQuiet() legitimately advances pg_current_snapshot() and causes a
		// safe 200; immediately revalidate with that fresh ETag so no idle gap exists.
		if rec.Code == http.StatusOK {
			if freshETag := rec.Header().Get("ETag"); freshETag != "" && freshETag != etag {
				etag = freshETag
				start = f.queries.len()
				rec = f.request(path, etag, true)
				conditional = f.queries.since(start)
			}
		}
		if rec.Code != http.StatusNotModified {
			t.Fatalf("GET %s with its own ETag: status=%d, want 304", path, rec.Code)
		}
		if n := statementsTouching(conditional, pollDataTables...); n != 0 {
			t.Fatalf("GET %s answered 304 after %d reads of the response tables: %q", path, n, conditional)
		}
		if n := statementsTouching(conditional, "pg_current_snapshot"); n != 1 {
			t.Fatalf("GET %s: %d snapshot reads on a 304, want 1: %q", path, n, conditional)
		}
		if statementsTouching(full, pollDataTables...) == 0 {
			t.Fatalf("GET %s: the full response read none of the response tables; the table list is stale: %q", path, full)
		}
		t.Logf("%s: full=%d statements, 304=%d statements", path, len(full), len(conditional))
	}
}

// TestPollETagClientViewMatchesFresh drives a random sequence of writes and
// polls. A client that keeps the body of its last 200 and revalidates with its
// ETag must always hold exactly what an unconditional request returns.
func TestPollETagClientViewMatchesFresh(t *testing.T) {
	f := newPollFixture(t)
	domain := f.addRootDomain(f.owner, "poll-model.example")
	_, own := f.addFinding(f.owner, "model own", []int64{domain})
	_, inherited := f.addFinding(f.source, "model inherited", nil)
	statuses := []string{db.FindingPending, db.FindingConfirmed, db.FindingIgnored}
	path := f.findingsPath()
	step := 0
	notModified := 0

	check := func(ops []uint8) bool {
		if len(ops) > 8 {
			ops = ops[:8]
		}
		var etag, body string
		for _, op := range ops {
			step++
			switch op % 6 {
			case 0, 1: // no write between two polls
			case 2:
				f.addFinding(f.owner, fmt.Sprintf("model own %d", step), nil)
			case 3:
				if _, err := f.m.pg.SetFindingStatus(own, statuses[step%len(statuses)]); err != nil {
					t.Fatal(err)
				}
			case 4:
				if _, err := f.m.pg.SetFindingStatus(inherited, statuses[(step+1)%len(statuses)]); err != nil {
					t.Fatal(err)
				}
			case 5:
				f.exec(`UPDATE assets SET domain=$1 WHERE id=$2`, fmt.Sprintf("poll-model-%d.example", step), domain)
			}
			rec := f.request(path, etag, true)
			switch rec.Code {
			case http.StatusNotModified:
				notModified++
			case http.StatusOK:
				etag, body = rec.Header().Get("ETag"), rec.Body.String()
			default:
				t.Fatalf("poll: status=%d body=%s", rec.Code, rec.Body.String())
			}
			if want := f.fresh(path).Body.String(); body != want {
				t.Logf("client view after op %d differs from a fresh response\n got: %s\nwant: %s", op%6, body, want)
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 25}); err != nil {
		t.Fatal(err)
	}
	if notModified == 0 {
		t.Fatal("no poll was answered with 304; the client never revalidated")
	}
}
