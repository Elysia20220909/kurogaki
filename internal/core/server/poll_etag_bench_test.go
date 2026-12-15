package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// Fixed polling scenario for the benchmarks: an owner task with 200 findings of
// about 3.5 KB of evidence each, 100 intents, 100 edges and 500 token records,
// inheriting from a source task with 50 findings and 30 finished intents.
// Reproduce with a PostgreSQL in LIMINWALL_PG_DSN:
//
//	go test -run '^$' -bench PollETag -benchtime 200x ./server/
func seedPollScenario(tb testing.TB, f *pollFixture) {
	tb.Helper()
	evidence := strings.Repeat("GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.example\r\n", 50)[:3500]
	addFindings := func(task *Task, n int) {
		for i := 0; i < n; i++ {
			nodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{
				"vulnclass": "xss", "name": fmt.Sprintf("finding %d", i), "severity": "high",
				"summary": "reflected input", "evidence": evidence,
			}, 1, "confirmed", "worker", nil)
			if err != nil {
				tb.Fatal(err)
			}
			if _, err := f.m.pg.AddFinding(pollTaskID(tb, task.ID), nodeID, "xss", fmt.Sprintf("finding %d", i),
				"high", "reflected input", evidence, "worker", nil); err != nil {
				tb.Fatal(err)
			}
		}
	}
	addIntents := func(task *Task, n int, state string) []int64 {
		ids := make([]int64, 0, n)
		for i := 0; i < n; i++ {
			id, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("intent %d", i)}, 1, nil, "planner")
			if err != nil {
				tb.Fatal(err)
			}
			if state != "" {
				if err := task.Store.SetIntentState(id, state); err != nil {
					tb.Fatal(err)
				}
			}
			ids = append(ids, id)
		}
		return ids
	}
	addFindings(f.owner, 200)
	addFindings(f.source, 50)
	own := addIntents(f.owner, 100, "")
	addIntents(f.source, 30, "done")
	for i := 1; i < len(own); i++ {
		if err := f.owner.Store.Link(own[i-1], "spawns", own[i]); err != nil {
			tb.Fatal(err)
		}
	}
	for i := 0; i < 500; i++ {
		if _, err := f.owner.Store.AppendActivity(db.Activity{
			Worker: fmt.Sprintf("work#%d", i%8), Kind: "result", Summary: "done",
			InputTokens: pollInt(1000 + i), OutputTokens: pollInt(200),
		}); err != nil {
			tb.Fatal(err)
		}
	}
}

// pollLatency times n requests after warm-up requests and returns the median
// and the 95th percentile. conditional revalidates with the ETag of the
// previous response.
func pollLatency(f *pollFixture, path string, conditional bool, warmup, n int) (p50, p95 time.Duration) {
	etag := ""
	run := func() time.Duration {
		inm := ""
		if conditional {
			inm = etag
		}
		start := time.Now()
		rec := f.request(path, inm, true)
		elapsed := time.Since(start)
		if rec.Code != http.StatusOK && rec.Code != http.StatusNotModified {
			f.t.Fatalf("GET %s: status=%d", path, rec.Code)
		}
		if tag := rec.Header().Get("ETag"); tag != "" {
			etag = tag
		}
		return elapsed
	}
	for i := 0; i < warmup; i++ {
		run()
	}
	samples := make([]time.Duration, n)
	for i := range samples {
		samples[i] = run()
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	return samples[n/2], samples[(n*95)/100]
}

func BenchmarkPollETag(b *testing.B) {
	f := newPollFixture(b)
	seedPollScenario(b, f)
	for _, path := range f.polledPaths() {
		for _, conditional := range []bool{false, true} {
			name := strings.TrimPrefix(path, "/api/exploration/")
			if conditional {
				name += "/if-none-match"
			}
			b.Run(name, func(b *testing.B) {
				etag := ""
				samples := make([]time.Duration, 0, b.N)
				for i := 0; i < b.N; i++ {
					inm := ""
					if conditional {
						inm = etag
					}
					start := time.Now()
					rec := f.request(path, inm, true)
					samples = append(samples, time.Since(start))
					if tag := rec.Header().Get("ETag"); tag != "" {
						etag = tag
					}
				}
				sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
				b.ReportMetric(float64(samples[len(samples)/2].Nanoseconds()), "p50-ns")
				b.ReportMetric(float64(samples[(len(samples)*95)/100].Nanoseconds()), "p95-ns")
			})
		}
	}
}
