package intercept

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/quick"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func TestTraceNormalPathSkipsCanonicalDigest(t *testing.T) {
	in := makeBenchInput(64 * 1024)
	ctx, tr := WithTrace(context.Background(), "write file", nil)
	tr.Start("t1", "Write", in)
	cctx := WithCall(ctx, "Write", in)

	// Before auditFor runs, canonical JSON digest must not have been computed.
	tr.mu.Lock()
	c := tr.calls["t1"]
	digestBeforeAudit := c.digest
	tr.mu.Unlock()
	if digestBeforeAudit != "" {
		t.Fatalf("expected lazy digest to remain empty on normal fast path, got %q", digestBeforeAudit)
	}

	// On audited path, auditFor produces the exact same canonical InputDigest.
	dec := Decision{Action: "deny", Message: "blocked", RuleName: "r1"}
	audit := auditFor(cctx, dec, in, "denied")
	want := digestInput(in)
	if audit.InputDigest != want {
		t.Fatalf("audit InputDigest = %q, want %q", audit.InputDigest, want)
	}
	if audit.Correlation != "exact" || audit.ToolUseID != "t1" {
		t.Fatalf("unexpected correlation: %+v", audit)
	}
	tr.Complete("t1", "blocked", true)
}

func TestTraceLazyDigestMatchesReferenceAcrossPaths(t *testing.T) {
	dec := Decision{Action: "deny", Message: "blocked", RuleName: "r1"}

	t.Run("reformatted_json_still_correlates_exact", func(t *testing.T) {
		ctx, tr := WithTrace(context.Background(), "scan", nil)
		rawStart := []byte(`{"b": 2, "a": 1}`)
		rawHook := []byte(`{"a":1,"b":2}`)
		tr.Start("u1", "Bash", rawStart)
		cctx := WithCall(ctx, "Bash", rawHook)
		a := auditFor(cctx, dec, rawHook, "denied")
		if a.Correlation != "exact" || a.ToolUseID != "u1" {
			t.Fatalf("want exact u1, got %q / %q", a.Correlation, a.ToolUseID)
		}
		if want := digestInput(rawStart); a.InputDigest != want {
			t.Fatalf("digest %q != %q", a.InputDigest, want)
		}
	})

	t.Run("ambiguous_parallel_identical_reformatted", func(t *testing.T) {
		ctx, tr := WithTrace(context.Background(), "scan", nil)
		tr.Start("u1", "Bash", []byte(`{"a":1,"b":2}`))
		tr.Start("u2", "Bash", []byte(`{"b": 2, "a": 1}`))
		cctx := WithCall(ctx, "Bash", []byte(`{"a": 1, "b": 2}`))
		a := auditFor(cctx, dec, []byte(`{"a": 1, "b": 2}`), "denied")
		if a.Correlation != "ambiguous" || a.ToolUseID != "" {
			t.Fatalf("want ambiguous, got %q / %q", a.Correlation, a.ToolUseID)
		}
		if want := digestInput([]byte(`{"a":1,"b":2}`)); a.InputDigest != want {
			t.Fatalf("digest %q != %q", a.InputDigest, want)
		}
	})

	t.Run("nil_trace_and_unmatched_start", func(t *testing.T) {
		in := []byte(`{"cmd":"id"}`)
		cctx := WithCall(context.Background(), "Bash", in)
		a := auditFor(cctx, dec, in, "denied")
		if a.Correlation != "unavailable" || a.InputDigest != digestInput(in) {
			t.Fatalf("nil trace audit mismatch: %+v", a)
		}
		ctx, _ := WithTrace(context.Background(), "scan", nil)
		cctx2 := WithCall(ctx, "Bash", in)
		a2 := auditFor(cctx2, dec, in, "denied")
		if a2.Correlation != "unavailable" || a2.InputDigest != digestInput(in) {
			t.Fatalf("unmatched trace audit mismatch: %+v", a2)
		}
	})

	t.Run("non_json_and_empty", func(t *testing.T) {
		for _, in := range [][]byte{nil, {}, []byte("not-json{"), []byte(`{"x":"<>&"}`)} {
			ctx, tr := WithTrace(context.Background(), "u", nil)
			tr.Start("id1", "Write", in)
			cctx := WithCall(ctx, "Write", in)
			a := auditFor(cctx, dec, in, "denied")
			if a.InputDigest != digestInput(in) {
				t.Fatalf("input %q: got %q want %q", in, a.InputDigest, digestInput(in))
			}
		}
	})
}

func TestTraceNormalPathAllocBound(t *testing.T) {
	in := makeBenchInput(64 * 1024)
	prior := make([]db.InterceptContextEntry, 12)
	for i := range prior {
		prior[i] = db.InterceptContextEntry{Kind: "tool_use", Tool: "Bash", Text: "echo hi"}
	}
	allocs := testing.AllocsPerRun(20, func() {
		ctx, tr := WithTrace(context.Background(), "write file", prior)
		tr.Start("t1", "Write", in)
		_ = WithCall(ctx, "Write", in)
		tr.Complete("t1", "ok", false)
	})
	// Baseline before lazy digest was ~110 allocs/op; lazy raw-byte fast path stays <= 20.
	if allocs > 20 {
		t.Fatalf("normal 64K trace path regressed allocations: %.1f > 20", allocs)
	}
}

func TestBoundedBytesMatchesBounded(t *testing.T) {
	f := func(s string, rawLimit uint16) bool {
		limit := int(rawLimit % 256)
		wantS, wantCut := bounded(s, limit)
		gotS, gotCut := boundedBytes([]byte(s), limit)
		return gotS == wantS && gotCut == wantCut
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}

func TestCompiledRuleConfigDigestMatchesJSONDigest(t *testing.T) {
	r := db.InterceptRule{
		ID: 42, Name: "deny-rm", Enabled: true, MatchTarget: "tool_input",
		MatchType: "string", Pattern: "rm -rf", Action: "deny", Message: "blocked", Priority: 10,
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	want := digestInput(raw)
	iCached := &Interceptor{cached: []compiledRule{{InterceptRule: r, configDigest: want}}}
	iFallback := &Interceptor{cached: []compiledRule{{InterceptRule: r}}}
	decCached, ok1 := iCached.Match("Bash", []byte(`{"command":"rm -rf /tmp/x"}`))
	decFallback, ok2 := iFallback.Match("Bash", []byte(`{"command":"rm -rf /tmp/x"}`))
	if !ok1 || !ok2 {
		t.Fatalf("expected both rules to match: ok1=%v ok2=%v", ok1, ok2)
	}
	if decCached.ConfigDigest != want || decFallback.ConfigDigest != want {
		t.Fatalf("ConfigDigest mismatch: cached=%q fallback=%q want=%q", decCached.ConfigDigest, decFallback.ConfigDigest, want)
	}
}

func makeBenchInput(size int) []byte {
	v := map[string]any{
		"file_path": "/work/output.txt",
		"content":   strings.Repeat("line of text with normal characters 0123456789\n", max(1, size/47)),
	}
	b, _ := json.Marshal(v)
	return b
}

func BenchmarkTraceNormalCallSmall(b *testing.B) {
	in := []byte(`{"command":"nmap -sV 10.0.0.5","timeout":120000}`)
	prior := make([]db.InterceptContextEntry, 12)
	for i := range prior {
		prior[i] = db.InterceptContextEntry{Kind: "tool_use", Tool: "Bash", Text: "echo hi"}
	}
	b.ReportAllocs()
	for b.Loop() {
		ctx, tr := WithTrace(context.Background(), "scan 10.0.0.5", prior)
		tr.Start("t1", "Bash", in)
		_ = WithCall(ctx, "Bash", in)
		tr.Complete("t1", "ok", false)
	}
}

func BenchmarkTraceNormalCall64K(b *testing.B) {
	in := makeBenchInput(64 * 1024)
	prior := make([]db.InterceptContextEntry, 12)
	for i := range prior {
		prior[i] = db.InterceptContextEntry{Kind: "tool_use", Tool: "Bash", Text: "echo hi"}
	}
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		ctx, tr := WithTrace(context.Background(), "write file", prior)
		tr.Start("t1", "Write", in)
		_ = WithCall(ctx, "Write", in)
		tr.Complete("t1", "ok", false)
	}
}

func BenchmarkTraceAuditedCall64K(b *testing.B) {
	in := makeBenchInput(64 * 1024)
	prior := make([]db.InterceptContextEntry, 12)
	for i := range prior {
		prior[i] = db.InterceptContextEntry{Kind: "tool_use", Tool: "Bash", Text: "echo hi"}
	}
	dec := Decision{Action: "deny", Message: "blocked", RuleName: "r1"}
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		ctx, tr := WithTrace(context.Background(), "write file", prior)
		tr.Start("t1", "Write", in)
		cctx := WithCall(ctx, "Write", in)
		_ = auditFor(cctx, dec, in, "denied")
		tr.Complete("t1", "blocked", true)
	}
}
