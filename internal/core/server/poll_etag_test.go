package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func TestEtagMatchesWeakComparison(t *testing.T) {
	const tag = `W/"0123abcd"`
	cases := []struct {
		header string
		want   bool
	}{
		{`W/"0123abcd"`, true},
		{`"0123abcd"`, true}, // weak comparison ignores the W/ prefix
		{`"other", W/"0123abcd"`, true},
		{`"other",W/"0123abcd"`, true},
		{"*", true},
		{`"other"`, false},
		{`"0123abcd`, false},
		{`0123abcd`, false},
		{`W/0123abcd`, false},
		{`"0123abc"`, false},
		{`"0123abcde"`, false},
		{``, false},
		{`W/`, false},
		{`"a,b", "0123abcd"`, true}, // a comma inside an opaque tag is not a separator
		{`"a, "0123abcd"`, false},
	}
	for _, c := range cases {
		if got := etagMatches(c.header, tag); got != c.want {
			t.Errorf("etagMatches(%q) = %v, want %v", c.header, got, c.want)
		}
	}
}

// etagChars keeps only characters allowed inside an opaque tag (RFC 9110 etagc),
// including the comma, so the generated lists exercise the parser.
func etagChars(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 0x21 || (r >= 0x23 && r <= 0x7e) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestEtagMatchesListProperty(t *testing.T) {
	prop := func(raw []string, weak []bool, target string, include bool, pos uint8) bool {
		var tags []string
		for i, r := range raw {
			opaque := `"` + etagChars(r) + `"`
			if i < len(weak) && weak[i] {
				opaque = "W/" + opaque
			}
			tags = append(tags, opaque)
		}
		want := `W/"` + etagChars(target) + `"`
		if include {
			at := int(pos) % (len(tags) + 1)
			tags = slices.Insert(tags, at, strings.TrimPrefix(want, "W/"))
		}
		listed := false
		for _, tag := range tags {
			if strings.TrimPrefix(tag, "W/") == strings.TrimPrefix(want, "W/") {
				listed = true
			}
		}
		return etagMatches(strings.Join(tags, " , "), want) == listed
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}

func TestPollETagSeparatesParts(t *testing.T) {
	if pollETag("a", "bc") == pollETag("ab", "c") {
		t.Fatal("parts that join to the same string share an ETag")
	}
	if pollETag("a", "") == pollETag("a") {
		t.Fatal("an empty trailing part does not change the ETag")
	}
	prop := func(a, b []string) bool {
		return (pollETag(a...) == pollETag(b...)) == slices.Equal(a, b)
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
	same := func(a []string) bool { return pollETag(a...) == pollETag(slices.Clone(a)...) }
	if err := quick.Check(same, nil); err != nil {
		t.Fatal(err)
	}
	if tag := pollETag("x"); !strings.HasPrefix(tag, `W/"`) || !strings.HasSuffix(tag, `"`) {
		t.Fatalf("ETag %q is not a weak entity tag", tag)
	}
}

func TestPollETagWriterTagsOnlyOK(t *testing.T) {
	for _, c := range []struct {
		name string
		code int
		drop bool
		want bool
	}{
		{"ok", http.StatusOK, false, true},
		{"server error", http.StatusInternalServerError, false, false},
		{"not found", http.StatusNotFound, false, false},
		{"ok after a swallowed read error", http.StatusOK, true, false},
	} {
		rec := httptest.NewRecorder()
		var w http.ResponseWriter = &pollETagWriter{ResponseWriter: rec, etag: `W/"t"`}
		if c.drop {
			dropPollETag(w)
		}
		writeJSON(w, c.code, map[string]string{"k": "v"})
		if got := rec.Header().Get("ETag") != ""; got != c.want {
			t.Errorf("%s: ETag present=%v, want %v", c.name, got, c.want)
		}
		if got := rec.Header().Get("Cache-Control") != ""; got != c.want {
			t.Errorf("%s: Cache-Control present=%v, want %v", c.name, got, c.want)
		}
	}

	rec := httptest.NewRecorder()
	w := &pollETagWriter{ResponseWriter: rec, etag: `W/"t"`}
	_, _ = w.Write([]byte("{}"))
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `W/"t"` {
		t.Fatalf("implicit 200: code=%d ETag=%q", rec.Code, rec.Header().Get("ETag"))
	}
	dropPollETag(rec) // not a polling writer: no effect, no panic
}

func TestRevalidatePollWithoutDatabase(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/exploration/graph?task=1", nil)
	req.Header.Set("If-None-Match", "*")
	rec := httptest.NewRecorder()
	w, done := s.revalidatePoll(rec, req, "1")
	if done || w != http.ResponseWriter(rec) {
		t.Fatalf("without a database: done=%v, wrapped=%v; want the full response untouched", done, w != http.ResponseWriter(rec))
	}
}

// The Go-side work of one findings poll without the database round trips:
// building and encoding the body for 200 own and 50 inherited findings of
// about 3.5 KB of evidence each, against computing and comparing the validator
// for a 304. Run: go test -run '^$' -bench PollGoSide -benchtime 2000x ./server/
func BenchmarkPollGoSide(b *testing.B) {
	evidence := strings.Repeat("GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: target.example\r\n", 50)[:3500]
	nodes := func(n int, base int64) []*db.Node {
		out := make([]*db.Node, n)
		for i := range out {
			payload, _ := json.Marshal(map[string]any{
				"vulnclass": "xss", "name": fmt.Sprintf("finding %d", i), "severity": "high",
				"summary": "reflected input", "evidence": evidence,
			})
			out[i] = &db.Node{ID: base + int64(i), Kind: db.KindFinding, Payload: payload, State: "confirmed",
				CreatedAt: time.Unix(1_700_000_000+int64(i), 0)}
		}
		return out
	}
	own, inherited := nodes(200, 1), nodes(50, 10_000)
	meta := map[int64]db.FindingMeta{}
	for _, n := range append(append([]*db.Node{}, own...), inherited...) {
		meta[n.ID] = db.FindingMeta{ID: n.ID, Status: db.FindingPending}
	}
	report := func(b *testing.B, samples []time.Duration) {
		slices.Sort(samples)
		b.ReportMetric(float64(samples[len(samples)/2].Nanoseconds()), "p50-ns")
		b.ReportMetric(float64(samples[len(samples)*95/100].Nanoseconds()), "p95-ns")
	}
	b.Run("full-body", func(b *testing.B) {
		samples := make([]time.Duration, 0, b.N)
		for i := 0; i < b.N; i++ {
			start := time.Now()
			out := findingDTOsForOwner("7", "owner", own, meta, nil)
			out = append(out, findingDTOsForOwner("3", "source", inherited, meta, nil)...)
			rec := httptest.NewRecorder()
			writeFindingDTOsJSON(rec, http.StatusOK, out)
			samples = append(samples, time.Since(start))
		}
		report(b, samples)
	})
	b.Run("not-modified", func(b *testing.B) {
		const snapshot = "1234567:1234570:1234568"
		inm := pollETag("epoch", "/api/exploration/findings", "task=7", snapshot, "7", "41", "owner")
		samples := make([]time.Duration, 0, b.N)
		for i := 0; i < b.N; i++ {
			start := time.Now()
			etag := pollETag("epoch", "/api/exploration/findings", "task=7", snapshot, "7", "41", "owner")
			rec := httptest.NewRecorder()
			if etagMatches(inm, etag) {
				rec.Header().Set("ETag", etag)
				rec.Header().Set("Cache-Control", pollCacheControl)
				rec.WriteHeader(http.StatusNotModified)
			}
			samples = append(samples, time.Since(start))
		}
		report(b, samples)
	})
}
