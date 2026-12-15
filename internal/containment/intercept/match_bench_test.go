package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// Fixed scenarios for timing Match against the rules users get by default (every seeded pattern,
// none matching), so the whole rule list is scanned:
//
//	go test -run '^$' -bench BenchmarkMatch -benchmem -count 10 ./intercept
//
// Each benchmark warms up with a few calls first. Take the median and p95 over the -count runs:
// single calls are not timed, as time.Now is too coarse on Windows for the small input.

var (
	benchSmallBash = map[string]any{
		"command":     "nmap -sV -p 1-1000 --open -T4 10.0.0.5 && curl -s -k https://10.0.0.5:8443/api/v1/users?page=2 | jq '.data[] | {id, email}'",
		"timeout":     120000,
		"description": "scan target",
	}
	// About 64 KB of code that mentions none of the seeded rules' words.
	benchWrite64K = map[string]any{
		"file_path": "/work/exploit.py",
		"content":   strings.Repeat("def handler(request):\n    payload = request.json()\n    return {\"status\": \"ok\", \"items\": [x for x in payload]}\n", 64*1024/96),
	}
	// About 64 KB of code that mentions several of those words without matching any rule, so their
	// regexes still run over the whole text.
	benchWrite64KWords = map[string]any{
		"file_path": "/work/report.py",
		"content":   strings.Repeat("frame = frame.dropna()  # transform the form data\nresp = session.get(url + '/items')  # curl-like\n", 64*1024/100),
	}
)

func seededOnly(tb testing.TB) []compiledRule {
	var out []compiledRule
	for i, p := range seededPatterns(tb) {
		out = append(out, compileForTest(db.InterceptRule{ID: int64(i + 1), Name: "seed", Enabled: true, MatchTarget: "tool_input", MatchType: "regex", Pattern: p, Action: "deny"}))
	}
	return out
}

func benchMatch(b *testing.B, tool string, v map[string]any) {
	input, err := json.Marshal(v)
	if err != nil {
		b.Fatal(err)
	}
	ic := testInterceptor(seededOnly(b))
	call := func() {
		if dec, m := ic.Match(tool, input); m {
			b.Fatalf("unexpected match: %+v", dec)
		}
	}
	for range 5 {
		call()
	}
	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	for b.Loop() {
		call()
	}
}

func BenchmarkMatchSmallBash(b *testing.B)     { benchMatch(b, "Bash", benchSmallBash) }
func BenchmarkMatchWrite64K(b *testing.B)      { benchMatch(b, "Write", benchWrite64K) }
func BenchmarkMatchWrite64KWords(b *testing.B) { benchMatch(b, "Write", benchWrite64KWords) }
