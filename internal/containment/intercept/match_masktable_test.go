package intercept

import (
	"math"
	"reflect"
	"runtime"
	"testing"
)

// Match keeps one rule mask of pf.words words per input form, so its table grows with
// len(forms)*pf.words. Where that size passes maxBatchMaskWords, or would overflow int, Match
// must judge with the per-rule prefilters instead: without building the table, and with the
// decisions the reference loop gives.
func TestMatchSkipsOversizedMaskTable(t *testing.T) {
	rules := testRules(t)
	for _, tc := range []struct {
		name  string
		words int
	}{
		{"past the limit", maxBatchMaskWords + 1},
		{"size overflows int", math.MaxInt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ic := testInterceptor(rules)
			_, pf, err := ic.rulesWithPrefilter()
			if err != nil {
				t.Fatal(err)
			}
			if pf == nil || !pf.validAC {
				t.Fatal("the test rules should build a usable batch prefilter")
			}
			// Every input now needs a table past the limit, so only the per-rule path may judge it.
			pf.words = tc.words
			for _, tool := range []string{"Bash", "Write", "shell_send"} {
				for _, in := range matchCorpus() {
					var before, after runtime.MemStats
					runtime.ReadMemStats(&before)
					got, gotOK := ic.Match(tool, []byte(in))
					runtime.ReadMemStats(&after)
					if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
						t.Fatalf("%s %q: Match allocated %d bytes; it should not build the mask table", tool, in, grew)
					}
					want, wantOK := referenceMatch(rules, tool, []byte(in))
					if gotOK != wantOK || !reflect.DeepEqual(got, want) {
						t.Errorf("%s %q:\n got %v %+v\nwant %v %+v", tool, in, gotOK, got, wantOK, want)
					}
				}
			}
		})
	}
}
