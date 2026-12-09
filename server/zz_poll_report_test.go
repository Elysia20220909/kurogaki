package server

// TEMPORARY: prints the fixed polling scenario's measurements in the CI log.
// The go job shows a package's output only when the package fails, so this
// file is removed again once the numbers have been recorded in the PR.

import (
	"fmt"
	"testing"
)

func TestZZPollReport(t *testing.T) {
	f := newPollFixture(t)
	seedPollScenario(t, f)
	fmt.Println("POLLREPORT path | status(conditional) | bytes(full) | statements full/conditional | full p50/p95 | conditional p50/p95")
	for _, path := range f.polledPaths() {
		f.waitQuiet()
		start := f.queries.len()
		full := f.request(path, "", true)
		fullSQL := len(f.queries.since(start))
		f.waitQuiet()
		start = f.queries.len()
		cond := f.request(path, full.Header().Get("ETag"), true)
		condSQL := len(f.queries.since(start))
		fp50, fp95 := pollLatency(f, path, false, 20, 200)
		cp50, cp95 := pollLatency(f, path, true, 20, 200)
		fmt.Printf("POLLREPORT %s | %d | %d | %d/%d | %v/%v | %v/%v\n",
			path, cond.Code, full.Body.Len(), fullSQL, condSQL, fp50, fp95, cp50, cp95)
	}
}
