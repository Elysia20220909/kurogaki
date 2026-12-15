package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// PR #18 (a4e980c): updateApply accepts ONLY when target matches the confirmed
// cached release tag verbatim, and apply/rollback operations are strictly mutually
// exclusive (including after staging succeeds while waiting to restart).

func waitHubIdle(t *testing.T, hub *updateHub) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, running := hub.snapshot(); !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpdateApplyTargetConfirmationProperty(t *testing.T) {
	prevCache, prevHub, prevVer := relCache, updHub, BuildVersion
	t.Cleanup(func() {
		waitHubIdle(t, updHub)
		relCache, updHub, BuildVersion = prevCache, prevHub, prevVer
	})

	s := &Server{m: &Manager{}, ctx: context.Background()}
	cfg := &quick.Config{
		MaxCount: 150,
		Rand:     rand.New(rand.NewSource(1802)),
	}
	prop := func(major, minor, patch uint8, mode uint8) bool {
		// Current is always 0.0.1; latest is strictly newer v(major+1).minor.patch.
		BuildVersion = "0.0.1"
		latestTag := fmt.Sprintf("v%d.%d.%d", int(major%20)+1, minor%20, patch%20)
		// Assets intentionally empty so if Stage ever runs it fails cleanly without network/disk changes.
		latest := &selfupdate.Release{TagName: latestTag}
		relCache = &releaseCache{fetch: func(context.Context, *http.Client) (*selfupdate.Release, error) {
			return latest, nil
		}}
		updHub = &updateHub{cur: updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1}}

		var body string
		wantAccept := false
		switch mode % 6 {
		case 0: // Empty body
			body = ""
		case 1: // Missing target field
			body = `{}`
		case 2: // Invalid / non-semver target
			body = `{"target":"not-a-version"}`
		case 3: // Different semver tag (bump patch)
			other := fmt.Sprintf("v%d.%d.%d", int(major%20)+1, minor%20, (int(patch%20) + 1))
			raw, _ := json.Marshal(map[string]string{"target": other})
			body = string(raw)
		case 4: // Missing leading "v" (comparable version, but NOT exact tag match)
			raw, _ := json.Marshal(map[string]string{"target": strings.TrimPrefix(latestTag, "v")})
			body = string(raw)
		default: // Exact match with confirmed tag
			raw, _ := json.Marshal(map[string]string{"target": latestTag})
			body = string(raw)
			wantAccept = true
		}

		rec := httptest.NewRecorder()
		s.updateApply(rec, httptest.NewRequest(http.MethodPost, "/api/update/apply", strings.NewReader(body)))

		if wantAccept {
			waitHubIdle(t, updHub)
			if rec.Code != http.StatusAccepted {
				t.Logf("exact target %q rejected: status=%d body=%s", latestTag, rec.Code, rec.Body.String())
				return false
			}
			return true
		}

		// Must be rejected without starting an update.
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
			waitHubIdle(t, updHub)
			t.Logf("unconfirmed apply (latest=%q body=%q) got status=%d, want 400 or 409", latestTag, body, rec.Code)
			return false
		}
		if prog, running := updHub.snapshot(); running || prog.Phase != selfupdate.PhaseIdle {
			waitHubIdle(t, updHub)
			t.Logf("unconfirmed apply modified hub state: running=%v prog=%+v", running, prog)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateApplyAndRollbackMutualExclusionProperty(t *testing.T) {
	prevCache, prevHub, prevVer := relCache, updHub, BuildVersion
	t.Cleanup(func() { relCache, updHub, BuildVersion = prevCache, prevHub, prevVer })

	BuildVersion = "1.0.0"
	relCache = &releaseCache{fetch: func(context.Context, *http.Client) (*selfupdate.Release, error) {
		return &selfupdate.Release{TagName: "v1.2.0"}, nil
	}}
	s := &Server{m: &Manager{}, ctx: context.Background()}

	cfg := &quick.Config{
		MaxCount: 150,
		Rand:     rand.New(rand.NewSource(1803)),
	}
	prop := func(seed int64, nWorkers uint8, stageSucceeds bool) bool {
		rng := rand.New(rand.NewSource(seed))
		k := 2 + int(nWorkers%10)
		updHub = &updateHub{cur: updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1}}

		// Launch k concurrent contenders mixing apply ("v1.2.0") and rollback ("").
		versions := make([]string, k)
		for i := range k {
			if rng.Intn(2) == 0 {
				versions[i] = fmt.Sprintf("v1.2.%d", i)
			} else {
				versions[i] = ""
			}
		}

		start := make(chan struct{})
		var winners atomic.Int32
		var wg sync.WaitGroup
		for i := range k {
			ver := versions[i]
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if updHub.begin(ver) {
					winners.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if winners.Load() != 1 {
			t.Logf("concurrent begin winners = %d, want exactly 1 (k=%d)", winners.Load(), k)
			return false
		}

		// While reserved, BOTH updateApply and updateRollback must return 409 Conflict.
		for _, tc := range []struct {
			name string
			fn   func(http.ResponseWriter, *http.Request)
			body string
		}{
			{"apply", s.updateApply, `{"target":"v1.2.0"}`},
			{"rollback", s.updateRollback, ``},
		} {
			rec := httptest.NewRecorder()
			tc.fn(rec, httptest.NewRequest(http.MethodPost, "/api/update/"+tc.name, strings.NewReader(tc.body)))
			if rec.Code != http.StatusConflict {
				t.Logf("%s while reserved got %d, want 409", tc.name, rec.Code)
				return false
			}
		}

		if stageSucceeds {
			// After staging succeeds (finish(nil)), the reservation MUST remain held until process exit!
			updHub.finish(nil)
			if prog, running := updHub.snapshot(); !running || prog.Phase != selfupdate.PhaseStaged {
				t.Logf("after finish(nil): running=%v phase=%v, want running=true staged", running, prog.Phase)
				return false
			}
			// Neither apply nor rollback may slip in during the post-stage restart window.
			for _, tc := range []struct {
				name string
				fn   func(http.ResponseWriter, *http.Request)
				body string
			}{
				{"apply-after-staged", s.updateApply, `{"target":"v1.2.0"}`},
				{"rollback-after-staged", s.updateRollback, ``},
			} {
				rec := httptest.NewRecorder()
				tc.fn(rec, httptest.NewRequest(http.MethodPost, "/api/update/x", strings.NewReader(tc.body)))
				if rec.Code != http.StatusConflict {
					t.Logf("%s got %d, want 409", tc.name, rec.Code)
					return false
				}
			}
		} else {
			// After a failed operation (finish(err)), reservation is released and exactly one retry can proceed.
			updHub.finish(errors.New("simulated failure"))
			if _, running := updHub.snapshot(); running {
				t.Log("after finish(err), reservation remained stuck")
				return false
			}
			if !updHub.begin("v1.2.0") {
				t.Log("retry after finish(err) failed to acquire reservation")
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
