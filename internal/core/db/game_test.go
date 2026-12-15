package db

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/defense/game"
)

func openGameTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	// Snapshot existing game_progress row so test mutations never pollute shared dev DB.
	var hadProgress bool
	var prevProg []byte
	err = d.QueryRow(`SELECT progress_json FROM game_progress WHERE profile_key=$1`, defaultGameProfileKey).Scan(&prevProg)
	if err == nil {
		hadProgress = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("snapshot game_progress: %v", err)
	}
	t.Cleanup(func() {
		if hadProgress {
			_, _ = d.Exec(
				`INSERT INTO game_progress(profile_key, progress_json, updated_at)
				 VALUES ($1, $2::jsonb, clock_timestamp())
				 ON CONFLICT (profile_key) DO UPDATE SET progress_json=EXCLUDED.progress_json, updated_at=clock_timestamp()`,
				defaultGameProfileKey, prevProg,
			)
		} else {
			_, _ = d.Exec(`DELETE FROM game_progress WHERE profile_key=$1`, defaultGameProfileKey)
		}
	})
	return d
}

func TestGameRunPersistenceAndConcurrentMutateSerialization(t *testing.T) {
	d := openGameTestDB(t)
	ctx := context.Background()

	progBefore, err := d.GetGameProgress(ctx)
	if err != nil {
		t.Fatalf("GetGameProgress before: %v", err)
	}
	st, err := game.NewRun("stage-1", progBefore)
	if err != nil {
		t.Fatalf("NewRun: %v", err)
	}
	saved, err := d.CreateGameRun(ctx, st)
	if err != nil {
		t.Fatalf("CreateGameRun: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM game_runs WHERE id=$1`, saved.RunID)
	})

	loaded, err := d.GetGameRun(ctx, saved.RunID)
	if err != nil {
		t.Fatalf("GetGameRun: %v", err)
	}
	if loaded.RunID != saved.RunID || loaded.AP != game.DefaultAP {
		t.Fatalf("unexpected loaded run: id=%d ap=%d", loaded.RunID, loaded.AP)
	}

	// 1. Concurrent 2-AP mutations against a 3-AP turn must serialize via SELECT ... FOR UPDATE:
	//    strictly 1 succeeds and 1 fails with ErrInsufficientAP (no double-spend).
	var wg sync.WaitGroup
	errs := make([]error, 2)
	targets := []string{"sess-ops", "sess-billing"}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, errs[idx] = d.MutateGameRun(ctx, saved.RunID, func(run *game.RunState) error {
				return game.ApplyAction(run, game.ActionRequest{
					Action:   game.ActionShadowMirror,
					TargetID: targets[idx],
				})
			})
		}(i)
	}
	wg.Wait()

	okCnt, apErrCnt := 0, 0
	for _, e := range errs {
		switch {
		case e == nil:
			okCnt++
		case errors.Is(e, game.ErrInsufficientAP):
			apErrCnt++
		default:
			t.Fatalf("unexpected concurrent AP error: %v", e)
		}
	}
	if okCnt != 1 || apErrCnt != 1 {
		t.Fatalf("expected 1 success and 1 ErrInsufficientAP under PG FOR UPDATE, got errs=%v", errs)
	}
	afterAP, err := d.GetGameRun(ctx, saved.RunID)
	if err != nil {
		t.Fatalf("GetGameRun after AP race: %v", err)
	}
	if afterAP.AP != 1 {
		t.Fatalf("persisted AP after 1 successful 2-AP action = %d, want 1", afterAP.AP)
	}

	// 2. Concurrent run completion must serialize and increment game_progress strictly once.
	finishErrs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, finishErrs[idx] = d.MutateGameRun(ctx, saved.RunID, func(run *game.RunState) error {
				return game.ApplyAction(run, game.ActionRequest{
					Action:  game.ActionAbsoluteICE,
					Confirm: "LOCKDOWN",
				})
			})
		}(i)
	}
	wg.Wait()

	finOK, finDoneErr := 0, 0
	for _, e := range finishErrs {
		switch {
		case e == nil:
			finOK++
		case errors.Is(e, game.ErrRunFinished):
			finDoneErr++
		default:
			t.Fatalf("unexpected concurrent finish error: %v", e)
		}
	}
	if finOK != 1 || finDoneErr != 1 {
		t.Fatalf("expected 1 success and 1 ErrRunFinished on concurrent finish, got errs=%v", finishErrs)
	}

	progAfter, err := d.GetGameProgress(ctx)
	if err != nil {
		t.Fatalf("GetGameProgress after: %v", err)
	}
	if progAfter.TotalRuns != progBefore.TotalRuns+1 || progAfter.TotalClears != progBefore.TotalClears+1 {
		t.Fatalf("progress double-counted or missed: before=(%d,%d) after=(%d,%d)",
			progBefore.TotalRuns, progBefore.TotalClears, progAfter.TotalRuns, progAfter.TotalClears)
	}

	items, err := d.ListGameHistory(ctx, 10)
	if err != nil {
		t.Fatalf("ListGameHistory: %v", err)
	}
	found := false
	for _, it := range items {
		if it.ID == saved.RunID && it.FinishedAt != nil && it.Outcome == string(game.OutcomeAbsoluteSurvival) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("finished run %d not found in ListGameHistory: %+v", saved.RunID, items)
	}
}

func TestCreateGameRunEnforcesActiveRunLimit(t *testing.T) {
	d := openGameTestDB(t)
	ctx := context.Background()

	var existingActive int
	if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM game_runs WHERE status=$1`, string(game.StatusActive)).Scan(&existingActive); err != nil {
		t.Fatalf("count active runs: %v", err)
	}
	toCreate := MaxActiveGameRuns - existingActive
	if toCreate < 1 {
		t.Skipf("already %d active runs in shared DB (limit %d)", existingActive, MaxActiveGameRuns)
	}

	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = d.Exec(`DELETE FROM game_runs WHERE id=$1`, id)
		}
	})

	prog := game.DefaultProgress()
	for i := 0; i < toCreate; i++ {
		st, err := game.NewRun("stage-1", prog)
		if err != nil {
			t.Fatalf("NewRun %d: %v", i, err)
		}
		saved, err := d.CreateGameRun(ctx, st)
		if err != nil {
			t.Fatalf("CreateGameRun %d/%d: %v", i+1, toCreate, err)
		}
		createdIDs = append(createdIDs, saved.RunID)
	}

	// Next active run must be rejected with ErrTooManyActiveGameRuns.
	overflow, err := game.NewRun("stage-1", prog)
	if err != nil {
		t.Fatalf("NewRun overflow: %v", err)
	}
	if _, err := d.CreateGameRun(ctx, overflow); !errors.Is(err, ErrTooManyActiveGameRuns) {
		t.Fatalf("expected ErrTooManyActiveGameRuns at limit %d, got %v", MaxActiveGameRuns, err)
	}

	// Finishing one active run frees a slot so creating another succeeds.
	if _, _, err := d.MutateGameRun(ctx, createdIDs[0], func(run *game.RunState) error {
		return game.ApplyAction(run, game.ActionRequest{Action: game.ActionAbsoluteICE, Confirm: "LOCKDOWN"})
	}); err != nil {
		t.Fatalf("finish run %d: %v", createdIDs[0], err)
	}
	stAfter, err := game.NewRun("stage-1", prog)
	if err != nil {
		t.Fatalf("NewRun after finish: %v", err)
	}
	savedAfter, err := d.CreateGameRun(ctx, stAfter)
	if err != nil {
		t.Fatalf("CreateGameRun after freeing 1 slot: %v", err)
	}
	createdIDs = append(createdIDs, savedAfter.RunID)
}
