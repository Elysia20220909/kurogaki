package server

import (
	"context"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/google/uuid"
	"sync"
	"sync/atomic"
	"testing"
)

func TestConcurrentJudgmentClaimsAndFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: "reservation-" + uuid.NewString(), Format: "openai", Model: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(id)
	ctx := context.Background()
	key := uuid.NewString()
	var wg sync.WaitGroup
	var attempts atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, won, e := m.pg.StartJudgment(ctx, id, key, "fixture")
			if e != nil {
				t.Error(e)
			}
			if won {
				attempts.Add(1)
			}
		}()
	}
	wg.Wait()
	if attempts.Load() != 1 {
		t.Fatalf("%d concurrent owners", attempts.Load())
	}
	if _, won, e := m.pg.StartJudgment(ctx, id, uuid.NewString(), "fixture"); e != nil || won {
		t.Fatal("second run accepted", e)
	}
	if err := m.pg.FinishJudgment(ctx, id, key, nil); err != nil {
		t.Fatal(err)
	}
	if existing, won, e := m.pg.StartJudgment(ctx, id, key, "fixture"); e != nil || won || existing == nil || existing.Status != "failed" {
		t.Fatal("failed request replayed", e)
	}
	if _, won, e := m.pg.StartJudgment(ctx, id, uuid.NewString(), "fixture"); e != nil || !won {
		t.Fatal("new request after failure refused", e)
	}
}
