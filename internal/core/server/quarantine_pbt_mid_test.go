package server

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"testing/quick"

	pgdb "github.com/Elysia20220909/liminwall/internal/core/db"
)

// PR #149: restoreQuarantine と quarantineSummary の性質。
// - readErr != nil のときは、保存マップの内容にかかわらずすべてのタスクが必ず隔離される
//   （保存済み ID がマップに含まれていればその理由・区分を保ち、なければ record_unreadable で隔離）
// - readErr == nil のときは、保存された ID のみが隔離され、未保存 ID は隔離されない
// - quarantineSummary(nil) != quarantineSummary(err) が任意の非 nil エラー err で成り立つ

type pbtRestoreQuarantineCase struct {
	Stored    map[int64]pgdb.TaskQuarantine
	TaskIDs   []int64
	HasErr    bool
	ErrDetail string
}

func (pbtRestoreQuarantineCase) Generate(r *rand.Rand, _ int) reflect.Value {
	tools := []string{"Bash", "WebFetch", "containment", "delete_assets_by_host", ""}
	var stored map[int64]pgdb.TaskQuarantine
	switch r.Intn(5) {
	case 0:
		stored = nil
	case 1:
		stored = map[int64]pgdb.TaskQuarantine{}
	default:
		n := 1 + r.Intn(6)
		stored = make(map[int64]pgdb.TaskQuarantine, n)
		for i := 0; i < n; i++ {
			id := int64(r.Intn(20)) - 2
			stored[id] = pgdb.TaskQuarantine{
				Tool:   tools[r.Intn(len(tools))],
				Reason: fmt.Sprintf("reason-%d-%d", id, r.Intn(1000)),
			}
		}
	}

	taskCount := 1 + r.Intn(10)
	ids := make([]int64, taskCount)
	for i := range ids {
		ids[i] = int64(r.Intn(24)) - 2
	}

	return reflect.ValueOf(pbtRestoreQuarantineCase{
		Stored:    stored,
		TaskIDs:   ids,
		HasErr:    r.Intn(2) == 1,
		ErrDetail: fmt.Sprintf("db error %d", r.Intn(1000)),
	})
}

func TestRestoreQuarantinePropertiesPBT(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(14901)),
	}
	prop := func(tc pbtRestoreQuarantineCase) bool {
		var readErr error
		if tc.HasErr {
			readErr = errors.New(tc.ErrDetail)
		}

		for _, id := range tc.TaskIDs {
			task := &Task{}
			task.restoreQuarantine(id, tc.Stored, readErr)

			reason, quarantined := task.QuarantineReason()
			cause := task.QuarantineCause()
			saved, inStored := tc.Stored[id]

			if readErr != nil {
				// Fail-closed: EVERY task MUST be quarantined when readErr != nil.
				if !quarantined {
					t.Errorf("readErr!=nil failed to quarantine task id=%d (stored=%v)", id, tc.Stored)
					return false
				}
				if inStored {
					if reason != saved.Reason {
						t.Errorf("readErr!=nil replaced stored reason for id=%d: got=%q want=%q", id, reason, saved.Reason)
						return false
					}
					if wantCause := quarantineCategory(saved.Tool); cause != wantCause {
						t.Errorf("readErr!=nil wrong cause for stored id=%d: got=%q want=%q", id, cause, wantCause)
						return false
					}
				} else {
					if reason == "" {
						t.Errorf("readErr!=nil produced empty quarantine reason for unstored id=%d", id)
						return false
					}
					if cause != quarantineCauseRecordUnreadable {
						t.Errorf("readErr!=nil wrong cause for unstored id=%d: got=%q want=%q", id, cause, quarantineCauseRecordUnreadable)
						return false
					}
				}
			} else {
				// readErr == nil: ONLY saved IDs are quarantined.
				if quarantined != inStored {
					t.Errorf("readErr==nil id=%d: quarantined=%v, want %v (stored=%v)", id, quarantined, inStored, tc.Stored)
					return false
				}
				if inStored {
					if reason != saved.Reason {
						t.Errorf("readErr==nil id=%d: reason=%q, want %q", id, reason, saved.Reason)
						return false
					}
					if wantCause := quarantineCategory(saved.Tool); cause != wantCause {
						t.Errorf("readErr==nil id=%d: cause=%q, want %q", id, cause, wantCause)
						return false
					}
				} else if cause != "" {
					t.Errorf("readErr==nil unstored id=%d: unexpected cause %q", id, cause)
					return false
				}
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineSummaryPropertiesPBT(t *testing.T) {
	saved := quarantineSummary(nil)
	if saved == "" {
		t.Fatal("quarantineSummary(nil) must not be empty")
	}

	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(14902)),
	}
	prop := func(msg string, wrap bool) bool {
		err := errors.New(msg)
		if wrap {
			err = fmt.Errorf("persist failed: %w", err)
		}
		unsaved := quarantineSummary(err)
		if unsaved == "" {
			t.Errorf("quarantineSummary(%q) returned empty string", msg)
			return false
		}
		if unsaved == saved {
			t.Errorf("quarantineSummary(err=%q) == quarantineSummary(nil) == %q", msg, saved)
			return false
		}
		if !strings.Contains(unsaved, "保存できません") || !strings.Contains(unsaved, "再起動") {
			t.Errorf("quarantineSummary(%q) missing unsaved/restart warning: %q", msg, unsaved)
			return false
		}
		if strings.Contains(saved, "保存できません") {
			t.Errorf("quarantineSummary(nil) unexpectedly claims save failure: %q", saved)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
