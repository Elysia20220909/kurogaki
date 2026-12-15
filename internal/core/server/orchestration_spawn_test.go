package server

import (
	"errors"
	"strconv"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// spawn_task is called by an agent, which must not set its own boundary: the new task takes
// the parent task's rules, and without a parent that has an enabled allow rule it is refused.
func TestSpawnTaskRulesComeFromParent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	// t.Cleanup, not defer: the helper below registers its deletes with t.Cleanup, and those run
	// after every defer, so a deferred Close would make them fail on a closed DB.
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	parent := func(rules ...db.TaskInterceptRuleInput) string {
		t.Helper()
		task, err := m.pg.CreateTaskWithOptions("spawn parent", "goal", db.TaskCreateOptions{InterceptRules: rules})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.pg.DeleteTask(task.ID) })
		return strconv.FormatInt(task.ID, 10)
	}
	allow := db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "spawn.example.test"}
	block := db.TaskInterceptRuleInput{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "no.spawn.example.test"}

	for name, ref := range map[string]string{"no parent": "", "parent without allow rule": parent(block)} {
		if _, err := s.spawnTaskRules(ref); !errors.Is(err, db.ErrNoTaskAllowRules) {
			t.Errorf("%s: want ErrNoTaskAllowRules, got %v", name, err)
		}
	}

	rules, err := s.spawnTaskRules(parent(allow, block))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || !hasEnabledAllowRule(rules) {
		t.Fatalf("want the parent's allow and block rules, got %+v", rules)
	}
}
