package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// PR #79 (PG-backed property): Any skill visible to any agent cannot be created
// or modified through create_skill / update_skill_file.

func TestAgentSkillVisibleRefusalPropertyPG(t *testing.T) {
	s := skillToolsFixture(t)
	rng := rand.New(rand.NewSource(7902))
	agents := []string{"worker", "planner"}

	for i := range 10 {
		name := fmt.Sprintf("pbt-vis-%d-%d", i, rng.Intn(10000))
		ag := agents[rng.Intn(len(agents))]
		showSkillTo(t, s.m.pg, ag, name)

		// create_skill must refuse when skill is already visible.
		inCreate, _ := json.Marshal(map[string]string{
			"name":        name,
			"description": "single line",
		})
		res, err := s.toolCreateSkill().Call(context.Background(), inCreate, nil)
		if err != nil || !res.IsError {
			t.Fatalf("create_skill allowed visible skill %q (agent=%s): err=%v res=%+v", name, ag, err, res)
		}

		// Plant on disk and verify update_skill_file also refuses without modifying disk.
		writeSkillFixture(t, s.skillDir, name)
		refused, text := updateSkillFile(t, s, name, "SKILL.md", "INJECTED")
		if !refused {
			t.Fatalf("update_skill_file rewrote visible skill %q: %s", name, text)
		}
		if got, err := os.ReadFile(filepath.Join(s.skillDir, name, "SKILL.md")); err != nil || string(got) == "INJECTED" {
			t.Fatalf("visible skill %q modified on disk", name)
		}
	}
}
