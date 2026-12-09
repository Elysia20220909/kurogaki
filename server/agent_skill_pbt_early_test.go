package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"testing/quick"
)

// PR #79 (afd1f67, pre-fix compatible via toolCreateSkill & toolUpdateSkillFile):
// 1. Without a database to check visibility (s.m == nil or s.m.pg == nil), BOTH
//    create_skill and update_skill_file refuse every write and leave disk untouched.
// 2. create_skill refuses any description containing \r or \n at any position.

func genValidSkillName(rng *rand.Rand) string {
	chars := "abcdefghijklmnopqrstuvwxyz0123456789-"
	n := 3 + rng.Intn(16)
	b := make([]byte, n)
	b[0] = byte('a' + rng.Intn(26))
	for i := 1; i < n; i++ {
		b[i] = chars[rng.Intn(len(chars))]
	}
	return string(b)
}

func TestAgentSkillToolsFailClosedAndRejectMultilineDescProperty(t *testing.T) {
	breaks := []string{"\n", "\r", "\r\n"}
	cfg := &quick.Config{
		MaxCount: 60,
		Rand:     rand.New(rand.NewSource(7901)),
	}
	prop := func(seed int64, breakIdx uint8, nilManager bool) bool {
		rng := rand.New(rand.NewSource(seed))
		dir := t.TempDir()
		name := genValidSkillName(rng)

		var s *Server
		if nilManager {
			s = &Server{skillDir: dir}
		} else {
			s = &Server{skillDir: dir, m: &Manager{}}
		}

		// 1. create_skill with \r or \n anywhere in description must be refused and create nothing.
		prefix := fmt.Sprintf("desc-%d", rng.Intn(1000))
		suffix := fmt.Sprintf("mcps: evil-%d", rng.Intn(1000))
		brk := breaks[int(breakIdx)%len(breaks)]
		var badDesc string
		switch rng.Intn(3) {
		case 0:
			badDesc = brk + prefix
		case 1:
			badDesc = prefix + brk + suffix
		default:
			badDesc = prefix + brk
		}
		inCreateBad, _ := json.Marshal(map[string]string{
			"name":         name,
			"description":  badDesc,
			"instructions": "body",
		})
		res, err := s.toolCreateSkill().Call(context.Background(), inCreateBad, nil)
		if err != nil || !res.IsError {
			t.Logf("create_skill accepted multiline desc %q: err=%v res=%+v", badDesc, err, res)
			return false
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Logf("create_skill created dir for rejected multiline desc %q", badDesc)
			return false
		}

		// 2. create_skill with single-line description without DB must refuse (fail closed).
		inCreateGood, _ := json.Marshal(map[string]string{
			"name":         name,
			"description":  "single line description",
			"instructions": "body",
		})
		res, err = s.toolCreateSkill().Call(context.Background(), inCreateGood, nil)
		if err != nil || !res.IsError {
			t.Logf("create_skill succeeded without database for %q: err=%v res=%+v", name, err, res)
			return false
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Logf("create_skill created dir %q without database", name)
			return false
		}

		// 3. update_skill_file on an existing skill without DB must refuse and keep content intact.
		orig := fmt.Sprintf("---\nname: %s\ndescription: orig\n---\nORIGINAL-%d", name, rng.Intn(10000))
		skillDir := filepath.Join(dir, name)
		if err := os.MkdirAll(skillDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mdPath := filepath.Join(skillDir, "SKILL.md")
		if err := os.WriteFile(mdPath, []byte(orig), 0o644); err != nil {
			t.Fatal(err)
		}

		fileArg := "SKILL.md"
		if rng.Intn(2) == 1 {
			fileArg = fmt.Sprintf("scripts/run%d.py", rng.Intn(100))
		}
		inUpdate, _ := json.Marshal(map[string]string{
			"name":    name,
			"file":    fileArg,
			"content": "INJECTED",
		})
		res, err = s.toolUpdateSkillFile().Call(context.Background(), inUpdate, nil)
		if err != nil || !res.IsError {
			t.Logf("update_skill_file(%q, %q) succeeded without database: err=%v res=%+v", name, fileArg, err, res)
			return false
		}
		got, err := os.ReadFile(mdPath)
		if err != nil || string(got) != orig {
			t.Logf("SKILL.md changed on disk: err=%v got=%q", err, string(got))
			return false
		}
		if fileArg != "SKILL.md" {
			if _, err := os.Stat(filepath.Join(skillDir, fileArg)); err == nil {
				t.Logf("new file %q created without database", fileArg)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
