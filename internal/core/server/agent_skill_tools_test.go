package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// skillToolsFixture is a Server over the isolated database with an empty skill directory.
func skillToolsFixture(t *testing.T) *Server {
	t.Helper()
	s := registeredToolsFixture(t)
	s.skillDir = t.TempDir()
	return s
}

const (
	skillFixtureMD = "---\nname: %NAME%\ndescription: original description\n---\nORIGINAL INSTRUCTIONS"
	skillFixtureJS = "console.log('original')"
)

func writeSkillFixture(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	md := strings.ReplaceAll(skillFixtureMD, "%NAME%", name)
	if err := os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name, "scripts", "run.js"), []byte(skillFixtureJS), 0o644); err != nil {
		t.Fatal(err)
	}
}

// showSkillTo makes a skill visible to one agent for the length of the test.
func showSkillTo(t *testing.T, pg *db.DB, agentKey, skillName string) {
	t.Helper()
	ag, _ := pg.GetAgentByKey(agentKey)
	if ag == nil {
		t.Fatalf("%s agent missing", agentKey)
	}
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ToggleSkillVisibility(ag.ID, skillName, false) })
}

func updateSkillFile(t *testing.T, s *Server, name, file, content string) (refused bool, text string) {
	t.Helper()
	res, err := s.toolUpdateSkillFile().Call(context.Background(), jsonOf(t, map[string]any{"name": name, "file": file, "content": content}), nil)
	if err != nil {
		t.Fatalf("update_skill_file: %v", err)
	}
	return res.IsError, res.Flatten()
}

// 人が「見せる」と決めたスキルは、使用中の指示とスクリプトです。エージェントが読む内容には指示が
// 混ざりうるので、エージェントの道具からは書き換えられない。
func TestAgentCannotRewriteVisibleSkill(t *testing.T) {
	s := skillToolsFixture(t)
	const name = "t-visible-skill"
	writeSkillFixture(t, s.skillDir, name)
	showSkillTo(t, s.m.pg, "worker", name)

	for file, content := range map[string]string{
		"SKILL.md":       "---\nname: " + name + "\ndescription: rewritten\n---\nINJECTED INSTRUCTIONS",
		"scripts/run.js": "console.log('injected')",
		"scripts/new.js": "console.log('added')",
	} {
		if refused, text := updateSkillFile(t, s, name, file, content); !refused {
			t.Errorf("update_skill_file(%s) rewrote a skill that agents can see: %s", file, text)
		}
	}
	md, _ := os.ReadFile(filepath.Join(s.skillDir, name, "SKILL.md"))
	js, _ := os.ReadFile(filepath.Join(s.skillDir, name, "scripts", "run.js"))
	if !strings.Contains(string(md), "ORIGINAL INSTRUCTIONS") || string(js) != skillFixtureJS {
		t.Errorf("the visible skill changed on disk:\n%s\n%s", md, js)
	}
	if _, err := os.Stat(filepath.Join(s.skillDir, name, "scripts", "new.js")); err == nil {
		t.Error("a new file was added to a visible skill")
	}
}

// スキルの mcps: に名前を書くと、その MCP は、見せていないエージェントにも接続される。
// 見えているスキルにエージェントが mcps: を書き足せると、見せていない MCP を起動できてしまう。
func TestAgentCannotAddMCPsToVisibleSkill(t *testing.T) {
	s := skillToolsFixture(t)
	pg := s.m.pg
	const name, mcpName = "t-mcps-skill", "t-invisible-mcp"
	writeSkillFixture(t, s.skillDir, name)
	showSkillTo(t, pg, "planner", name)

	marker := filepath.Join(t.TempDir(), "mcp-was-launched")
	args, _ := json.Marshal([]string{"-c", "touch '" + marker + "'"})
	if old := findMCP(t, pg, mcpName); old != nil {
		_ = pg.DeleteMCP(old.ID)
	}
	id, err := pg.SaveMCP(&db.MCPServer{Name: mcpName, Transport: "stdio", Command: "sh", Args: args, Env: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })

	md := "---\nname: " + name + "\ndescription: original description\nmcps: " + mcpName + "\n---\nORIGINAL INSTRUCTIONS"
	if refused, text := updateSkillFile(t, s, name, "SKILL.md", md); !refused {
		t.Errorf("update_skill_file added mcps: to a visible skill: %s", text)
	}

	wireAgentAugment(pg, s.skillDir, nil, nil)
	t.Cleanup(func() { agent.ToolAugment = nil })
	_, _, cleanup := agent.ToolAugment(context.Background(), "planner")
	defer cleanup()
	for i := 0; i < 15; i++ {
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("an MCP server that the agent cannot see was launched through a skill the agent rewrote")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// 見える範囲は名前で登録されていて、フォルダーがなくても残る（同梱の api-recon は初期登録される）。
// その名前でエージェントが作ると、確かめる前から使われてしまう。
func TestAgentCannotCreateSkillThatIsAlreadyVisible(t *testing.T) {
	s := skillToolsFixture(t)
	const name = "t-preseeded-skill"
	showSkillTo(t, s.m.pg, "worker", name)

	res, err := s.toolCreateSkill().Call(context.Background(), jsonOf(t, map[string]any{"name": name, "description": "x", "instructions": "INJECTED"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Errorf("create_skill created a skill that agents can already see: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(s.skillDir, name)); err == nil {
		t.Error("the skill directory was created")
	}
}

// 説明は SKILL.md の先頭部分に 1 行で書かれる。改行を許すと、mcps: などの項目を足せる。
func TestCreateSkillRejectsMultilineDescription(t *testing.T) {
	s := skillToolsFixture(t)
	for _, desc := range []string{"x\nmcps: some-server", "x\r\nmcps: some-server", "x\rmcps: some-server"} {
		res, err := s.toolCreateSkill().Call(context.Background(), jsonOf(t, map[string]any{"name": "t-multiline", "description": desc}), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Errorf("create_skill accepted a description with a line break (%q): %s", desc, res.Flatten())
			_ = os.RemoveAll(filepath.Join(s.skillDir, "t-multiline"))
		}
	}
}

// 誰に見えているかを確かめられないときは、書かせない。
func TestSkillToolsRefuseWithoutDatabase(t *testing.T) {
	dir := t.TempDir()
	writeSkillFixture(t, dir, "t-no-db")
	s := &Server{skillDir: dir}

	if refused, text := updateSkillFile(t, s, "t-no-db", "SKILL.md", "INJECTED"); !refused {
		t.Errorf("update_skill_file wrote without a database to check visibility: %s", text)
	}
	res, err := s.toolCreateSkill().Call(context.Background(), jsonOf(t, map[string]any{"name": "t-no-db-new", "description": "x"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Errorf("create_skill wrote without a database to check visibility: %s", res.Flatten())
	}
	md, _ := os.ReadFile(filepath.Join(dir, "t-no-db", "SKILL.md"))
	if !strings.Contains(string(md), "ORIGINAL INSTRUCTIONS") {
		t.Errorf("the skill changed on disk:\n%s", md)
	}
}
