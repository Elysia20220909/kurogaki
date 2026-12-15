package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// When the gate's rules cannot be read, the gate cannot judge, so insert_assets must refuse the
// whole call instead of treating every asset as allowed.
func TestInsertAssetsRefusesWhenGateRulesUnreadable(t *testing.T) {
	d := testDB(t)
	store, companies := d.Assets(), d.Companies()
	d.Close() // every later read fails, including the gate's rules

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(store, companies)
	raw, _ := json.Marshal(map[string]any{"assets": []any{
		map[string]any{"type": "subdomain", "domain": "gate-unreadable.example.test"},
	}})
	res, err := ts.insertAssets().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Flatten(); !res.IsError || !strings.Contains(text, "资产拦截校验失败") {
		t.Fatalf("want a gate refusal, got IsError=%v: %s", res.IsError, text)
	}
}

// A task may only test what a person allowed. Without an enabled allow rule the gate refuses the
// whole call; with one, only assets the rule matches are registered.
func TestInsertAssetsNeedsTaskAllowRule(t *testing.T) {
	d := testDB(t)
	// t.Cleanup, not defer: the helper below registers its deletes with t.Cleanup, and those run
	// after every defer, so a deferred Close would make them fail on a closed DB.
	t.Cleanup(func() { _ = d.Close() })
	defer d.Exec(`DELETE FROM assets WHERE domain LIKE '%gate-test.example'`)
	newTask := func(rules ...db.TaskInterceptRuleInput) *ToolSet {
		t.Helper()
		task, err := d.CreateTaskWithOptions("allow-rule gate", "goal", db.TaskCreateOptions{InterceptRules: rules})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.DeleteTask(task.ID) })
		ts := NewToolSet(nil, "")
		ts.SetAssetStore(d.Assets(), d.Companies())
		ts.SetTaskID(task.ID)
		return ts
	}
	subdomains := func(domains ...string) json.RawMessage {
		items := make([]any, len(domains))
		for i, domain := range domains {
			items[i] = map[string]any{"type": "subdomain", "domain": domain}
		}
		raw, _ := json.Marshal(map[string]any{"assets": items})
		return raw
	}
	allow := db.TaskInterceptRuleInput{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: "allowed.gate-test.example"}
	disabled := allow
	disabled.Enabled = false

	for name, ts := range map[string]*ToolSet{"no rules": newTask(), "allow rule disabled": newTask(disabled)} {
		res, err := ts.insertAssets().Call(context.Background(), subdomains("a.allowed.gate-test.example"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if text := res.Flatten(); !res.IsError || !strings.Contains(text, "允许(白名单)规则") {
			t.Errorf("%s: want a refusal naming the missing allow rule, got IsError=%v: %s", name, res.IsError, text)
		}
	}

	out := callInsertAssets(t, newTask(allow), json.RawMessage(subdomains("a.allowed.gate-test.example", "other.gate-test.example")))
	results, _ := out["results"].([]any)
	errs, _ := out["errors"].([]any)
	if len(results) != 1 || len(errs) != 1 {
		t.Fatalf("want 1 registered and 1 refused, got %v", out)
	}
}
