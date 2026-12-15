package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// seededRmRf is the "[内置] 递归强制删除 rm -rf" pattern from db/db.go.
const seededRmRf = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`

func inputRule(typ, pattern string) compiledRule {
	r := compiledRule{InterceptRule: db.InterceptRule{MatchTarget: "tool_input", MatchType: typ, Pattern: pattern}}
	if typ == "regex" {
		r.re = regexp.MustCompile(pattern)
	}
	return r
}

// A tool_input rule judges the command that will run: writing it with JSON \u escapes must not
// get past the rule.
func TestRuleSeesThroughJSONEscapes(t *testing.T) {
	rules := map[string]compiledRule{
		"seeded regex": inputRule("regex", seededRmRf),
		"plain string": inputRule("string", "rm -rf"),
	}
	// Built from a rune so the escape reaches the matcher exactly as a model would send it.
	u := string(rune(92)) + "u00"
	for name, raw := range map[string]string{
		"plain":           `{"command":"rm -rf /tmp/demo"}`,
		"escaped r":       `{"command":"` + u + `72m -rf /tmp/demo"}`,
		"escaped m and r": `{"command":"r` + u + `6d -` + u + `72f /tmp/demo"}`,
		"nested value":    `{"steps":[{"run":"r` + u + `6d -rf /tmp/demo"}]}`,
	} {
		var decoded any
		if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
			t.Fatalf("%s: bad fixture: %v", name, err)
		}
		for ruleName, r := range rules {
			if !ruleMatches(r, "Bash", inputForms([]byte(raw))) {
				t.Errorf("%s rule missed %s input %s", ruleName, name, raw)
			}
		}
	}
}

// What matched or did not match before still does: the raw JSON stays one of the judged forms.
func TestRuleMatchingKeepsExistingResults(t *testing.T) {
	for _, c := range []struct {
		name string
		rule compiledRule
		tool string
		raw  string
		want bool
	}{
		{"unrelated command", inputRule("regex", seededRmRf), "Bash", `{"command":"ls -la /tmp"}`, false},
		{"pattern written against the raw quoting", inputRule("regex", `"command":"curl `), "Bash", `{"command":"curl https://example.test"}`, true},
		{"quote inside the command", inputRule("string", `echo \"hi\"`), "Bash", `{"command":"echo \"hi\""}`, true},
		{"the decoded command itself", inputRule("string", `echo "hi"`), "Bash", `{"command":"echo \"hi\""}`, true},
		{"input that is not JSON", inputRule("string", "rm -rf"), "Bash", `rm -rf /tmp/demo`, true},
		{"input that is not JSON, no hit", inputRule("string", "mkfs"), "Bash", `{"command":`, false},
		{"tool_name rules ignore the input", compiledRule{InterceptRule: db.InterceptRule{MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash"}}, "Read", `{"file_path":"Bash"}`, false},
	} {
		if got := ruleMatches(c.rule, c.tool, inputForms([]byte(c.raw))); got != c.want {
			t.Errorf("%s: matched = %v, want %v", c.name, got, c.want)
		}
	}
}

// ---------- fail closed (isolated PostgreSQL) ----------

func gateDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	// Registered first, so it runs after every cleanup that still needs the connection
	// (a deferred Close would run before them and leave test rules behind).
	t.Cleanup(func() { d.Close() })
	return d
}

var destructive = []byte(`{"command":"rm -rf /tmp/demo"}`)

// A gate that cannot read its rules refuses; it does not report "no rule matched".
func TestUnreadableRulesDeny(t *testing.T) {
	d := gateDB(t)
	ic := New(d)
	d.Close() // every read now fails
	if !ic.IsToolEnabled("Bash") {
		t.Error("with the settings unreadable, Bash left the gate")
	}
	dec, matched := ic.Match("Bash", destructive)
	if !matched || dec.Action != "deny" || dec.Message != msgRulesUnreadable {
		t.Errorf("Match = %+v matched=%v, want the rules-unreadable deny", dec, matched)
	}
}

// A corrupt enabled-tools setting falls back to the default set instead of gating nothing.
func TestCorruptEnabledToolsFallsBackToDefaults(t *testing.T) {
	d := gateDB(t)
	const key = "intercept_enabled_tools"
	prev, had, err := d.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(key, prev)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, key)
		}
	})
	if err := d.SetSetting(key, "{not json"); err != nil {
		t.Fatal(err)
	}
	ic := New(d)
	if !ic.IsToolEnabled("Bash") {
		t.Error("with a corrupt setting, Bash left the gate")
	}
	if ic.IsToolEnabled("Read") {
		t.Error("with a corrupt setting, a tool outside the default set entered the gate")
	}
	if dec, matched := ic.Match("Bash", destructive); !matched || dec.Action != "deny" {
		t.Errorf("the seeded rm -rf rule did not deny: %+v matched=%v", dec, matched)
	}
}

// A deny rule whose regex does not compile stops the gate (and names the rule in the log); a
// broken allow rule is only skipped, since dropping an allow cannot open anything.
func TestBrokenRegexRules(t *testing.T) {
	d := gateDB(t)
	add := func(name, action string) db.InterceptRule {
		t.Helper()
		// Written past the API, which refuses such a pattern when a rule is saved.
		r, err := d.CreateInterceptRule(name, "tool_name", "regex", "Bash(", action, "", 1000, true, false, 0, "deny")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.DeleteInterceptRule(r.ID); err != nil {
				t.Errorf("leaving a broken rule behind would stop other tests: %v", err)
			}
		})
		return r
	}

	add("test: broken allow", "allow")
	ic := New(d)
	if dec, matched := ic.Match("Bash", destructive); !matched || dec.Action != "deny" || dec.Message == msgRulesUnreadable {
		t.Errorf("a broken allow rule disturbed the others: %+v matched=%v", dec, matched)
	}

	add("test: broken deny", "deny")
	ic.Invalidate()
	dec, matched := ic.Match("Bash", []byte(`{"command":"echo hi"}`))
	if !matched || dec.Action != "deny" || dec.Message != msgRulesUnreadable {
		t.Errorf("a broken deny rule was dropped silently: %+v matched=%v", dec, matched)
	}
	if !ic.IsToolEnabled("Bash") || ic.IsToolEnabled("Read") {
		t.Error("a broken deny rule changed which tools are gated")
	}
	if !strings.Contains(dec.Message, "ルール") {
		t.Errorf("the reason should say the rules could not be read: %q", dec.Message)
	}
}
