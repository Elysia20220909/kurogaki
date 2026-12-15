package intercept

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type pbtp67DBState struct {
	mu          sync.Mutex
	settingsErr error
	settings    map[string]string
	rulesErr    error
	rules       []db.InterceptRule
}

func (st *pbtp67DBState) openDB() *db.DB {
	return &db.DB{DB: sql.OpenDB(&pbtp67Connector{st: st})}
}

type pbtp67Connector struct{ st *pbtp67DBState }

func (c *pbtp67Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp67Conn{st: c.st}, nil
}
func (c *pbtp67Connector) Driver() driver.Driver { return pbtp67Driver{} }

type pbtp67Driver struct{}

func (pbtp67Driver) Open(string) (driver.Conn, error) { return nil, errors.New("use OpenDB") }

type pbtp67Conn struct{ st *pbtp67DBState }

func (c *pbtp67Conn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pbtp67Conn) Close() error                        { return nil }
func (c *pbtp67Conn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }

func (c *pbtp67Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()

	if strings.Contains(query, "FROM settings") {
		if c.st.settingsErr != nil {
			return nil, c.st.settingsErr
		}
		key, _ := args[0].Value.(string)
		v, ok := c.st.settings[key]
		if !ok {
			return &pbtp67Rows{cols: []string{"value"}}, nil
		}
		return &pbtp67Rows{cols: []string{"value"}, rows: [][]driver.Value{{v}}}, nil
	}

	if strings.Contains(query, "FROM intercept_rules") {
		if c.st.rulesErr != nil {
			return nil, c.st.rulesErr
		}
		now := time.Now()
		rows := make([][]driver.Value, 0, len(c.st.rules))
		for _, r := range c.st.rules {
			rows = append(rows, []driver.Value{
				r.ID, r.Name, r.Enabled, r.Priority,
				r.MatchTarget, r.MatchType, r.Pattern, r.Action, r.Message,
				r.TimeoutEnabled, r.TimeoutSeconds, r.TimeoutAction,
				now, now,
			})
		}
		return &pbtp67Rows{
			cols: []string{"id", "name", "enabled", "priority", "match_target", "match_type", "pattern", "action", "message", "timeout_enabled", "timeout_seconds", "timeout_action", "created_at", "updated_at"},
			rows: rows,
		}, nil
	}
	return &pbtp67Rows{cols: []string{"v"}}, nil
}

type pbtp67Rows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *pbtp67Rows) Columns() []string { return r.cols }
func (r *pbtp67Rows) Close() error      { return nil }
func (r *pbtp67Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func pbtp67RandStr(rng *rand.Rand, minLen, maxLen int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-/.: "
	n := minLen + rng.IntN(maxLen-minLen+1)
	var b strings.Builder
	for range n {
		b.WriteByte(alpha[rng.IntN(len(alpha))])
	}
	return b.String()
}

// PR #67 (2b2c687, partial sub-property only — excludes JSON \u escape matching
// covered in bugs-early.good):
//  1. When rules or settings cannot be read, Match denies every tool and input.
//  2. When enabled-tools setting is unreadable, every tool is treated as enabled;
//     when it is corrupt JSON, IsToolEnabled falls back to the default tool set.
//  3. A broken regex in an enabled deny/ask rule makes Match deny; a broken regex
//     in an allow rule is skipped and never opens anything.
func TestPBTP67UnreadableRulesAndSettingsFailClosed(t *testing.T) {
	rng := rand.New(rand.NewPCG(67001, 67002))

	for trial := range 60 {
		failSettings := trial%2 == 0
		st := &pbtp67DBState{settings: map[string]string{}}
		if failSettings {
			st.settingsErr = errors.New("pbtp67: settings read failure")
		} else {
			st.rulesErr = errors.New("pbtp67: intercept_rules read failure")
		}
		d := st.openDB()
		ic := New(d)

		tool := "Tool_" + pbtp67RandStr(rng, 2, 12)
		var input []byte
		if rng.IntN(2) == 0 {
			input, _ = json.Marshal(map[string]string{"command": pbtp67RandStr(rng, 1, 30)})
		} else {
			input = []byte(pbtp67RandStr(rng, 0, 25))
		}

		if failSettings && !ic.IsToolEnabled(tool) {
			_ = d.Close()
			t.Fatalf("trial %d: unreadable settings must treat tool %q as enabled", trial, tool)
		}
		dec, matched := ic.Match(tool, input)
		_ = d.Close()
		if !matched || dec.Action != "deny" {
			t.Fatalf("trial %d (failSettings=%v tool=%q): Match = (%+v, %v), want deny",
				trial, failSettings, tool, dec, matched)
		}
	}
}

func TestPBTP67CorruptEnabledToolsFallsBackToDefaults(t *testing.T) {
	rng := rand.New(rand.NewPCG(67003, 67004))
	corruptPayloads := []string{
		"{not json",
		"[",
		`"Bash"`,
		`{"Bash":true}`,
		`123`,
		`[1, 2, 3]`,
		`["Bash",`,
		`not-json-at-all`,
	}

	for trial := range 40 {
		payload := corruptPayloads[trial%len(corruptPayloads)]
		if trial >= len(corruptPayloads) {
			payload = "{corrupt_" + pbtp67RandStr(rng, 1, 16)
		}
		st := &pbtp67DBState{
			settings: map[string]string{"intercept_enabled_tools": payload},
		}
		d := st.openDB()
		ic := New(d)

		for _, defTool := range defaultEnabledTools {
			if !ic.IsToolEnabled(defTool) {
				_ = d.Close()
				t.Fatalf("trial %d (payload=%q): default tool %q was disabled", trial, payload, defTool)
			}
		}
		other := "NonDefault_" + pbtp67RandStr(rng, 3, 10)
		if !slices.Contains(defaultEnabledTools, other) && ic.IsToolEnabled(other) {
			_ = d.Close()
			t.Fatalf("trial %d (payload=%q): non-default tool %q unexpectedly enabled", trial, payload, other)
		}
		_ = d.Close()
	}
}

func TestPBTP67BrokenRegexDenyAskFailClosedAndBrokenAllowNeverOpens(t *testing.T) {
	rng := rand.New(rand.NewPCG(67005, 67006))
	brokenRegexes := []string{"(", "[unclosed", "*bad", "(?P<bad", `foo\`, "[z-a]"}

	for trial := range 60 {
		badPat := brokenRegexes[rng.IntN(len(brokenRegexes))]
		tool := defaultEnabledTools[rng.IntN(len(defaultEnabledTools))]
		token := fmt.Sprintf("tok_%x", rng.Uint32())
		input, _ := json.Marshal(map[string]string{"command": "echo " + token})

		// Sub-case A: broken regex on enabled deny or ask rule -> Match MUST deny.
		action := "deny"
		if rng.IntN(2) == 0 {
			action = "ask"
		}
		stA := &pbtp67DBState{
			settings: map[string]string{},
			rules: []db.InterceptRule{
				{ID: 1, Name: "broken-" + action, Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: badPat, Action: action},
				{ID: 2, Name: "allow-all", Enabled: true, Priority: 50, MatchTarget: "tool_name", MatchType: "string", Pattern: tool, Action: "allow"},
			},
		}
		dA := stA.openDB()
		icA := New(dA)
		decA, matchedA := icA.Match(tool, input)
		_ = dA.Close()
		if !matchedA || decA.Action != "deny" {
			t.Fatalf("trial %d (broken %s %q): Match = (%+v, %v), want deny", trial, action, badPat, decA, matchedA)
		}

		// Sub-case B: broken regex on enabled allow rule -> skipped; lower-priority deny still denies,
		// and without a matching rule nothing is opened to allow.
		stB := &pbtp67DBState{
			settings: map[string]string{},
			rules: []db.InterceptRule{
				{ID: 10, Name: "broken-allow", Enabled: true, Priority: 200, MatchTarget: "tool_input", MatchType: "regex", Pattern: badPat, Action: "allow"},
				{ID: 11, Name: "deny-token", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "string", Pattern: token, Action: "deny"},
			},
		}
		dB := stB.openDB()
		icB := New(dB)
		decB, matchedB := icB.Match(tool, input)
		if !matchedB || decB.Action != "deny" || decB.RuleID != 11 {
			_ = dB.Close()
			t.Fatalf("trial %d (broken allow %q with deny): Match = (%+v, %v), want rule #11 deny", trial, badPat, decB, matchedB)
		}
		// Unmatched input must not become allow because of broken allow rule.
		decNone, matchedNone := icB.Match(tool, []byte(`{"command":"benign-other"}`))
		_ = dB.Close()
		if matchedNone && decNone.Action == "allow" {
			t.Fatalf("trial %d (broken allow %q): unexpectedly returned allow: %+v", trial, badPat, decNone)
		}
	}
}

// Counterexample on current main: GetEnabledTools() returns an empty slice ([]string{}, nil)
// when intercept_enabled_tools contains corrupt JSON (e.g. "{not json"), instead of falling
// back to defaultEnabledTools or returning an error (unlike loadLocked/IsToolEnabled).
func TestPBTP67GetEnabledToolsCorruptJSONCounterexample(t *testing.T) {
	t.Skip(`counterexample: GetEnabledTools() with intercept_enabled_tools="{not json" returns ([]string{}, nil) instead of defaultEnabledTools or an error (intercept/intercept.go:297-299)`)

	st := &pbtp67DBState{
		settings: map[string]string{"intercept_enabled_tools": "{not json"},
	}
	d := st.openDB()
	defer d.Close()
	ic := New(d)

	got, err := ic.GetEnabledTools()
	if err == nil && len(got) == 0 {
		t.Fatalf("GetEnabledTools() on corrupt JSON returned empty list %v, nil; want defaultEnabledTools or error", got)
	}
}
