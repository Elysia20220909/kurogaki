package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/ownercheck"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// RFC 0002 risk "正当な診断が止まる": a denied connection may become an allow-rule candidate.
// A candidate opens nothing; switching an allow rule on is a person's explicit approval, and for a
// public host it is refused until a verified ownership covers it.

func verifiedFor(value string, at time.Time) db.OwnedTargets {
	return db.OwnedTargets{{Kind: "domain", Value: value, Method: "dns", VerifiedAt: &at}}
}

func candidateAsRule(req taskInterceptRuleReq) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: req.Enabled, Action: req.Action, Kind: req.Kind, Pattern: req.Pattern}
}

// Rule 1: creating a candidate does not change any gate decision, even for a host whose ownership
// is verified — the only way it opens is a later, explicit enable.
func TestAllowCandidateLeavesGateDecisionsUnchanged(t *testing.T) {
	base := []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "lab.internal"}}
	events := []db.ContainmentEvent{
		{ID: 7, Kind: "http", Target: "api.example.com"},
		{ID: 8, Kind: "socks5", Target: "203.0.113.9"},
		{ID: 9, Kind: "http", Target: "10.0.0.5"},
	}
	owners := map[string]db.OwnedTargets{
		"none":     nil,
		"verified": append(verifiedFor("api.example.com", time.Now()), db.TargetOwnership{Kind: "ip", Value: "203.0.113.9", Method: "http", VerifiedAt: ptrTime(time.Now())}),
	}
	for _, e := range events {
		cand, err := allowCandidateRule(e)
		if err != nil {
			t.Fatalf("event %d (%s %s): %v", e.ID, e.Kind, e.Target, err)
		}
		if cand.Enabled || cand.Action != "allow" || cand.Pattern != e.Target {
			t.Fatalf("event %d: candidate must be a disabled allow rule for the denied host, got %+v", e.ID, cand)
		}
		withCandidate := append(append([]db.AssetInterceptRule{}, base...), candidateAsRule(cand))
		for label, owned := range owners {
			for _, host := range []string{e.Target, "lab.internal", "other.example.org"} {
				before := db.EvaluateConnectGate(nil, base, owned, host)
				after := db.EvaluateConnectGate(nil, withCandidate, owned, host)
				if before != after {
					t.Errorf("event %d, ownership %s, host %s: gate changed from %+v to %+v", e.ID, label, host, before, after)
				}
			}
			// A task whose only allow rule is the candidate still has no enabled allow rule.
			alone := db.EvaluateConnectGate(nil, []db.AssetInterceptRule{candidateAsRule(cand)}, owned, e.Target)
			if alone.Allowed || alone.Reason != db.ErrNoTaskAllowRules.Error() {
				t.Errorf("event %d, ownership %s: a candidate alone opened the task: %+v", e.ID, label, alone)
			}
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// The candidate names exactly the denied host: an address as an IP rule, a name lower-cased.
func TestAllowCandidateNamesTheDeniedHost(t *testing.T) {
	for _, c := range []struct{ target, kind, pattern string }{
		{"API.Example.COM.", "exact_domain", "api.example.com"},
		{"203.0.113.9", "exact_ip", "203.0.113.9"},
		{"2001:db8::1", "exact_ip", "2001:db8::1"},
	} {
		cand, err := allowCandidateRule(db.ContainmentEvent{ID: 1, Kind: "socks5", Target: c.target})
		if err != nil || cand.Kind != c.kind || cand.Pattern != c.pattern {
			t.Errorf("%q: got %+v, %v; want %s %s", c.target, cand, err, c.kind, c.pattern)
		}
	}
}

// Rule 2: only a denied connection to a readable host becomes a candidate.
func TestAllowCandidateRefusesWhatIsNotADestination(t *testing.T) {
	for _, e := range []db.ContainmentEvent{
		{ID: 1, Kind: "guard", Target: "Bash"},         // a refused tool call, not a destination
		{ID: 2, Kind: "http", Target: "(invalid)"},     // auditTarget dropped an unreadable name
		{ID: 3, Kind: "socks5", Target: ""},            // nothing recorded
		{ID: 4, Kind: "http", Target: "abcdef.onion"},  // no allow rule may open a hidden service
		{ID: 5, Kind: "http", Target: "bad_name.test"}, // not a host name
	} {
		if cand, err := allowCandidateRule(e); err == nil {
			t.Errorf("event %d (%s %q) became a candidate: %+v", e.ID, e.Kind, e.Target, cand)
		}
	}
}

// Rule 3: switching a saved allow rule on for a public host needs a live verified ownership.
// (A rule that is already on, or a new one, is left to the gate, which never opens an unowned
// public host anyway — RFC 0002 stage 4.)
func TestAllowRuleEnableRefusedWithoutOwnership(t *testing.T) {
	now := time.Now()
	allow := func(kind, pattern string) taskInterceptRuleReq {
		return taskInterceptRuleReq{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern}
	}
	cases := []struct {
		name    string
		req     taskInterceptRuleReq
		owned   db.OwnedTargets
		refused bool
	}{
		{"public domain, unowned", allow("exact_domain", "api.example.com"), nil, true},
		{"public IP, unowned", allow("exact_ip", "203.0.113.9"), nil, true},
		{"public URL host, unowned", allow("exact_url", "https://api.example.com/login"), nil, true},
		{"ownership expired", allow("exact_domain", "api.example.com"), verifiedFor("api.example.com", now.Add(-db.OwnershipValidity-time.Hour)), true},
		{"ownership of another name", allow("exact_domain", "api.example.com"), verifiedFor("example.org", now), true},
		{"public domain, owned", allow("exact_domain", "api.example.com"), verifiedFor("api.example.com", now), false},
		{"subdomain of a DNS-verified domain", allow("exact_domain", "api.example.com"), verifiedFor("example.com", now), false},
		{"private address", allow("exact_ip", "10.0.0.5"), nil, false},
		{"reserved name", allow("exact_domain", "lab.internal"), nil, false},
		{"saved disabled (a candidate)", taskInterceptRuleReq{Action: "allow", Kind: "exact_domain", Pattern: "api.example.com"}, nil, false},
		{"block rule", taskInterceptRuleReq{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "api.example.com"}, nil, false},
		{"substring rule is left to the gate", allow("fuzzy_domain", "example.com"), nil, false},
	}
	for _, c := range cases {
		err := allowRuleEnableRefusal(c.req, c.owned)
		if (err != nil) != c.refused {
			t.Errorf("%s: refused=%v, want %v (err %v)", c.name, err != nil, c.refused, err)
		}
	}
}

// Rule 4: every way to create or enable a candidate sits behind authentication. The routes are
// registered under the global requireAuth; a missing or foreign token never reaches a handler.
func TestAllowCandidateRoutesRequireAuth(t *testing.T) {
	s := &Server{jwtKey: []byte("allow-candidate-test-only-signing-key")}
	foreign, err := signJWT([]byte("some-other-installation-signing-key"))
	if err != nil {
		t.Fatal(err)
	}
	routes := []struct{ method, path, body string }{
		{"POST", "/api/tasks/1/containment/2/allow-candidate", ""},
		{"POST", "/api/tasks/1/intercept-rules", `{"action":"allow","kind":"exact_domain","pattern":"api.example.com","enabled":true}`},
		{"PUT", "/api/tasks/1/intercept-rules/3", `{"action":"allow","kind":"exact_domain","pattern":"api.example.com","enabled":true}`},
		{"POST", "/api/tasks/1/intercept-rules/3/toggle", `{"enabled":true}`},
	}
	for _, rt := range routes {
		for label, token := range map[string]string{"no token": "", "foreign token": foreign} {
			r := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != 401 {
				t.Errorf("%s %s with %s = %d, want 401", rt.method, rt.path, label, w.Code)
			}
		}
	}
}

// Rule 5: the defense-only build exposes no new attack-simulation API.
func TestAllowCandidateRouteHiddenInDefenseOnly(t *testing.T) {
	s := &Server{jwtKey: []byte("allow-candidate-test-only-signing-key")}
	setDefenseOnly(t, true)
	if got := statusOf(s, "POST", "/api/tasks/1/containment/2/allow-candidate"); got != 404 {
		t.Errorf("defense-only allow-candidate = %d, want 404", got)
	}
}

type allowCandidateResponse struct {
	Rule           db.AssetInterceptRule `json:"rule"`
	Created        bool                  `json:"created"`
	NeedsOwnership bool                  `json:"needs_ownership"`
	Owned          bool                  `json:"owned"`
}

// The whole path over the real handler and database: candidate → refused enable → ownership →
// approved enable. Needs LIMINWALL_PG_DSN (isolated database), like the ownership tests.
func TestAllowCandidateAPI(t *testing.T) {
	txt := map[string][]string{}
	s, request := ownershipFixture(t, txt)
	pg := s.m.pg
	task, err := pg.CreateTask("allow candidate test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	other, err := pg.CreateTask("allow candidate bystander", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(other.ID) })
	taskPath := "/api/tasks/" + strconv.FormatInt(task.ID, 10)

	if w := request("POST", taskPath+"/intercept-rules", `{"action":"allow","kind":"exact_domain","pattern":"lab.internal","enabled":true}`); w.Code != 200 {
		t.Fatalf("private allow rule: %d %s", w.Code, w.Body.String())
	}
	host := fmt.Sprintf("cand-%d.example.net", time.Now().UnixNano())
	if err := pg.RecordContainment(task.ID, "http", host, "許可ルールによる拒否", "normal"); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordContainment(task.ID, "guard", "Bash", "モデル判定による拒否", "normal"); err != nil {
		t.Fatal(err)
	}
	events, err := pg.ContainmentEvents(context.Background(), task.ID)
	if err != nil || len(events) != 2 {
		t.Fatalf("events: %v %+v", err, events)
	}
	guardEvent, connEvent := events[0], events[1] // newest first
	beforeErr := pg.Assets().CheckConnect(task.ID, host)
	var denied *db.ScopeDenial
	if !errors.As(beforeErr, &denied) {
		t.Fatalf("the denied host must be denied before the candidate: %v", beforeErr)
	}

	candidatePath := func(taskID, eventID int64) string {
		return fmt.Sprintf("/api/tasks/%d/containment/%d/allow-candidate", taskID, eventID)
	}
	w := request("POST", candidatePath(task.ID, connEvent.ID), "")
	if w.Code != 200 {
		t.Fatalf("candidate: %d %s", w.Code, w.Body.String())
	}
	var got allowCandidateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Rule.Enabled || got.Rule.Action != "allow" || got.Rule.Pattern != host || !got.Created || !got.NeedsOwnership || got.Owned {
		t.Fatalf("candidate response: %+v", got)
	}
	if err := pg.Assets().CheckConnect(task.ID, host); fmt.Sprint(err) != fmt.Sprint(beforeErr) {
		t.Fatalf("creating the candidate changed the gate: before %v, after %v", beforeErr, err)
	}

	// Sent twice, it is applied once.
	w = request("POST", candidatePath(task.ID, connEvent.ID), "")
	var again allowCandidateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &again); err != nil || w.Code != 200 || again.Created || again.Rule.ID != got.Rule.ID {
		t.Fatalf("second candidate request: %d %s", w.Code, w.Body.String())
	}

	// Not a destination, or another task's record: refused.
	if w := request("POST", candidatePath(task.ID, guardEvent.ID), ""); w.Code != 400 {
		t.Errorf("guard event: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", candidatePath(other.ID, connEvent.ID), ""); w.Code != 404 {
		t.Errorf("another task's event: %d %s", w.Code, w.Body.String())
	}

	rulePath := taskPath + "/intercept-rules/" + strconv.FormatInt(got.Rule.ID, 10)
	enableBody := fmt.Sprintf(`{"action":"allow","kind":"exact_domain","pattern":%q,"enabled":true}`, host)

	// Unauthenticated: refused, nothing changes.
	for _, rt := range [][2]string{{"POST", rulePath + "/toggle"}, {"POST", candidatePath(task.ID, connEvent.ID)}} {
		r := httptest.NewRequest(rt[0], rt[1], strings.NewReader(`{"enabled":true}`))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Errorf("unauthenticated %s %s = %d, want 401", rt[0], rt[1], rec.Code)
		}
	}

	// Switching the candidate on before ownership is verified: refused through both routes that
	// can switch a saved rule on, and the rule stays off.
	if w := request("POST", rulePath+"/toggle", `{"enabled":true}`); w.Code != 409 {
		t.Errorf("toggle without ownership: %d %s", w.Code, w.Body.String())
	}
	if w := request("PUT", rulePath, enableBody); w.Code != 409 {
		t.Errorf("update without ownership: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", taskPath+"/intercept-rules/999999999/toggle", `{"enabled":true}`); w.Code != 404 {
		t.Errorf("toggle of a missing rule: %d %s", w.Code, w.Body.String())
	}
	rules, err := pg.Assets().ListTaskInterceptRules(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Pattern == host && (r.Enabled || r.ID != got.Rule.ID) {
			t.Fatalf("a refused request left a rule behind: %+v", r)
		}
	}
	if err := pg.Assets().CheckConnect(task.ID, host); fmt.Sprint(err) != fmt.Sprint(beforeErr) {
		t.Fatalf("a refused enable changed the gate: before %v, after %v", beforeErr, err)
	}

	// Verify ownership, then the person's explicit enable opens the host.
	w = request("POST", "/api/target-ownership", fmt.Sprintf(`{"kind":"domain","value":%q,"method":"dns"}`, host))
	if w.Code != 200 {
		t.Fatalf("ownership challenge: %d %s", w.Code, w.Body.String())
	}
	o := decodeOwnership(t, w)
	t.Cleanup(func() { request("DELETE", "/api/target-ownership/"+strconv.FormatInt(o.ID, 10), "") })
	txt[ownercheck.ChallengeName(host)] = []string{ownercheck.ChallengeValue(o.Token)}
	if w := request("POST", "/api/target-ownership/"+strconv.FormatInt(o.ID, 10)+"/verify", ""); w.Code != 200 {
		t.Fatalf("verify: %d %s", w.Code, w.Body.String())
	}
	if err := pg.Assets().CheckConnect(task.ID, host); err == nil {
		t.Fatal("ownership alone opened the host; the candidate was not waiting for approval")
	}
	if w := request("POST", rulePath+"/toggle", `{"enabled":true}`); w.Code != 200 {
		t.Fatalf("approved enable: %d %s", w.Code, w.Body.String())
	}
	if err := pg.Assets().CheckConnect(task.ID, host); err != nil {
		t.Fatalf("approved, owned candidate still denied: %v", err)
	}
}
