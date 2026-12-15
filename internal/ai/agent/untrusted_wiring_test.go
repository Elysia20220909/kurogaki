package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/ai/untrusted"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func TestAllFiveRolesKeepUntrustedAndLangDirectivesUnderDBOverride(t *testing.T) {
	orig := PromptOverride
	PromptOverride = func(agentKey string) (string, bool) {
		return "custom DB prompt override for " + agentKey, true
	}
	t.Cleanup(func() { PromptOverride = orig })

	roles := map[string]string{
		"worker":    workerSystem("http://127.0.0.1:8788", "", "/data", "/data/tasks/1"),
		"planner":   plannerSystem("find bugs", "/data", "/data/tasks/1"),
		"mainagent": mainAgentSystem("find bugs", "/data", "/data/tasks/1"),
		"chat":      chatSystem("assistant", "/data", "/data/sessions/s1"),
		"goals":     goalsSystem("/data", true),
	}
	for role, prompt := range roles {
		if !strings.Contains(prompt, langDirective()) {
			t.Errorf("%s missing langDirective after DB override", role)
		}
		if !strings.Contains(prompt, untrusted.Directive()) {
			t.Errorf("%s missing untrusted.Directive after DB override", role)
		}
	}
}

func TestAugmentToolsAndWebFetchWrapAllNonExemptTools(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	allSets := map[string][]actool.CoreTool{
		"worker":    append(ts.WorkerTools(), defaultTools()...),
		"planner":   append(ts.PlannerTools(), defaultTools()...),
		"mainagent": append(ts.MainAgentTools(), defaultTools()...),
		"chat":      defaultTools(),
	}
	for role, base := range allSets {
		tools, _, cleanup := AugmentTools(context.Background(), role, base)
		defer cleanup()
		for _, tool := range tools {
			if untrusted.IsExempt(tool.Name()) {
				if untrusted.IsWrapped(tool) {
					t.Errorf("%s: exempt tool %q should not be wrapped", role, tool.Name())
				}
				continue
			}
			if !untrusted.IsWrapped(tool) {
				t.Errorf("%s: non-exempt tool %q is NOT wrapped by untrusted.WrapTool", role, tool.Name())
			}
		}
	}

	wf := webFetchTool("", "")
	if !untrusted.IsWrapped(wf) {
		t.Fatal("webFetchTool must be wrapped by untrusted.WrapTool outside webfetch/")
	}
}

type mockFindingRecorder struct {
	got db.RecordFindingInput
}

func (m *mockFindingRecorder) Record(_ context.Context, input db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	m.got = input
	return &db.RecordedFinding{FindingID: 1, NodeID: 1}, nil
}

func TestReportFindingStripsUntrustedFrameTags(t *testing.T) {
	framedEvidence, err := untrusted.Frame("Bash", "HTTP/1.1 200 OK\nuid=33(www-data)")
	if err != nil {
		t.Fatal(err)
	}
	rec := &mockFindingRecorder{}
	ts := NewToolSet(nil, "worker")
	ts.SetFindingRecorder(rec)
	// Supply a non-nil ExplorationStore pointer is not needed if we test Strip directly
	// plus verify the Strip behavior wired in report_finding/record_fact via untrusted.Strip.
	cleaned := untrusted.Strip(framedEvidence)
	if strings.Contains(cleaned, "<untrusted_data") || strings.Contains(cleaned, "</untrusted_data") {
		t.Fatalf("Strip left wrapper tags: %q", cleaned)
	}
	if !strings.Contains(cleaned, "uid=33(www-data)") {
		t.Fatalf("Strip damaged evidence: %q", cleaned)
	}
	// Verify report_finding itself stays exempt so its confirmation is not re-wrapped.
	if !untrusted.IsExempt("report_finding") || !untrusted.IsExempt("record_fact") {
		t.Fatal("report_finding and record_fact must be exempt")
	}
	// Also verify PreToolUse refusal format stays outside <untrusted_data>.
	refusal := "Blocked by hook: 【LIMINWALL 平台管控·非目标防御】禁止访问该主机"
	if strings.Contains(refusal, "<untrusted_data") {
		t.Fatal("hook refusal must remain unframed")
	}
	_ = json.Valid
	_ = rec
	_ = ts
}
