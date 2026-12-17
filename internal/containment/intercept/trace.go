package intercept

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

const (
	contextLimit = 24
	entryLimit   = 8 * 1024
	promptLimit  = 32 * 1024
	outputLimit  = 64 * 1024
)

type traceKey struct{}
type callKey struct{}
type completion func(status, output string, truncated bool)

type tracedCall struct {
	tool      string
	rawInput  []byte
	digest    string // lazily computed via inputDigest() while holding Trace.mu
	audit     db.InterceptAudit
	claimed   bool
	ambiguous bool
	complete  completion
}

func (c *tracedCall) inputDigest() string {
	if c.digest == "" {
		c.digest = digestInput(c.rawInput)
		c.audit.InputDigest = c.digest
	}
	return c.digest
}

type callSlot struct {
	audit    db.InterceptAudit
	rawInput []byte
}

// Trace belongs to ONE Prompt invocation. SDK v0.3.6 hooks omit the tool ID;
// correlate only when exactly one outstanding event has matching input. Never
// guess between simultaneous identical requests, even when results arrive FIFO.
type Trace struct {
	mu      sync.Mutex
	runID   string
	user    string
	userCut bool
	entries []db.InterceptContextEntry
	cut     bool
	calls   map[string]*tracedCall
}

func WithTrace(ctx context.Context, user string, prior []db.InterceptContextEntry) (context.Context, *Trace) {
	t := &Trace{
		runID:   rand.Text(),
		entries: make([]db.InterceptContextEntry, 0, min(len(prior)+1, contextLimit)),
		calls:   make(map[string]*tracedCall),
	}
	t.user, t.userCut = bounded(user, promptLimit)
	for _, e := range prior {
		t.append(e)
	}
	return context.WithValue(ctx, traceKey{}, t), t
}

func (t *Trace) append(e db.InterceptContextEntry) {
	var cut bool
	e.Text, cut = bounded(e.Text, entryLimit)
	e.Truncated = e.Truncated || cut
	t.cut = t.cut || e.Truncated
	t.entries = append(t.entries, e)
	if len(t.entries) > contextLimit {
		t.entries = append([]db.InterceptContextEntry(nil), t.entries[len(t.entries)-contextLimit:]...)
		t.cut = true
	}
}

func (t *Trace) Append(e db.InterceptContextEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.append(e)
}

func (t *Trace) Start(id, tool string, input []byte) {
	raw := append([]byte(nil), input...)
	text, textCut := boundedBytes(raw, entryLimit)
	t.mu.Lock()
	defer t.mu.Unlock()
	var ctxSnap []db.InterceptContextEntry
	if len(t.entries) > 0 {
		ctxSnap = make([]db.InterceptContextEntry, len(t.entries))
		copy(ctxSnap, t.entries)
	}
	t.calls[id] = &tracedCall{
		tool:     tool,
		rawInput: raw,
		audit: db.InterceptAudit{
			RunID: t.runID, ToolUseID: id, Correlation: "exact",
			UserMessage: t.user, UserTruncated: t.userCut, CapturedAt: time.Now().UTC(),
			Context: ctxSnap, ContextTruncated: t.cut,
		},
	}
	t.append(db.InterceptContextEntry{Kind: "tool_use", Tool: tool, ToolUseID: id, Text: text, Truncated: textCut})
}

// WithCall claims the event before model review starts, so subsequent tools
// cannot change this approval's context while the judge is running.
func WithCall(ctx context.Context, tool string, input []byte) context.Context {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	slot := callSlot{
		audit: db.InterceptAudit{Correlation: "unavailable", CapturedAt: time.Now().UTC()},
	}
	if t == nil {
		slot.rawInput = append([]byte(nil), input...)
		return context.WithValue(ctx, callKey{}, slot)
	}
	t.mu.Lock()
	var sameTool []*tracedCall
	for _, c := range t.calls {
		if !c.claimed && c.tool == tool {
			sameTool = append(sameTool, c)
		}
	}
	switch {
	case len(sameTool) == 1 && bytes.Equal(sameTool[0].rawInput, input):
		// Only one unclaimed call for this tool and identical raw bytes:
		// exact correlation is guaranteed without canonical JSON re-encoding or hashing.
		c := sameTool[0]
		if !c.ambiguous {
			c.claimed = true
			slot.audit = c.audit
			slot.rawInput = c.rawInput
		} else {
			slot.audit.RunID, slot.audit.UserMessage, slot.audit.UserTruncated = t.runID, t.user, t.userCut
			slot.audit.Correlation = "ambiguous"
			slot.rawInput = c.rawInput
		}
	case len(sameTool) > 0:
		want := digestInput(input)
		slot.audit.InputDigest = want
		var candidates []*tracedCall
		for _, c := range sameTool {
			if c.inputDigest() == want {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) == 1 && !candidates[0].ambiguous {
			candidates[0].claimed = true
			slot.audit = candidates[0].audit
		} else {
			slot.audit.RunID, slot.audit.UserMessage, slot.audit.UserTruncated = t.runID, t.user, t.userCut
			if len(candidates) > 0 {
				slot.audit.Correlation = "ambiguous"
				for _, c := range candidates {
					c.ambiguous = true
				}
			}
		}
	default:
		slot.audit.RunID, slot.audit.UserMessage, slot.audit.UserTruncated = t.runID, t.user, t.userCut
		slot.rawInput = append([]byte(nil), input...)
	}
	t.mu.Unlock()
	return context.WithValue(ctx, callKey{}, slot)
}

func (t *Trace) bind(id string, f completion) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.calls[id]; c != nil {
		c.complete = f
	}
}

func (t *Trace) Complete(id, output string, isError bool) {
	t.mu.Lock()
	c := t.calls[id]
	delete(t.calls, id)
	t.mu.Unlock()
	if c == nil || c.complete == nil {
		return
	}
	status := "succeeded"
	if isError {
		status = "failed"
	}
	out, cut := bounded(output, outputLimit)
	c.complete(status, out, cut)
}

// Finish marks missing results unknown, never successful. The tool may have
// been interrupted or its final event lost; this is distinct from a tool error.
func (t *Trace) Finish() {
	t.mu.Lock()
	calls := t.calls
	t.calls = make(map[string]*tracedCall)
	t.mu.Unlock()
	for _, c := range calls {
		if c.complete != nil {
			c.complete("unknown", "执行结束但未收到工具结果", false)
		}
	}
}

func auditFor(ctx context.Context, dec Decision, input []byte, status string) *db.InterceptAudit {
	var a db.InterceptAudit
	if slot, ok := ctx.Value(callKey{}).(callSlot); ok {
		a = slot.audit
		if a.InputDigest == "" {
			a.InputDigest = digestInput(slot.rawInput)
		}
	} else {
		a = db.InterceptAudit{Correlation: "unavailable", InputDigest: digestInput(input), CapturedAt: time.Now().UTC()}
	}
	a.InitialAction, a.InitialReason = dec.Action, dec.Message
	a.ModelFallback = dec.ModelFallback
	a.ModelInput, a.ModelInputDigest = dec.ModelInput, dec.ModelInputDigest
	a.RuleName, a.ConfigDigest, a.ProfileID = dec.RuleName, dec.ConfigDigest, dec.ProfileID
	a.ExecutionStatus = "not_started"
	if status == "allowed" {
		a.EffectiveAction, a.ExecutionStatus = "allow", "awaiting_result"
		if a.Correlation != "exact" {
			a.ExecutionStatus = "unknown"
		}
		// Keep the exact model input for EVERY model verdict, including automatic
		// allows. Raw audit history is not model input. Preserve the existing
		// lightweight allow-retention policy; render the saved input directly.
		a.UserMessage, a.UserTruncated = "", false
		a.Context, a.ContextTruncated = nil, false
	}
	if status == "denied" {
		a.EffectiveAction, a.ExecutionStatus = "deny", "not_executed"
	}
	return &a
}

func (i *Interceptor) bindResult(ctx context.Context, id int64, audit *db.InterceptAudit) {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	if t == nil || audit.Correlation != "exact" || audit.ToolUseID == "" {
		return
	}
	t.bind(audit.ToolUseID, func(status, output string, cut bool) {
		_ = i.db.CompleteIntercept(id, audit.RunID, audit.ToolUseID, status, output, cut)
	})
}

func digestInput(input []byte) string {
	if _, ok := parseCanonicalGoJSON(input, true, false, nil); ok {
		h := sha256.Sum256(input)
		return hex.EncodeToString(h[:])
	}
	var value any
	d := json.NewDecoder(bytes.NewReader(input))
	d.UseNumber()
	if d.Decode(&value) == nil {
		if canonical, err := json.Marshal(value); err == nil {
			input = canonical
		}
	}
	h := sha256.Sum256(input)
	return hex.EncodeToString(h[:])
}

func bounded(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end], true
}

func boundedBytes(b []byte, limit int) (string, bool) {
	if len(b) <= limit {
		return string(b), false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(b[end]) {
		end--
	}
	return string(b[:end]), true
}
