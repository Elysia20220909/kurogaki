package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// DTO/serialization layer: each handler emits EXACTLY the frontend's spec shapes
// (liminwall/web/src/lib/types.ts). These reshape db package structs so the
// internal DB model never leaks over the API. The db structs and the frontend are
// the canonical contracts; this file maps one onto the other.

func i64s(v int64) string { return strconv.FormatInt(v, 10) }

func rfc3339(t time.Time) string { return t.Format(time.RFC3339) }

// rawString stringifies a json.RawMessage, returning "" for empty/nil so omitempty
// fields drop out.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// ---- Task (frontend "Task") ---- created_at as RFC3339, plus a derived status.
type TaskDTO struct {
	ID                 string             `json:"id"`
	ExplorationID      int64              `json:"exploration_id"`
	Name               string             `json:"name"` // 可选任务名称;空=未命名
	CategoryID         *int64             `json:"category_id,omitempty"`
	CategoryName       string             `json:"category_name,omitempty"`
	Pinned             bool               `json:"pinned"`
	PinnedAt           string             `json:"pinned_at,omitempty"`
	Description        string             `json:"description"`
	Goal               string             `json:"goal"`
	Status             string             `json:"status"` // created | running | paused | done | failed
	CreatedAt          string             `json:"created_at"`
	CreatedUnix        int64              `json:"created_unix"`       // created_at as unix seconds (for run-duration calc)
	CompletedAt        string             `json:"completed_at"`       // RFC3339 finish time (done/failed); "" if unfinished
	CompletedUnix      int64              `json:"completed_unix"`     // completed_at as unix seconds (0 if unfinished)
	LastActivity       int64              `json:"last_activity_unix"` // unix seconds of the last activity (0 if none)
	Paused             bool               `json:"paused"`
	Quarantined        bool               `json:"quarantined"` // RFC 0005: stopped until a person releases it
	QuarantineReason   string             `json:"quarantine_reason,omitempty"`
	QuarantineCause    string             `json:"quarantine_cause,omitempty"`   // forbidden_call | repeated_denials | record_unreadable
	QuarantineUnsaved  bool               `json:"quarantine_unsaved,omitempty"` // the quarantine is not stored; a restart lifts it
	Queued             bool               `json:"queued"`
	Tokens             TokenTotalDTO      `json:"tokens"` // whole-task token consumption
	GoalsTotal         int                `json:"goals_total"`
	GoalsMet           int                `json:"goals_met"`
	InFlight           int                `json:"in_flight"`                // 运行中 Worker 数（state=running 的意图）
	Findings           FindingSeverityDTO `json:"findings"`                 // 该任务已登记的漏洞数（findings 表，按严重度分档）
	LLMProfileID       *int64             `json:"llm_profile_id,omitempty"` // LLM profile used for this task; nil = default
	LLMProfileIDs      []int64            `json:"llm_profile_ids"`
	ActiveLLMProfileID *int64             `json:"active_llm_profile_id,omitempty"`
	LLMFailoverState   string             `json:"llm_failover_state"`
	LLMFailoverReason  string             `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []string           `json:"source_task_ids"`
	ArchiveBlockedBy   string             `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs         []int64            `json:"company_ids"`
	CoverageEnabled    bool               `json:"coverage_enabled"` // 资产覆盖度功能开关(创建时定)
}

// FindingSeverityDTO 是任务列表里按严重度分档的漏洞计数（严重/高/中/低）。
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto == nil || len(blockers) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	if dependentID := blockers[taskID]; dependentID > 0 {
		dto.ArchiveBlockedBy = strconv.FormatInt(dependentID, 10)
	}
}

// TokenTotalDTO is a whole-task (all agents) token aggregate.
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	return TokenTotalDTO{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
}

func taskDTO(t *Task, status string) TaskDTO {
	lifecycle := t.lifecycleSnapshot()
	llmState := t.llmStateSnapshot()
	sourceIDs := make([]string, 0, len(lifecycle.SourceTaskIDs))
	for _, id := range lifecycle.SourceTaskIDs {
		sourceIDs = append(sourceIDs, i64s(id))
	}
	profileIDs := append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...)
	q := t.quarantined.Load()
	var quarantineReason, quarantineCause string
	if q != nil {
		quarantineReason = guard.ReasonForDisplay(q.reason)
		quarantineCause = q.cause
	}
	return TaskDTO{
		Quarantined:        q != nil,
		QuarantineReason:   quarantineReason,
		QuarantineCause:    quarantineCause,
		QuarantineUnsaved:  q != nil && t.QuarantineUnsaved(),
		ID:                 t.ID,
		ExplorationID:      t.ExpID,
		Name:               lifecycle.Name,
		CategoryID:         lifecycle.CategoryID,
		CategoryName:       lifecycle.CategoryName,
		Pinned:             lifecycle.PinnedAt > 0,
		PinnedAt:           completedRFC(lifecycle.PinnedAt),
		Description:        t.Description,
		Goal:               t.Goal,
		Status:             status,
		CreatedAt:          rfc3339(time.Unix(t.CreatedAt, 0)),
		CreatedUnix:        t.CreatedAt,
		CompletedAt:        completedRFC(lifecycle.CompletedAt),
		CompletedUnix:      lifecycle.CompletedAt,
		Paused:             lifecycle.Paused,
		Queued:             lifecycle.Queued,
		LLMProfileID:       llmState.ProfileID,
		LLMProfileIDs:      profileIDs,
		ActiveLLMProfileID: llmState.ActiveID,
		LLMFailoverState:   llmState.FailoverState,
		LLMFailoverReason:  llmState.FailoverReason,
		SourceTaskIDs:      sourceIDs,
		CompanyIDs:         lifecycle.CompanyIDs,
		CoverageEnabled:    t.CoverageEnabled,
	}
}

// completedRFC renders a unix completion time as RFC3339, or "" when unset (0).
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}

// ---- TrafficExchange (frontend "TrafficExchange") ---- ts as RFC3339.
type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	out := make([]TrafficExchangeDTO, 0, len(ex))
	for _, e := range ex {
		out = append(out, TrafficExchangeDTO{
			ID:          e.ID,
			TS:          rfc3339(time.Unix(e.TS, 0)),
			Host:        e.Host,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			RespLen:     e.RespLen,
		})
	}
	return out
}

// ---- TaskNode (frontend "TaskNode") — frontier, intents, exploration graph nodes ----

type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"` // db Node.Kind
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"` // 意图假删除(state='deleted')时的删除原因
}

func taskNodeDTO(n *db.Node) TaskNodeDTO {
	d := TaskNodeDTO{
		ID:           i64s(n.ID),
		Type:         n.Kind,
		Payload:      rawString(n.Payload),
		DeleteReason: n.DeleteReason,
		Priority:     n.Priority,
		State:        n.State,
		Origin:       n.Origin,
		TS:           rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// GoalDTO is a goal node with its payload unpacked into text/vulnclass — the shape
// the 总览「目标管理」UI works with (vs TaskNodeDTO which carries raw payload JSON).
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
}

func goalDTO(n *db.Node) GoalDTO {
	var p struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return GoalDTO{
		ID:        i64s(n.ID),
		Text:      p.Text,
		VulnClass: p.VulnClass,
		State:     n.State,
		Origin:    n.Origin,
		TS:        rfc3339(n.CreatedAt),
	}
}

func goalDTOs(in []*db.Node) []GoalDTO {
	out := make([]GoalDTO, 0, len(in))
	for _, n := range in {
		out = append(out, goalDTO(n))
	}
	return out
}

// ConstraintDTO is one operation constraint (allow/deny) for the 总览「约束管理」UI.
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // allow | deny
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}

func taskNodeDTOs(in []*db.Node) []TaskNodeDTO {
	out := make([]TaskNodeDTO, 0, len(in))
	for _, n := range in {
		out = append(out, taskNodeDTO(n))
	}
	return out
}

// ---- Edge (frontend "Edge") — exploration edges and asset edges ----

type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

func edgeDTO(e db.Edge) EdgeDTO {
	return EdgeDTO{Src: i64s(e.From), Dst: i64s(e.To), Rel: e.Rel}
}

func edgeDTOs(in []db.Edge) []EdgeDTO {
	out := make([]EdgeDTO, 0, len(in))
	for _, e := range in {
		out = append(out, edgeDTO(e))
	}
	return out
}

// ---- Coverage asset references ----

type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	out := CoverageAssetRefDTO{
		ID: ref.ID, Kind: ref.Kind, State: ref.State, Summary: ref.Summary, Inherited: ref.Inherited,
	}
	if ref.SourceTaskID > 0 {
		out.SourceTaskID = i64s(ref.SourceTaskID)
	}
	return out
}

// ---- Finding (frontend "Finding") ----

type FindingDTO struct {
	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`

	ID        string `json:"id"`
	FindingID string `json:"finding_id,omitempty"` // standalone findings-table id — the handle for status updates
	VulnClass string `json:"vulnclass"`
	Name      string `json:"name,omitempty"` // 漏洞名称;为空时前端回退展示 vulnclass
	Severity  string `json:"severity"`       // critical | high | medium | low
	Status    string `json:"status"`         // pending | in_progress | confirmed | resolved | fixed | false_positive | ignored | duplicate | risk_accepted
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	Report    string `json:"report,omitempty"` // 详细报告(Markdown);仅详情接口返回,列表为空

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	TS              string            `json:"ts"`
}

// FindingAssetDTO is one asset a finding is anchored to, pre-labelled for display.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// assetLabel renders an asset's most identifying field for compact display.
func assetLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return "#" + i64s(a.ID)
	}
}

// findingPayload mirrors the JSON written by the worker's report_finding tool
// (agent/tools.go addFinding): {vulnclass, severity, summary, evidence:{by,poc}}.
type findingPayload struct {
	VulnClass string          `json:"vulnclass"`
	Name      string          `json:"name"`
	Severity  string          `json:"severity"`
	Summary   string          `json:"summary"`
	Evidence  json.RawMessage `json:"evidence"`
}

func findingDTO(n *db.Node) FindingDTO {
	vulnClass, name, severity, summary, evidence, ok := parseFindingPayloadFast(n.Payload)
	if !ok {
		var p findingPayload
		_ = json.Unmarshal(n.Payload, &p)
		vulnClass = p.VulnClass
		name = p.Name
		severity = p.Severity
		summary = p.Summary
		evidence = rawString(p.Evidence)
	}
	d := FindingDTO{
		ID:        i64s(n.ID),
		VulnClass: vulnClass,
		Name:      name,
		Severity:  severity,
		Status:    db.FindingPending,
		Summary:   summary,
		Evidence:  evidence,
		TS:        rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// parseFindingPayloadFast extracts the 5 fixed findingPayload fields without
// reflection or intermediate json.RawMessage copying. Any escapes, ambiguous case
// keys, duplicate target keys, or invalid UTF-8 fall back to json.Unmarshal.
func parseFindingPayloadFast(raw []byte) (vulnClass, name, severity, summary, evidence string, ok bool) {
	i, n := skipJSONWS(raw, 0), len(raw)
	if i >= n || raw[i] != '{' {
		return "", "", "", "", "", false
	}
	i = skipJSONWS(raw, i+1)
	if i >= n {
		return "", "", "", "", "", false
	}
	if raw[i] == '}' {
		i = skipJSONWS(raw, i+1)
		return "", "", "", "", "", i == n
	}

	var seen uint8
	for {
		if i >= n || raw[i] != '"' {
			return "", "", "", "", "", false
		}
		ks := i + 1
		ke := ks
		for ke < n {
			c := raw[ke]
			if c == '"' {
				break
			}
			if c == '\\' || c < 0x20 || c >= utf8.RuneSelf {
				return "", "", "", "", "", false
			}
			ke++
		}
		if ke >= n {
			return "", "", "", "", "", false
		}
		key := raw[ks:ke]
		i = skipJSONWS(raw, ke+1)
		if i >= n || raw[i] != ':' {
			return "", "", "", "", "", false
		}
		i = skipJSONWS(raw, i+1)
		if i >= n {
			return "", "", "", "", "", false
		}

		switch string(key) {
		case "vulnclass":
			if seen&1 != 0 {
				return "", "", "", "", "", false
			}
			seen |= 1
			s, next, valid := parseSimpleJSONString(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			vulnClass, i = s, next
		case "name":
			if seen&2 != 0 {
				return "", "", "", "", "", false
			}
			seen |= 2
			s, next, valid := parseSimpleJSONString(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			name, i = s, next
		case "severity":
			if seen&4 != 0 {
				return "", "", "", "", "", false
			}
			seen |= 4
			s, next, valid := parseSimpleJSONString(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			severity, i = s, next
		case "summary":
			if seen&8 != 0 {
				return "", "", "", "", "", false
			}
			seen |= 8
			s, next, valid := parseSimpleJSONString(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			summary, i = s, next
		case "evidence":
			if seen&16 != 0 {
				return "", "", "", "", "", false
			}
			seen |= 16
			end, valid := scanJSONValueEnd(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			evidence = string(raw[i:end])
			i = end
		default:
			if klen := len(key); klen == 4 || klen == 7 || klen == 8 || klen == 9 {
				if strings.EqualFold(string(key), "name") ||
					strings.EqualFold(string(key), "summary") ||
					strings.EqualFold(string(key), "severity") ||
					strings.EqualFold(string(key), "evidence") ||
					strings.EqualFold(string(key), "vulnclass") {
					return "", "", "", "", "", false
				}
			}
			end, valid := scanJSONValueEnd(raw, i)
			if !valid {
				return "", "", "", "", "", false
			}
			i = end
		}

		i = skipJSONWS(raw, i)
		if i >= n {
			return "", "", "", "", "", false
		}
		if raw[i] == ',' {
			i = skipJSONWS(raw, i+1)
			continue
		}
		if raw[i] == '}' {
			i = skipJSONWS(raw, i+1)
			if i != n {
				return "", "", "", "", "", false
			}
			return vulnClass, name, severity, summary, evidence, true
		}
		return "", "", "", "", "", false
	}
}

func skipJSONWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

func parseSimpleJSONString(raw []byte, i int) (string, int, bool) {
	n := len(raw)
	if i+4 <= n && raw[i] == 'n' && raw[i+1] == 'u' && raw[i+2] == 'l' && raw[i+3] == 'l' {
		return "", i + 4, true
	}
	if i >= n || raw[i] != '"' {
		return "", 0, false
	}
	start := i + 1
	p := start
	hasNonASCII := false
	for p < n {
		c := raw[p]
		if c == '"' {
			slice := raw[start:p]
			if hasNonASCII && !utf8.Valid(slice) {
				return "", 0, false
			}
			return string(slice), p + 1, true
		}
		if c == '\\' || c < 0x20 {
			return "", 0, false
		}
		if c >= utf8.RuneSelf {
			hasNonASCII = true
		}
		p++
	}
	return "", 0, false
}

// scanJSONValueEnd returns the index right after one valid RFC 8259 JSON value
// starting at i, without allocating or copying.
func scanJSONValueEnd(b []byte, i int) (int, bool) {
	n := len(b)
	if i >= n {
		return 0, false
	}
	const maxDepth = 256
	// depth tracks nested container expectations: 'o' = object expecting key/}, 'a' = array.
	var stack [maxDepth]byte
	depth := 0

	nextToken := func(pos int) (int, bool) {
		pos = skipJSONWS(b, pos)
		for depth > 0 {
			if pos >= n {
				return 0, false
			}
			top := stack[depth-1]
			switch top {
			case '{':
				if b[pos] == '}' {
					depth--
					pos = skipJSONWS(b, pos+1)
					continue
				}
				if b[pos] != ',' {
					return 0, false
				}
				pos = skipJSONWS(b, pos+1)
				if pos >= n || b[pos] != '"' {
					return 0, false
				}
				var ok bool
				pos, ok = scanJSONStringEnd(b, pos)
				if !ok {
					return 0, false
				}
				pos = skipJSONWS(b, pos)
				if pos >= n || b[pos] != ':' {
					return 0, false
				}
				return skipJSONWS(b, pos+1), true
			case '[':
				if b[pos] == ']' {
					depth--
					pos = skipJSONWS(b, pos+1)
					continue
				}
				if b[pos] != ',' {
					return 0, false
				}
				return skipJSONWS(b, pos+1), true
			}
		}
		return pos, true
	}

	for {
		if i >= n {
			return 0, false
		}
		switch b[i] {
		case '"':
			var ok bool
			i, ok = scanJSONStringEnd(b, i)
			if !ok {
				return 0, false
			}
		case '{':
			i = skipJSONWS(b, i+1)
			if i >= n {
				return 0, false
			}
			if b[i] == '}' {
				i++
				break
			}
			if depth >= maxDepth || b[i] != '"' {
				return 0, false
			}
			var ok bool
			i, ok = scanJSONStringEnd(b, i)
			if !ok {
				return 0, false
			}
			i = skipJSONWS(b, i)
			if i >= n || b[i] != ':' {
				return 0, false
			}
			i = skipJSONWS(b, i+1)
			stack[depth] = '{'
			depth++
			continue
		case '[':
			i = skipJSONWS(b, i+1)
			if i >= n {
				return 0, false
			}
			if b[i] == ']' {
				i++
				break
			}
			if depth >= maxDepth {
				return 0, false
			}
			stack[depth] = '['
			depth++
			continue
		case 't':
			if i+4 <= n && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
				i += 4
			} else {
				return 0, false
			}
		case 'f':
			if i+5 <= n && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
				i += 5
			} else {
				return 0, false
			}
		case 'n':
			if i+4 <= n && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
				i += 4
			} else {
				return 0, false
			}
		default:
			var ok bool
			i, ok = scanJSONNumberEnd(b, i)
			if !ok {
				return 0, false
			}
		}

		var ok bool
		i, ok = nextToken(i)
		if !ok {
			return 0, false
		}
		if depth == 0 {
			return i, true
		}
	}
}

func scanJSONStringEnd(b []byte, i int) (int, bool) {
	n := len(b)
	if i >= n || b[i] != '"' {
		return 0, false
	}
	i++
	for i < n {
		c := b[i]
		if c == '"' {
			return i + 1, true
		}
		if c == '\\' {
			i++
			if i >= n {
				return 0, false
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+5 > n {
					return 0, false
				}
				for j := 1; j <= 4; j++ {
					if !isHexDigit(b[i+j]) {
						return 0, false
					}
				}
				i += 5
			default:
				return 0, false
			}
			continue
		}
		if c < 0x20 {
			return 0, false
		}
		i++
	}
	return 0, false
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanJSONNumberEnd(b []byte, i int) (int, bool) {
	n := len(b)
	if i < n && b[i] == '-' {
		i++
	}
	if i >= n {
		return 0, false
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		i++
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return 0, false
	}
	if i < n && b[i] == '.' {
		i++
		if i >= n || b[i] < '0' || b[i] > '9' {
			return 0, false
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < n && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= n || b[i] < '0' || b[i] > '9' {
			return 0, false
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return i, true
}

const hexDigits = "0123456789abcdef"

func appendJSONHTMLSafeString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '\\' && b != '"' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0x0f])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			dst = append(dst, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			if start < i {
				dst = append(dst, s[start:i]...)
			}
			dst = append(dst, `\u202`...)
			dst = append(dst, hexDigits[c&0x0f])
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		dst = append(dst, s[start:]...)
	}
	return append(dst, '"')
}

func appendFindingDTOsJSON(dst []byte, items []FindingDTO) []byte {
	if items == nil {
		return append(dst, "null\n"...)
	}
	if len(items) == 0 {
		return append(dst, "[]\n"...)
	}
	est := 2
	for idx := range items {
		est += 220 + len(items[idx].Evidence) + len(items[idx].Summary) + len(items[idx].Report)
	}
	if cap(dst)-len(dst) < est {
		grown := make([]byte, len(dst), len(dst)+est)
		copy(grown, dst)
		dst = grown
	}
	dst = append(dst, '[')
	for idx := range items {
		if idx > 0 {
			dst = append(dst, ',')
		}
		d := &items[idx]
		dst = append(dst, `{"traffic_count":`...)
		dst = strconv.AppendInt(dst, int64(d.TrafficCount), 10)
		dst = append(dst, `,"evidence_version":`...)
		dst = strconv.AppendInt(dst, d.EvidenceVersion, 10)
		dst = append(dst, `,"report_evidence_version":`...)
		dst = strconv.AppendInt(dst, d.ReportEvidenceVersion, 10)
		dst = append(dst, `,"report_stale":`...)
		dst = strconv.AppendBool(dst, d.ReportStale)
		if len(d.TrafficBindings) > 0 {
			if tb, err := json.Marshal(d.TrafficBindings); err == nil {
				dst = append(dst, `,"traffic_bindings":`...)
				dst = append(dst, tb...)
			}
		}
		dst = append(dst, `,"id":`...)
		dst = appendJSONHTMLSafeString(dst, d.ID)
		if d.FindingID != "" {
			dst = append(dst, `,"finding_id":`...)
			dst = appendJSONHTMLSafeString(dst, d.FindingID)
		}
		dst = append(dst, `,"vulnclass":`...)
		dst = appendJSONHTMLSafeString(dst, d.VulnClass)
		if d.Name != "" {
			dst = append(dst, `,"name":`...)
			dst = appendJSONHTMLSafeString(dst, d.Name)
		}
		dst = append(dst, `,"severity":`...)
		dst = appendJSONHTMLSafeString(dst, d.Severity)
		dst = append(dst, `,"status":`...)
		dst = appendJSONHTMLSafeString(dst, d.Status)
		dst = append(dst, `,"summary":`...)
		dst = appendJSONHTMLSafeString(dst, d.Summary)
		dst = append(dst, `,"evidence":`...)
		dst = appendJSONHTMLSafeString(dst, d.Evidence)
		if d.Report != "" {
			dst = append(dst, `,"report":`...)
			dst = appendJSONHTMLSafeString(dst, d.Report)
		}
		if d.IntentID != "" {
			dst = append(dst, `,"intent_id":`...)
			dst = appendJSONHTMLSafeString(dst, d.IntentID)
		}
		if d.ParamID != "" {
			dst = append(dst, `,"param_id":`...)
			dst = appendJSONHTMLSafeString(dst, d.ParamID)
		}
		if d.TaskID != "" {
			dst = append(dst, `,"task_id":`...)
			dst = appendJSONHTMLSafeString(dst, d.TaskID)
		}
		if d.TaskDescription != "" {
			dst = append(dst, `,"task_description":`...)
			dst = appendJSONHTMLSafeString(dst, d.TaskDescription)
		}
		if d.SourceTaskID != "" {
			dst = append(dst, `,"source_task_id":`...)
			dst = appendJSONHTMLSafeString(dst, d.SourceTaskID)
		}
		if d.Inherited {
			dst = append(dst, `,"inherited":true`...)
		}
		if len(d.Assets) > 0 {
			dst = append(dst, `,"assets":[`...)
			for ai := range d.Assets {
				if ai > 0 {
					dst = append(dst, ',')
				}
				a := &d.Assets[ai]
				dst = append(dst, `{"id":`...)
				dst = appendJSONHTMLSafeString(dst, a.ID)
				dst = append(dst, `,"type":`...)
				dst = appendJSONHTMLSafeString(dst, a.Type)
				dst = append(dst, `,"label":`...)
				dst = appendJSONHTMLSafeString(dst, a.Label)
				dst = append(dst, '}')
			}
			dst = append(dst, ']')
		}
		dst = append(dst, `,"ts":`...)
		dst = appendJSONHTMLSafeString(dst, d.TS)
		dst = append(dst, '}')
	}
	return append(dst, "]\n"...)
}

// findingDTOsForTask converts a task's finding nodes to DTOs, stamping each with
// the owning task's id/description so the global 发现 page can group across tasks.
// meta maps node id → the standalone findings row (id + status + asset ids), so the
// per-task view shows the same triage state and anchored assets as the global page;
// nodes with no row keep the 'pending' default and no finding_id (not editable).
// assets pre-resolves the anchored asset rows for label rendering.
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}

func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	out := make([]FindingDTO, 0, len(in))
	for _, n := range in {
		d := findingDTO(n)
		d.TaskID = taskID
		d.TaskDescription = description
		if m, ok := meta[n.ID]; ok {
			d.FindingID = i64s(m.ID)
			d.Status = m.Status
			d.TrafficCount = m.TrafficCount
			d.Assets = findingAssetDTOs(m.AssetIDs, assets)
		}
		out = append(out, d)
	}
	return out
}

// findingAssetDTOs maps anchored asset ids to display DTOs, skipping ids whose
// asset row is missing (e.g. deleted).
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) []FindingAssetDTO {
	var out []FindingAssetDTO
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{ID: i64s(a.ID), Type: a.Type, Label: assetLabel(a)})
		}
	}
	return out
}

// findingFromDB converts a standalone DBFinding row to a FindingDTO. task_id and
// task_description are empty when the originating task has been deleted (NULL).
func findingFromDB(f *db.DBFinding, assets map[int64]*db.Asset) FindingDTO {
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	d := FindingDTO{
		ID:           i64s(f.ID),
		FindingID:    i64s(f.ID),
		TrafficCount: f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Severity:  f.Severity,
		Status:    status,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		Report:    f.Report,
		TS:        rfc3339(f.CreatedAt),
	}
	d.Assets = findingAssetDTOs(f.AssetIDs, assets)
	if f.TaskID != nil {
		d.TaskID = i64s(*f.TaskID)
		d.TaskDescription = f.TaskDescription
	}
	if f.NodeID != nil {
		d.IntentID = "" // node_id is the finding node, not the intent; keep IntentID empty
	}
	return d
}

// ---- Activity (frontend "Activity") ----

type ActivityDTO struct {
	Seq          int64           `json:"seq"`                 // db Activity.ID
	IntentID     string          `json:"intent_id,omitempty"` // db NodeID
	Worker       string          `json:"worker"`
	TS           string          `json:"ts"` // db CreatedAt
	Kind         string          `json:"kind"`
	Tool         string          `json:"tool,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	IsError      bool            `json:"is_error"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID string          `json:"source_task_id,omitempty"`
	Inherited    bool            `json:"inherited,omitempty"`
	MainSeg      *int            `json:"main_seg,omitempty"` // main-agent conversation segment (nil for non-mainagent rows)
	// token usage (set only on kind='result'); used for per-session token totals.
	InputTokens      *int `json:"input_tokens,omitempty"`
	OutputTokens     *int `json:"output_tokens,omitempty"`
	CacheReadTokens  *int `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	d := ActivityDTO{
		Seq:              a.ID,
		IntentID:         intent,
		Worker:           a.Worker,
		TS:               rfc3339(a.CreatedAt),
		Kind:             a.Kind,
		Tool:             a.Tool,
		ToolUseID:        a.ToolUseID,
		IsError:          a.IsError,
		Summary:          a.Summary,
		Detail:           a.Detail, // list endpoint leaves this empty (lazy)
		Metadata:         a.Metadata,
		InputTokens:      a.InputTokens,
		OutputTokens:     a.OutputTokens,
		CacheReadTokens:  a.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens,
		MainSeg:          a.MainSeg,
	}
	if a.SourceTaskID > 0 {
		d.SourceTaskID = i64s(a.SourceTaskID)
	}
	d.Inherited = a.Inherited
	return d
}

func activityDTOs(in []db.Activity) []ActivityDTO {
	out := make([]ActivityDTO, 0, len(in))
	for _, a := range in {
		out = append(out, activityDTO(a))
	}
	return out
}

// ---- Agent (frontend "Agent") — string id ----

type AgentDTO struct {
	ID               string `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	LLMProfileID     *int64 `json:"llm_profile_id"` // 绑定的 LLM 配置;null=跟随任务/全局
	// P3 触发后处理策略(仅自定义 agent 有意义)。
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	// binding counts (populated only by the list endpoint) — shown on agent cards.
	McpCount   int `json:"mcp_count"`
	SkillCount int `json:"skill_count"`
	ToolCount  int `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	return AgentDTO{
		ID:                 i64s(a.ID),
		Key:                a.Key,
		Name:               a.Name,
		Description:        a.Description,
		Role:               a.Role,
		Builtin:            a.Builtin,
		Enabled:            a.Enabled,
		MaxTurns:           a.MaxTurns,
		RunSecs:            a.RunSecs,
		WebSearch:          a.WebSearch,
		InteractiveShell:   a.InteractiveShell,
		LLMProfileID:       a.LLMProfileID,
		TriggerRunMode:     a.TriggerRunMode,
		TriggerMergeMode:   a.TriggerMergeMode,
		TriggerMaxParallel: a.TriggerMaxParallel,
	}
}

func agentDTOs(in []*db.Agent) []AgentDTO {
	out := make([]AgentDTO, 0, len(in))
	for _, a := range in {
		out = append(out, agentDTO(a))
	}
	return out
}

// ---- LLMProfile (frontend "LLMProfile") — string id ----

type LLMProfileDTO struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Format     string `json:"format"`
	BaseURL    string `json:"base_url,omitempty"`
	Proxy      string `json:"proxy,omitempty"`
	Model      string `json:"model"`
	APIKeyHint string `json:"api_key_hint,omitempty"`
	// 保存済みのキー・プロキシを復号できない（RFC 0006）。再入力を画面が促す。
	KeyUnreadable   bool    `json:"key_unreadable,omitempty"`
	ProxyUnreadable bool    `json:"proxy_unreadable,omitempty"`
	RatePerSecond   float64 `json:"rate_per_second"`
	RatePerMinute   float64 `json:"rate_per_minute"`
	ContextWindowK  int     `json:"context_window_k"`
	ThinkingType    string  `json:"thinking_type"`
	ReasoningEffort string  `json:"reasoning_effort"`
	IsDefault       bool    `json:"is_default"`
	// 轮询(故障转移)参数：priority 越大越先被选中(激活配置恒为链首)；
	// pool_exclude=true 则不作为故障转移目标，但仍可被 agent/任务显式绑定。
	Priority    int  `json:"priority"`
	PoolExclude bool `json:"pool_exclude"`
	// 收发模式：true=流式(SSE) | false=非流式。没有 omitempty —— false 必须出现在
	// 响应里，否则前端读不到「非流式」，开关会回落成默认的流式。
	Streaming bool `json:"streaming"`
	// 单次回复输出上限(0=不发送，由服务端默认值决定)，以及它用哪个请求字段名
	// (''=max_tokens | 'max_completion_tokens'，仅 openai 格式有意义)。
	MaxTokens      int    `json:"max_tokens"`
	MaxTokensField string `json:"max_tokens_field"`
	// 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
	// ''=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
	SessionHeaderKey string `json:"session_header_key"`
	// 本配置对重试的覆盖(建连/空响应/同 provider 安全窗口)。每项 attempts:
	// 0=继承全局策略 | -1=关闭该层重试 | >0=次数；interval_ms: 0=用默认指数退避 |
	// >0=改用该固定毫秒间隔。全 0 = 完全跟随全局，即历史行为。
	Retry db.RetryOverride `json:"retry"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	return LLMProfileDTO{
		ID:               i64s(p.ID),
		Name:             p.Name,
		Format:           p.Format,
		BaseURL:          p.BaseURL,
		Proxy:            maskProxyURL(p.Proxy),
		Model:            p.Model,
		APIKeyHint:       p.APIKeyHint,
		KeyUnreadable:    p.APIKeyUnreadable,
		ProxyUnreadable:  p.ProxyUnreadable,
		RatePerSecond:    p.RatePerSecond,
		RatePerMinute:    p.RatePerMinute,
		ContextWindowK:   p.ContextWindowK,
		ThinkingType:     p.ThinkingType,
		ReasoningEffort:  p.ReasoningEffort,
		IsDefault:        p.IsDefault,
		Priority:         p.Priority,
		PoolExclude:      p.PoolExclude,
		Streaming:        p.Streaming,
		MaxTokens:        p.MaxTokens,
		MaxTokensField:   p.MaxTokensField,
		SessionHeaderKey: p.SessionHeaderKey,
		Retry:            p.Retry,
	}
}

func llmProfileDTOs(in []*db.LLMProfile) []LLMProfileDTO {
	out := make([]LLMProfileDTO, 0, len(in))
	for _, p := range in {
		out = append(out, llmProfileDTO(p))
	}
	return out
}

// idStrings formats a slice of int64 ids as strings (for visibility agent ids).
func idStrings(in []int64) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, i64s(v))
	}
	return out
}
