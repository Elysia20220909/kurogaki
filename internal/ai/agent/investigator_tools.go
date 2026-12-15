package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/defense/investigation"
)

type investigatorPlanInput struct {
	Action       string   `json:"action"`
	Reason       string   `json:"reason"`
	Hypothesis   string   `json:"hypothesis"`
	Objective    string   `json:"objective"`
	EvidenceRefs []string `json:"evidence_refs"`
	NeededLogs   []string `json:"needed_logs"`
	NextSteps    []string `json:"next_steps"`
}

func certDecode(in json.RawMessage, out any) error {
	if len(in) > 16000 {
		return investigation.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return investigation.ErrInvalid
	}
	return nil
}
func certArray(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}
func certObject(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}
func (r *investigatorRun) validateRefs(refs []string, require bool) error {
	if (require && len(refs) == 0) || len(refs) > 10 {
		return errors.New(locale.T("実際の根拠 ref が1~10件必要です"))
	}
	for _, ref := range refs {
		if !r.seen[ref] {
			return errors.New(locale.T("今回の実行で読み取っていない根拠 ref です"))
		}
	}
	return nil
}

func (r *investigatorRun) planTool() actool.CoreTool {
	return writeTool("plan_investigation", locale.T("調査の仮説と次の作業を1つ決めるか、証拠不足・調査完了として中断します。根拠が変わったら再計画し、既存の作業は繰り返さないでください。"), certObject(map[string]any{
		"action": map[string]any{"type": "string", "enum": []string{"investigate", "complete", "insufficient_data"}}, "reason": str(locale.T("現在の証拠でこの決定をした理由")), "hypothesis": str(locale.T("まだ確認されていない条件付きの仮説")), "objective": str(locale.T("作業担当がログで確認する具体的な行動")), "evidence_refs": certArray(locale.T("すでに確認した元の根拠 ref; 最初の計画では空にしてください")), "needed_logs": certArray(locale.T("不足しているログと必要なフィールド")), "next_steps": certArray(locale.T("残りの調査と検知改善の提案")),
	}, "action", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if err := ctx.Err(); err != nil {
			return actool.Errorf(locale.T("調査は終了しました")), nil
		}
		var a investigatorPlanInput
		if err := certDecode(in, &a); err != nil {
			return actool.Errorf(locale.T("計画の入力形式が正しくありません")), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.decision != nil {
			return actool.Errorf(locale.T("今回のラウンドの計画は、すでに提出されています。新しい計画は次のラウンドで提出してください")), nil
		}
		if a.Action != "investigate" && a.Action != "complete" && a.Action != "insufficient_data" {
			return actool.Errorf(locale.T("対応していない計画の状態です")), nil
		}
		if strings.TrimSpace(a.Reason) == "" || len(a.Reason) > 1600 || len(a.Hypothesis) > 1200 || len(a.Objective) > 1200 || certStrings(a.NeededLogs, 8, 500) != nil || certStrings(a.NextSteps, 8, 500) != nil {
			return actool.Errorf(locale.T("計画の内容が空か、上限を超えています")), nil
		}
		if err := r.validateRefs(a.EvidenceRefs, false); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Action == "investigate" {
			if strings.TrimSpace(a.Hypothesis) == "" || strings.TrimSpace(a.Objective) == "" {
				return actool.Errorf(locale.T("仮説と具体的な調査作業が必要です")), nil
			}
			for _, intent := range r.report.Intents {
				if strings.EqualFold(strings.TrimSpace(intent.Objective), strings.TrimSpace(a.Objective)) {
					return actool.Errorf(locale.T("すでに実行した作業です。新しい証拠をたどるか、必要なログを残して中断してください")), nil
				}
			}
		}
		if a.Action == "complete" && (len(r.report.Intents) == 0 || len(r.report.Observations) == 0) {
			return actool.Errorf(locale.T("ログを調査する前には完了できません。調査するか、資料不足として中断してください")), nil
		}
		r.decision = &a
		d := InvestigatorDecision{Round: r.round, Action: a.Action, Reason: a.Reason, EvidenceRefs: a.EvidenceRefs}
		r.report.Decisions = append(r.report.Decisions, d)
		r.report.Gaps = certUniqueStrings(append(r.report.Gaps, a.NeededLogs...))
		r.report.NextSteps = certUniqueStrings(append(r.report.NextSteps, a.NextSteps...))
		r.emitLocked(InvestigatorProgress{Kind: "decision", Summary: a.Reason, Decision: &d, EvidenceRefs: a.EvidenceRefs})
		return jsonResult(map[string]any{"saved": true, "action": a.Action, "instruction": locale.T("今回のラウンドの計画が保存されました。簡潔に終了してください。ホストが作業担当を実行します。")})
	})
}

// ValidateInvestigationSearch is shared with callers for defense in depth. No
// wildcard target, widened time window, or escape from the original path is
// possible through the typed query tool.
func ValidateInvestigationSearch(base investigation.Scope, q InvestigationSearch) error {
	if err := investigation.ValidateScope(q.Scope, time.Now()); err != nil {
		return err
	}
	if !strings.EqualFold(q.Scope.Target, base.Target) || q.Scope.Start.Before(base.Start) || q.Scope.End.After(base.End) || !q.Scope.Start.Before(q.Scope.End) {
		return errors.New(locale.T("検索は、最初の対象と時間範囲を超えられません"))
	}
	if base.PathPrefix != "" && (q.Scope.PathPrefix == "" || !investigation.MatchPath(q.Scope.PathPrefix, base.PathPrefix)) {
		return errors.New(locale.T("検索のパスは、最初のパス範囲内にしてください"))
	}
	if q.Offset < 0 || q.Offset > investigation.MaxEvents || q.Remote && q.Offset != 0 {
		return investigation.ErrInvalid
	}
	for _, s := range []string{q.SourceIP, q.User, q.Session, q.EventKind, q.PathContains} {
		if len(s) > 256 || !utf8.ValidString(s) || strings.ContainsAny(s, "\r\n\x00") {
			return investigation.ErrInvalid
		}
	}
	return nil
}

func (r *investigatorRun) searchTool() actool.CoreTool {
	scopeSchema := certObject(map[string]any{"target": str(locale.T("最初の対象を維持")), "path_prefix": str(locale.T("最初の範囲内のパスの接頭辞")), "start": str(locale.T("RFC3339; 最初の開始以降")), "end": str(locale.T("RFC3339; 最初の終了以前"))})
	return readTool("search_evidence", locale.T("構造化された条件でログを検索します。既定では、収集されたファイル/ログから検索します。remote=true のときだけ、接続された Splunk に読み取り専用の追加検索を行います。結果は20件ずつで、原文は read_evidence で確認してください。同じ条件の繰り返しではなく、offset で次のページを要求してください。"), certObject(map[string]any{
		"scope": scopeSchema, "source_ip": str(locale.T("完全に一致する送信元 IP")), "user": str(locale.T("完全に一致するアカウント")), "session": str(locale.T("完全に一致するセッション")), "event_kind": str(locale.T("完全に一致するイベントの種類")), "path_contains": str(locale.T("パスに含まれるリテラル文字列")), "remote": map[string]any{"type": "boolean"}, "offset": map[string]any{"type": "integer", "minimum": 0},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var q InvestigationSearch
		if err := certDecode(in, &q); err != nil {
			return actool.Errorf(locale.T("検索の入力形式が正しくありません")), nil
		}
		base := r.report.Scope
		if q.Scope.Target == "" {
			q.Scope.Target = base.Target
		}
		if q.Scope.Start.IsZero() {
			q.Scope.Start = base.Start
		}
		if q.Scope.End.IsZero() {
			q.Scope.End = base.End
		}
		if q.Scope.PathPrefix == "" {
			q.Scope.PathPrefix = base.PathPrefix
		}
		if err := ValidateInvestigationSearch(base, q); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := ctx.Err(); err != nil {
			return actool.Errorf(locale.T("調査は終了しました")), nil
		}
		r.mu.Lock()
		if r.emptyCompleteScope && len(r.events) == 0 {
			r.mu.Unlock()
			return actool.Errorf(locale.T("調査範囲全体で収集されたイベントがありません。フィルターを変えて繰り返さず、record_observation で資料不足と、対応付け・収集状態の確認を記録してください")), nil
		}
		// Event kinds are normalized values, not guessed product/sourcetype
		// names. Do not disguise a misspelled kind as a meaningful zero result.
		if !q.Remote && q.EventKind != "" && len(r.events) > 0 {
			kinds := map[string]int{}
			for _, e := range r.events {
				if e.EventKind != "" {
					kinds[e.EventKind]++
				}
			}
			if len(kinds) > 0 && kinds[q.EventKind] == 0 {
				available, _ := json.Marshal(certCounts(kinds))
				r.mu.Unlock()
				return actool.Errorf(fmt.Sprintf(locale.T("保存されたログに、この event_kind の値がありません。実際の種類は %s です。種類のフィルターを外すか、実際の値を使ってください"), string(available))), nil
			}
		}
		page := q
		page.Offset = 0
		pageKey, _ := json.Marshal(page)
		if total, ok := r.queryTotals[string(pageKey)]; ok && q.Offset >= total {
			r.mu.Unlock()
			return actool.Errorf(locale.T("この検索には次のページがありません。確保した根拠を記録するか、必要なログを残してください")), nil
		}
		key, _ := json.Marshal(q)
		if r.queryKeys[string(key)] {
			r.mu.Unlock()
			return actool.Errorf(locale.T("同じ検索はすでに実行しました。既存の根拠か次のページを確認してください")), nil
		}
		if q.Remote && (r.opts.Search == nil || r.remoteQueries >= 3) {
			r.mu.Unlock()
			return actool.Errorf(locale.T("Splunk の追加検索を使えないか、3回の上限を使い切りました。必要なログを記録してください")), nil
		}
		if err := r.provider.query(); err != nil {
			r.mu.Unlock()
			return actool.Errorf(err.Error()), nil
		}
		r.queryKeys[string(key)] = true
		r.report.Searches = append(r.report.Searches, q)
		if q.Remote {
			r.remoteQueries++
		}
		r.mu.Unlock()
		var selected []investigation.Event
		if q.Remote {
			c, err := r.opts.Search(ctx, q)
			if err != nil {
				return actool.Errorf(locale.T("Splunk の検索に失敗しました。接続状態・ログのフィールド・許可範囲を確認してください")), nil
			}
			body, err := json.Marshal(c)
			r.mu.Lock()
			defer r.mu.Unlock()
			if err != nil || len(c.Events) > investigation.MaxEvents || len(body)+r.evidenceBytes > 24<<20 {
				return actool.Errorf(locale.T("追加の証跡の保存上限を超えました。より狭い範囲が必要です")), nil
			}
			if err := ValidateInvestigationSearch(q.Scope, InvestigationSearch{Scope: c.Scope}); err != nil {
				return actool.Errorf(locale.T("検索の応答が、リクエストの範囲を外れています")), nil
			}
			for _, e := range c.Events {
				if e.Ref == "" || !r.inScope(e, q.Scope) {
					continue
				}
				if old, ok := r.events[e.Ref]; ok && (old.Raw != e.Raw || old.FileName != e.FileName || old.Line != e.Line) {
					return actool.Errorf(locale.T("追加の証跡の根拠の識別子が、既存の証跡と衝突しています")), nil
				}
			}
			r.report.Collections = append(r.report.Collections, c)
			r.evidenceBytes += len(body)
			r.report.Gaps = certUniqueStrings(append(r.report.Gaps, c.Warnings...))
			if !c.Complete {
				r.report.Gaps = certUniqueStrings(append(r.report.Gaps, locale.T("追加の Splunk 検索結果に、収集範囲または切り詰めの警告があります。")))
			}
			for _, e := range c.Events {
				if e.Ref != "" && r.inScope(e, q.Scope) {
					r.events[e.Ref] = e
					if certMatch(e, q) {
						selected = append(selected, e)
					}
				}
			}
			if c.Complete && len(r.events) == 0 && q.Scope.Target == base.Target && q.Scope.Start.Equal(base.Start) && q.Scope.End.Equal(base.End) && q.Scope.PathPrefix == base.PathPrefix && q.SourceIP == "" && q.User == "" && q.Session == "" && q.EventKind == "" && q.PathContains == "" {
				r.emptyCompleteScope = true
			}
			return r.searchResultLocked(q, selected)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, e := range r.events {
			if r.inScope(e, q.Scope) && certMatch(e, q) {
				selected = append(selected, e)
			}
		}
		return r.searchResultLocked(q, selected)
	})
}

func certMatch(e investigation.Event, q InvestigationSearch) bool {
	return (q.SourceIP == "" || e.SourceIP == q.SourceIP) && (q.User == "" || e.User == q.User) && (q.Session == "" || e.Session == q.Session) && (q.EventKind == "" || e.EventKind == q.EventKind) && (q.PathContains == "" || strings.Contains(e.Path, q.PathContains))
}
func (r *investigatorRun) searchResultLocked(q InvestigationSearch, selected []investigation.Event) (actool.Result, error) {
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].Timestamp.Equal(selected[j].Timestamp) {
			return selected[i].Ref < selected[j].Ref
		}
		return selected[i].Timestamp.Before(selected[j].Timestamp)
	})
	total := len(selected)
	page := q
	page.Offset = 0
	key, _ := json.Marshal(page)
	if r.queryTotals == nil {
		r.queryTotals = map[string]int{}
	}
	r.queryTotals[string(key)] = total
	start := min(q.Offset, total)
	end := min(start+20, total)
	rows := make([]investigation.Event, 0, end-start)
	refs := make([]string, 0, end-start)
	for _, e := range selected[start:end] {
		r.seen[e.Ref] = true
		refs = append(refs, e.Ref)
		e.Raw = ""
		e.Path = certClip(e.Path, 400)
		e.User = certClip(e.User, 160)
		e.Session = certClip(e.Session, 160)
		e.Action = certClip(e.Action, 160)
		rows = append(rows, e)
	}
	r.emitLocked(InvestigatorProgress{Kind: "query", Summary: fmt.Sprintf(locale.T("検索結果%d件のうち%d件を確認しました。"), total, len(rows)), EvidenceRefs: refs})
	return jsonResult(map[string]any{"events": rows, "total_matches": total, "next_offset": end, "has_more": end < total, "scope": q.Scope, "all_scope_empty": r.emptyCompleteScope, "instruction": locale.T("結果を確保できたら、原文を確認して record_observation で先に保存してください。0件で has_more=false なら、offset を変えて繰り返さないでください。"), "warning": locale.T("検索した証跡の一部分です。観測なしは、侵害なしではありません。raw は read_evidence で確認してください。")})
}

func (r *investigatorRun) readTool() actool.CoreTool {
	return readTool("read_evidence", locale.T("元の根拠を最大5件確認します。ref は search_evidence で提供された実際の識別子にしてください。原文が長い場合は4096バイトまでのみ表示し、全体の原文はローカルの証跡に保存されます。"), certObject(map[string]any{"refs": certArray(locale.T("確認する根拠 ref の一覧"))}, "refs"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if ctx.Err() != nil {
			return actool.Errorf(locale.T("調査は終了しました")), nil
		}
		var a struct {
			Refs []string `json:"refs"`
		}
		if certDecode(in, &a) != nil || len(a.Refs) == 0 || len(a.Refs) > 5 {
			return actool.Errorf(locale.T("ref が1~5件必要です")), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if err := r.validateRefs(a.Refs, true); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rows := make([]map[string]any, 0, len(a.Refs))
		for _, ref := range a.Refs {
			e := r.events[ref]
			r.rawSeen[ref] = true
			rows = append(rows, map[string]any{"ref": ref, "file_name": e.FileName, "line": e.Line, "known_liminwall": e.KnownLiminwall, "source_ambiguous": e.SourceAmbiguous, "raw_excerpt": certClip(e.Raw, 4096), "raw_truncated": len(e.Raw) > 4096, "timestamp": e.Timestamp})
		}
		return jsonResult(rows)
	})
}

func (r *investigatorRun) observationTool() actool.CoreTool {
	return writeTool("record_observation", locale.T("AI の観測・推論・資料不足を記録します。observed は、提供された raw_previews または read_evidence の原文に直接記録された行動にのみ使ってください。inferred には、正常な代替説明と検証方法が必要です。存在しない、または今回の実行で読み取っていない根拠は引用できません。"), certObject(map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"observed", "inferred", "insufficient_data"}}, "summary": str(locale.T("根拠が直接示す内容と解釈の範囲")), "evidence_refs": certArray(locale.T("実際に確認したイベント ref")), "alternatives": certArray(locale.T("正常な行為・別の解釈および反証の可能性")), "next_steps": certArray(locale.T("不足しているログと、次の調査・検知改善"))}, "kind", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if ctx.Err() != nil {
			return actool.Errorf(locale.T("調査は終了しました")), nil
		}
		var a struct {
			Kind         string   `json:"kind"`
			Summary      string   `json:"summary"`
			EvidenceRefs []string `json:"evidence_refs"`
			Alternatives []string `json:"alternatives"`
			NextSteps    []string `json:"next_steps"`
		}
		if certDecode(in, &a) != nil {
			return actool.Errorf(locale.T("観測の入力形式が正しくありません")), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.report.Observations) >= 24 {
			return actool.Errorf(locale.T("観測記録の上限に達しました")), nil
		}
		if a.Kind != "observed" && a.Kind != "inferred" && a.Kind != "insufficient_data" {
			return actool.Errorf(locale.T("対応していない観測の種類です")), nil
		}
		if strings.TrimSpace(a.Summary) == "" || len(a.Summary) > 1600 || certStrings(a.Alternatives, 6, 500) != nil || certStrings(a.NextSteps, 6, 500) != nil {
			return actool.Errorf(locale.T("観測の内容が空か、上限を超えています")), nil
		}
		if err := r.validateRefs(a.EvidenceRefs, a.Kind != "insufficient_data"); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Kind == "inferred" && len(a.Alternatives) == 0 {
			return actool.Errorf(locale.T("推論には、正常な代替説明か別の解釈を残してください")), nil
		}
		if a.Kind == "insufficient_data" && len(a.NextSteps) == 0 {
			return actool.Errorf(locale.T("資料不足には、必要なログまたは次の調査項目を残してください")), nil
		}
		known := false
		for _, ref := range a.EvidenceRefs {
			if a.Kind == "observed" && !r.rawSeen[ref] {
				return actool.Errorf(locale.T("観測の根拠の原文を、先に read_evidence で確認してください")), nil
			}
			known = known || r.events[ref].KnownLiminwall
		}
		if known {
			a.Alternatives = append(a.Alternatives, locale.T("引用した根拠に Liminwall の再現トラフィックが含まれています。このリクエスト自体を、外部からの侵害とは分類できません。"))
		}
		o := InvestigatorObservation{ID: fmt.Sprintf("observation-%d", len(r.report.Observations)+1), IntentID: r.intentID, Kind: a.Kind, Summary: a.Summary, EvidenceRefs: a.EvidenceRefs, Alternatives: a.Alternatives, NextSteps: a.NextSteps, KnownLiminwall: known}
		r.report.Observations = append(r.report.Observations, o)
		r.report.NextSteps = certUniqueStrings(append(r.report.NextSteps, a.NextSteps...))
		if a.Kind == "insufficient_data" {
			r.report.Gaps = certUniqueStrings(append(r.report.Gaps, a.Summary))
		}
		r.emitLocked(InvestigatorProgress{Kind: "observation", Summary: o.Summary, Observation: &o, EvidenceRefs: o.EvidenceRefs})
		return jsonResult(map[string]any{"saved": true, "observation": o, "assessment": "AI interpretation; references validated, semantic claim not independently verified"})
	})
}
