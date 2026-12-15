package investigation

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Analyze links every observation to selected evidence. Follow-on hypotheses
// require domain-specific evidence and remain manual review in this version.
func Analyze(plan Plan, scope Scope, c Collection) Analysis {
	a := Analysis{EngineVersion: EngineVersion, Hypotheses: []HypothesisResult{}, Timeline: []TimelineEntry{}, Signals: []Signal{}, Limitations: append([]string{}, c.Warnings...), NextSteps: []string{}}
	a.Limitations = append(a.Limitations, locale.T("観測されたイベントは侵害の確定を意味しません。検索結果がなくても、調査範囲外の攻撃を排除することはできません。"), locale.T("HTTP ステータスコードや許可措置だけでは、ファイルの配信・コード実行・アカウント乗っ取り・遮断の成否を判定しません。"))
	events := append([]Event{}, c.Events...)
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].Ref < events[j].Ref
		}
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
	pathRefs := []string{}
	groups := map[string][]Event{}
	missingIdentity, missingCompletion := 0, 0
	for _, e := range events {
		label := locale.T("記録されたパス: ") + e.Path
		if e.Path == "" {
			label = locale.T("パスのない対象関連イベント — 追加フィールドの確認が必要です")
		}
		if e.KnownLiminwall {
			label = locale.T("既知の Liminwall 検証マーカー · ") + label
			a.KnownLiminwallCount++
		}
		a.Timeline = append(a.Timeline, TimelineEntry{Timestamp: e.Timestamp, EvidenceRef: e.Ref, EventID: e.ID, Summary: label, KnownLiminwall: e.KnownLiminwall})
		if e.KnownLiminwall {
			continue
		}
		a.ObservedCount++
		if e.Session == "" && e.SourceIP == "" {
			missingIdentity++
		}
		if e.ResponseComplete == nil || e.Bytes == nil {
			missingCompletion++
		}
		if e.Path == "" {
			continue
		}
		pathRefs = append(pathRefs, e.Ref)
		// alert / 警報 are the edition's labels. 경보 stays so logs mapped with the
		// former Korean label still count as alerts.
		if e.EventKind == "alert" || e.EventKind == "警報" || e.EventKind == "경보" || e.SourceAmbiguous {
			continue
		}
		identity := ""
		if e.Session != "" {
			identity = "session=" + e.Session
		} else if e.SourceIP != "" {
			identity = "source_ip=" + e.SourceIP
		}
		if identity == "" {
			continue
		}
		source := e.Source
		if source == "" {
			source = e.FileName
		}
		target := strings.ToLower(e.Target)
		if target == "" {
			target = scope.Target
		}
		// Source and target are separate from identity; a repeated IP in two
		// sources is never treated as a common actor or causal chain.
		keyBytes, _ := json.Marshal([]string{source, target, identity})
		key := string(keyBytes)
		groups[key] = append(groups[key], e)
	}
	if missingIdentity > 0 {
		a.Limitations = append(a.Limitations, fmt.Sprintf(locale.T("イベント %d 件にセッション・送信元がないため、リクエストの流れをまとめられません。"), missingIdentity))
	}
	if missingCompletion > 0 {
		a.Limitations = append(a.Limitations, fmt.Sprintf(locale.T("イベント %d 件で応答完了・送信バイト数の情報が揃っていないため、実際の配信範囲を判断できません。"), missingCompletion))
	}
	if a.KnownLiminwallCount > 0 {
		a.Limitations = append(a.Limitations, locale.T("保存済みの Liminwall 実行 UUID と一致したマーカーはタイムラインに別表示し、疑わしい流れから除外しました。ヘッダーのマーカー自体は、リクエスト元の身元を認証するものではありません。"))
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sequenceRefs := []string{}
	signalOverflow := false
	for _, key := range keys {
		g := groups[key]
		found := false
		for start := 0; start < len(g) && !found; start++ {
			paths := map[string]bool{}
			refs := []string{}
			ids := map[string]bool{}
			for end := start; end < len(g) && !g[end].Timestamp.After(g[start].Timestamp.Add(10*time.Minute)); end++ {
				e := g[end]
				p, _ := normalizedPath(e.Path)
				base := strings.TrimRight(scope.PathPrefix, "/")
				if p == base || p == base+"/" {
					continue
				}
				if ids[e.ID] {
					continue
				}
				ids[e.ID] = true
				paths[p] = true
				refs = append(refs, e.Ref)
			}
			if len(paths) >= 2 {
				if len(a.Signals) >= 50 {
					signalOverflow = true
					found = true
					continue
				}
				var keyParts []string
				_ = json.Unmarshal([]byte(key), &keyParts)
				shownKey := strings.Join(keyParts, " · ")
				a.Signals = append(a.Signals, Signal{Kind: "multi_path_requests", Key: shownKey, Summary: fmt.Sprintf(locale.T("同一のログ出所・対象・セッションまたは送信元から、10 分以内に異なるパス %d 個へのイベントが観測されました。通常のリソース読み込みや共有 IP も考えられる説明です。"), len(paths)), EvidenceRefs: refs})
				sequenceRefs = append(sequenceRefs, refs...)
				found = true
			}
		}
	}
	if signalOverflow {
		a.Limitations = append(a.Limitations, locale.T("リクエストフローの表示上限 50 件を超えました。期間やパスを絞って追加調査してください。"))
	}
	for _, h := range plan.Hypotheses {
		r := HypothesisResult{HypothesisID: h.ID, Status: "manual_review", Summary: locale.T("この後続仮説は、別のログと成立条件の確認が必要です。現在の自動分析では検証していません。"), EvidenceRefs: []string{}, NextSteps: append([]string{}, h.NextSteps...)}
		switch h.ID {
		case "path_access":
			if len(pathRefs) > 0 {
				r.Status = "observed"
				r.Summary = fmt.Sprintf(locale.T("選択した資産・期間・パスの範囲でイベント %d 件を観測しました。パスの記録だけでは、悪用の成否を判断しません。"), len(pathRefs))
				r.EvidenceRefs = pathRefs
			} else if !c.Complete {
				r.Status = "insufficient_data"
				r.Summary = locale.T("収集範囲またはパースに欠落があるため、「観測なし」という結論は出せません。")
			} else if a.ObservedCount > 0 {
				r.Status = "insufficient_data"
				r.Summary = locale.T("対象イベントはありますがリクエストパスがないため、脆弱なパスへのアクセスの有無を確認できません。")
			} else {
				r.Status = "not_observed"
				r.Summary = locale.T("確認した調査範囲では、既知の Liminwall マーカーを除く関連パスのイベントは観測されませんでした。侵害がなかったという意味ではありません。")
			}
		case "multi_path":
			if len(sequenceRefs) > 0 {
				r.Status = "suspicious"
				r.Summary = locale.T("短時間に複数パスへのリクエストの流れがあるため、確認が必要です。ファイル収集の成功や同一の攻撃者であることを確認したわけではありません。")
				r.EvidenceRefs = sequenceRefs
			} else if !c.Complete || missingIdentity > 0 || a.ObservedCount > len(pathRefs) {
				r.Status = "insufficient_data"
				r.Summary = locale.T("収集の欠落、またはセッション・送信元・パスの不足により、複数パスのリクエストフローを十分に評価できません。")
			} else {
				r.Status = "not_observed"
				r.Summary = locale.T("現在の範囲では、同一のログ出所・対象・セッションまたは送信元による 10 分以内の複数パスの流れは観測されませんでした。")
			}
		}
		a.Hypotheses = append(a.Hypotheses, r)
	}
	if scope.PathPrefix == "" || scope.PathPrefix == "/" {
		a.Limitations = append(a.Limitations, locale.T("特定の脆弱パスが指定されていません。資産全体のパス観測であり、脆弱性との関連性は別途確認が必要です。"))
	}
	a.Summary = fmt.Sprintf(locale.T("調査範囲のイベント %d 件と、既知の Liminwall 検証マーカー %d 件を分離しました。侵害の有無は、観測根拠と追加調査で判断します。"), a.ObservedCount, a.KnownLiminwallCount)
	if !c.Complete {
		a.Summary += locale.T(" 収集に欠落があるため、「観測なし」を確定できません。")
		a.NextSteps = append(a.NextSteps, locale.T("収集の警告を解消し、同じ資産・期間の証跡を再提出してください。"))
	}
	if len(a.Signals) > 0 {
		a.NextSteps = append(a.NextSteps, locale.T("複数パスの流れが通常利用・承認済みの点検かどうかを、元のログと運用履歴で照合してください。"))
	}
	a.NextSteps = append(a.NextSteps, locale.T("仮説ごとの成立条件と、必要な追加ログを確認してください。"), locale.T("確認された行動に合った検知ルールを検討し、既存の防御検証で効果を確認してください。"))
	return a
}
