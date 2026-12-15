package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// RFC 0002 risk "正当な診断が止まる": a recorded denied connection can become an allow-rule
// candidate. The candidate is a disabled allow rule, so it changes no gate decision. Switching it
// on is a person's explicit act through the existing rule routes (behind requireAuth), and for a
// public host that act is refused until a verified ownership (RFC 0002 stage 4) covers it. The gate
// still judges ownership on every connection, so an ownership that later expires closes it again.

var (
	errAllowCandidateNotConnection = locale.T("通信の拒否の記録だけを、許可ルールの候補にできます")
	errAllowCandidateBadTarget     = locale.T("この記録の接続先は、許可ルールの候補にできません")
	errAllowCandidateNoteFmt       = locale.T("遮断の記録 #%d から作った候補")
	errAllowRuleNeedsOwnershipFmt  = locale.T("公開された対象の許可ルールは、所有を確かめてから有効にしてください: %s")
)

// allowCandidateRule turns a denied connection into a disabled allow rule for exactly the denied
// host. Anything that is not a readable destination is refused, and so is a Tor hidden service,
// which no allow rule may open.
func allowCandidateRule(e db.ContainmentEvent) (taskInterceptRuleReq, error) {
	if e.Kind != "http" && e.Kind != "socks5" {
		return taskInterceptRuleReq{}, errors.New(errAllowCandidateNotConnection)
	}
	note := fmt.Sprintf(errAllowCandidateNoteFmt, e.ID)
	host := strings.ToLower(strings.TrimSuffix(e.Target, "."))
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return taskInterceptRuleReq{Action: "allow", Kind: "exact_ip", Pattern: ip.String(), Note: note}, nil
	}
	if !readableHostName(host) || torpolicy.HostIsOnion(host) {
		return taskInterceptRuleReq{}, errors.New(errAllowCandidateBadTarget)
	}
	return taskInterceptRuleReq{Action: "allow", Kind: "exact_domain", Pattern: host, Note: note}, nil
}

// allowRuleEnableRefusal says why switching rule on must be refused: it is an allow rule for a
// public host no live verified ownership covers. Substring and range rules cannot name one host,
// so they are left to the gate, which judges ownership per candidate.
func allowRuleEnableRefusal(rule taskInterceptRuleReq, owned db.OwnedTargets) error {
	if !rule.Enabled || rule.Action != "allow" {
		return nil
	}
	host := strings.TrimSpace(rule.Pattern)
	switch rule.Kind {
	case "exact_domain", "exact_ip":
	case "exact_url":
		u, err := url.Parse(host)
		if err != nil {
			return fmt.Errorf(errAllowRuleNeedsOwnershipFmt, rule.Pattern)
		}
		host = u.Hostname()
	default:
		return nil
	}
	if db.HostNeedsOwnership(host) && !owned.Covers(host) {
		return fmt.Errorf(errAllowRuleNeedsOwnershipFmt, rule.Pattern)
	}
	return nil
}

// refuseUnownedEnable answers 409 (and reports true) when a request would switch a saved, disabled
// rule on and the ownership check refuses it. next is the rule as the request leaves it; nil means
// the saved rule itself switched on (the toggle route). A missing rule answers 404.
func refuseUnownedEnable(w http.ResponseWriter, pg *db.DB, taskID, ruleID int64, next *taskInterceptRuleReq) bool {
	rules, err := pg.Assets().ListTaskInterceptRules(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return true
	}
	var saved *db.AssetInterceptRule
	for i := range rules {
		if rules[i].ID == ruleID {
			saved = &rules[i]
			break
		}
	}
	if saved == nil {
		writeErr(w, 404, "rule not found")
		return true
	}
	if next == nil {
		next = &taskInterceptRuleReq{Enabled: true, Action: saved.Action, Kind: saved.Kind, Pattern: saved.Pattern}
	}
	if saved.Enabled || !next.Enabled {
		return false
	}
	owned, err := pg.VerifiedOwnerships()
	if err != nil {
		writeErr(w, 500, err.Error())
		return true
	}
	if err := allowRuleEnableRefusal(*next, owned); err != nil {
		writeErr(w, 409, err.Error())
		return true
	}
	return false
}

// POST /api/tasks/{id}/containment/{eid}/allow-candidate — saves the denied host of one recorded
// connection as a disabled allow rule (once per host), and says whether enabling it will need a
// verified ownership first.
func (s *Server) taskAllowCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	eventID, ok := pathInt(r, "eid")
	if !ok || eventID <= 0 {
		writeErr(w, 400, "bad event id")
		return
	}
	event, err := pg.ContainmentEvent(r.Context(), taskID, eventID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "event not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cand, err := allowCandidateRule(event)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, created, err := pg.Assets().CreateAllowCandidate(taskID, cand.Kind, cand.Pattern, cand.Note)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	owned, err := pg.VerifiedOwnerships()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		log.Printf("[containment] task %d: allow-rule candidate %d saved disabled from event %d", taskID, rule.ID, eventID)
	}
	writeJSON(w, 200, map[string]any{
		"rule":            rule,
		"created":         created,
		"needs_ownership": db.HostNeedsOwnership(rule.Pattern),
		"owned":           owned.Covers(rule.Pattern),
	})
}
