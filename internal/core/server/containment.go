package server

import (
	"errors"
	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

func auditTarget(kind, target string) string {
	if kind != "http" && kind != "socks5" {
		return target
	}
	if ip, err := netip.ParseAddr(target); err == nil && ip.Zone() == "" {
		return ip.String()
	}
	if !readableHostName(target) {
		return "(invalid)"
	}
	return target
}

// readableHostName reports whether target is a host name made of DNS labels (letters, digits and
// hyphens), with or without a trailing dot.
func readableHostName(target string) bool {
	if len(target) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(target, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (m *Manager) recordContainment(id int64, kind, target, reason string, stage containment.Stage) {
	if m.pg == nil {
		return
	}
	if err := m.pg.RecordContainment(id, kind, auditTarget(kind, target), reason, string(stage)); err != nil {
		log.Printf("[containment] task %d audit write failed: %v", id, err)
	}
}
func (m *Manager) noteDenial(id int64, kind, target, reason string) {
	m.afterDenial(id, kind, target, reason, m.containment.Deny(id))
}
func (m *Manager) afterDenial(id int64, kind, target, reason string, stage containment.Stage) {
	if stage == containment.Quarantined {
		if t, ok := m.Task(strconv.FormatInt(id, 10)); ok {
			m.notifyForbidden(t, "containment", "拒否された操作が繰り返されました")
		}
	}
	m.recordContainment(id, kind, target, reason, stage)
	if stage == containment.Cooling {
		// The policy already cut the task off; the notice only reports it.
		if t, ok := m.Task(strconv.FormatInt(id, 10)); ok {
			m.announceContainment(t, notify.EventTaskCooldown, containmentReasonRepeatedDenials)
		}
	}
}
func (m *Manager) checkTaskEgress(id int64, host, kind string) error {
	t, ok := m.Task(strconv.FormatInt(id, 10))
	if !ok {
		return errors.New("タスクを確認できません")
	}
	if _, held := t.QuarantineReason(); held {
		return containment.ErrQuarantined
	}
	if stage, err := m.containment.CheckCooling(id); err != nil {
		if errors.Is(err, containment.ErrCooling) {
			m.afterDenial(id, kind, host, "冷却中の接続", stage)
		}
		return err
	}
	err := m.pg.Assets().CheckConnect(id, host)
	var denied *db.ScopeDenial
	if errors.As(err, &denied) || errors.Is(err, db.ErrNoTaskAllowRules) {
		m.noteDenial(id, kind, host, "許可ルールによる拒否")
	}
	return err
}
func (m *Manager) notifyForbidden(t *Task, tool, reason string) {
	m.forbiddenMu.RLock()
	fn := m.onForbidden
	m.forbiddenMu.RUnlock()
	if fn != nil {
		fn(t, tool, reason)
	}
}
func (s *Server) taskContainment(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	events, err := s.m.pg.ContainmentEvents(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "遮断の履歴を読み込めません")
		return
	}
	stage := "normal"
	if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
		if _, q := t.QuarantineReason(); q {
			stage = "quarantined"
		}
	}
	if stage == "normal" && s.m.containment != nil {
		switch s.m.containment.Admit(id, nil) {
		case containment.ErrCooling:
			stage = "cooling"
		case containment.ErrQuarantined:
			stage = "quarantined"
		}
	}
	writeJSON(w, 200, map[string]any{
		"stage":           stage,
		"events":          events,
		"runner_observer": s.runnerObs.snapshot(),
	})
}
