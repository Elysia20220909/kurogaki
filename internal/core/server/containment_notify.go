package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// Containment notices (RFC 0005). A quarantine or a cooldown is queued as a notification event,
// and the notifier sends it to every enabled channel as it does a finding. The notice carries
// the task id, the task name, a reason category and the time: never the refused command, the
// rule text, a request body or a credential. It is queued after the task is stopped, and a
// notice that cannot be queued is logged and recorded; it never lifts or weakens containment.

// Reason categories. The guard's reason is free text (a rule's message, the command it matched),
// so the notice names the category instead.
const (
	containmentReasonForbiddenCall   = "forbidden_call"   // a deny rule a person wrote, or the fixed Tor floor
	containmentReasonRepeatedDenials = "repeated_denials" // stage 5b: refusals kept coming
)

// containmentNoticeTimeout bounds queueing a notice. Cooldown is queued from the proxy's
// connection path, so it must not wait long on a slow database.
const containmentNoticeTimeout = 2 * time.Second

// containmentNotices is the part of the notification queue containment uses (db.DB in a server).
type containmentNotices interface {
	AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error)
}

// quarantineCategory maps who quarantined the task to a reason category. The stage 5b counter
// reports as the tool "containment"; anything else is the guard refusing a forbidden call.
func quarantineCategory(tool string) string {
	if tool == "containment" {
		return containmentReasonRepeatedDenials
	}
	return containmentReasonForbiddenCall
}

// containmentSnapshot is the whole payload of a containment notice.
func containmentSnapshot(kind string, taskID int64, taskName, reason string, at time.Time) notify.Snapshot {
	return notify.Snapshot{
		Kind:       kind,
		TaskID:     taskID,
		Name:       taskName,
		Reason:     reason,
		OccurredAt: at.UTC().Format(time.RFC3339),
	}
}

// announceContainment queues a notice that task t was quarantined or cooled down. Callers have
// already stopped the task; a failure here is logged and recorded, and changes nothing else.
func (m *Manager) announceContainment(t *Task, kind, reason string) {
	if m.notices == nil {
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), containmentNoticeTimeout)
	defer cancel()
	snap := containmentSnapshot(kind, id, t.lifecycleSnapshot().Name, reason, time.Now())
	if _, err := m.notices.AddNotificationEvent(ctx, kind, 0, snap); err != nil {
		log.Printf("[containment] task %d: %s notification not queued (containment unchanged): %v", id, kind, err)
		if m.pg != nil {
			m.recordContainment(id, "notify", kind, "通知を登録できませんでした", "")
		}
	}
}

func containmentReasonLabel(reason string) string {
	switch reason {
	case containmentReasonForbiddenCall:
		return locale.T("禁止された操作を試みました")
	case containmentReasonRepeatedDenials:
		return locale.T("拒否された操作が繰り返されました")
	default:
		return locale.T("その他")
	}
}

func containmentHeadline(kind, taskName string, taskID int64) string {
	if taskName == "" {
		taskName = "#" + strconv.FormatInt(taskID, 10)
	}
	if kind == notify.EventTaskCooldown {
		return fmt.Sprintf(locale.T("タスク「%s」の通信を一時的に遮断しました"), taskName)
	}
	return fmt.Sprintf(locale.T("タスク「%s」を隔離しました。人が解除するまで動きません"), taskName)
}

// containmentItem renders a containment notice for the channels. It reads nothing but the
// snapshot.
func containmentItem(snap notify.Snapshot, baseURL string) notify.Item {
	item := notify.Item{
		Event: snap.Kind,
		Name:  containmentHeadline(snap.Kind, snap.Name, snap.TaskID),
		Summary: fmt.Sprintf(locale.T("理由: %s · 時刻: %s"),
			containmentReasonLabel(snap.Reason), snap.OccurredAt),
	}
	if baseURL != "" {
		item.DetailURL = fmt.Sprintf("%s/function/tasks/detail?id=%d", baseURL, snap.TaskID)
	}
	return item
}

// splitContainmentDeliveries separates containment notices from findings in a digest batch.
// A digest message is headed "new vulnerabilities"; a notice is sent on its own instead.
func splitContainmentDeliveries(deliveries []*db.NotificationDelivery) (findings, notices []*db.NotificationDelivery) {
	for _, dl := range deliveries {
		if notify.IsContainmentEvent(dl.EventKind) {
			notices = append(notices, dl)
		} else {
			findings = append(findings, dl)
		}
	}
	return findings, notices
}

// containmentNoticeBudget splits a digest tick's containment notices into those sent now and
// those left for a later tick, oldest first.
//
// Each notice is its own message, sent in series with the batch under the lease the claim took,
// so a digest tick keeps the realtime path's two limits:
//
//   - Lease: at most notifyMaxSendsPerChannelPerTick sends per tick, the batch message included
//     (see TestNotifyTickBudgetFitsWithinLease). Otherwise a second process on the same database
//     could reclaim the rows after the lease runs out and send them twice.
//   - Rate: one token per message. step() already took one token for the tick (digestTickPlan);
//     it pays for the batch, or for the first notice when the tick has no batch. Every other
//     notice takes its own token here.
func (n *Notifier) containmentNoticeBudget(ch *db.NotificationChannel, notices []*db.NotificationDelivery, hasBatch bool, now time.Time) (send, later []*db.NotificationDelivery) {
	limit, prepaid := notifyMaxSendsPerChannelPerTick, 1
	if hasBatch {
		limit, prepaid = notifyMaxSendsPerChannelPerTick-1, 0
	}
	want := min(len(notices), limit)
	allow := min(want, prepaid)
	if want > allow {
		allow += n.takeTokens(ch.ID, ch.RatePerMin, want-allow, now)
	}
	return notices[:allow], notices[allow:]
}
