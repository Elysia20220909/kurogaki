package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// RFC 0005: quarantine and cooldown reach the notification channels people already configured,
// through the notification queue (notification_events). Only the task id, the task name, a
// reason category and the time go out. A notification that cannot be queued never lifts or
// weakens the containment; it is logged and recorded.

// recordingNotices is a local stand-in for the notification queue.
type recordingNotices struct {
	mu   sync.Mutex
	err  error
	sent []notify.Snapshot
}

func (r *recordingNotices) AddNotificationEvent(_ context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return 0, r.err
	}
	if snap.Kind != kind || findingID != 0 {
		return 0, errors.New("snapshot kind or finding id does not match the event")
	}
	r.sent = append(r.sent, snap)
	return int64(len(r.sent)), nil
}

func (r *recordingNotices) snapshots() []notify.Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]notify.Snapshot(nil), r.sent...)
}

// fakeChannel is a local notification channel: it keeps what it was asked to send.
type fakeChannel struct{ got []notify.Message }

func (*fakeChannel) Kind() string                  { return "fake" }
func (*fakeChannel) Validate(map[string]any) error { return nil }
func (*fakeChannel) DefaultRatePerMin() int        { return 0 }
func (*fakeChannel) SecretKeys() []string          { return nil }
func (*fakeChannel) DestinationKeys() []string     { return nil }
func (c *fakeChannel) Send(_ context.Context, _ map[string]any, m notify.Message) (int, error) {
	c.got = append(c.got, m)
	return len(m.Items), nil
}

func TestContainmentSnapshotCarriesOnlyMinimalFields(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 30, 0, 0, time.FixedZone("JST", 9*3600))
	snap := containmentSnapshot(notify.EventTaskQuarantined, 7, "web scan", quarantineCategory("Bash"), at)
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"kind": true, "task_id": true, "name": true, "reason": true, "occurred_at": true}
	for key, v := range fields {
		empty := v == nil || v == "" || v == float64(0)
		if !allowed[key] && !empty {
			t.Errorf("the notification carries %s=%v; only the task id, name, reason category and time may go out", key, v)
		}
	}
	if fields["task_id"] != float64(7) || fields["name"] != "web scan" || fields["occurred_at"] != "2026-12-01T00:30:00Z" ||
		fields["reason"] != containmentReasonForbiddenCall {
		t.Errorf("snapshot = %s", raw)
	}
}

// The reason a guard gives is free text (the rule's message, the command). The notification
// gets a fixed category instead.
func TestQuarantineCategoryHidesFreeTextReason(t *testing.T) {
	if got := quarantineCategory("Bash"); got != containmentReasonForbiddenCall {
		t.Errorf("a forbidden call is categorised as %q", got)
	}
	if got := quarantineCategory("containment"); got != containmentReasonRepeatedDenials {
		t.Errorf("a quarantine by repeated denials is categorised as %q", got)
	}
}

func TestContainmentNoticeReachesFakeChannel(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
	for _, kind := range []string{notify.EventTaskQuarantined, notify.EventTaskCooldown} {
		snap := containmentSnapshot(kind, 7, "web scan", containmentReasonRepeatedDenials, at)
		raw, _ := json.Marshal(snap)
		dl := &db.NotificationDelivery{ID: 1, Snapshot: raw, EventKind: kind}
		msg, err := (&Notifier{}).renderSingle(context.Background(), dl, "https://liminwall.example")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		ch := &fakeChannel{}
		if _, err := ch.Send(context.Background(), nil, msg); err != nil {
			t.Fatal(err)
		}
		it := ch.got[0].Items[0]
		if it.Event != kind || it.FindingID != 0 || it.Severity != "" {
			t.Errorf("%s: item = %+v", kind, it)
		}
		if !strings.Contains(it.Title(), "web scan") || !strings.Contains(it.Summary, containmentReasonLabel(containmentReasonRepeatedDenials)) ||
			!strings.Contains(it.Summary, "2026-12-01T00:30:00Z") {
			t.Errorf("%s: the channel does not get the task, reason and time: %+v", kind, it)
		}
		if it.DetailURL != "https://liminwall.example/function/tasks/detail?id=7" {
			t.Errorf("%s: detail link = %q", kind, it.DetailURL)
		}
	}
	if containmentHeadline(notify.EventTaskQuarantined, "x", 7) == containmentHeadline(notify.EventTaskCooldown, "x", 7) {
		t.Error("quarantine and cooldown read the same")
	}
}

// A task without a name is still identifiable.
func TestContainmentNoticeNamesUnnamedTask(t *testing.T) {
	if got := containmentHeadline(notify.EventTaskCooldown, "", 12); !strings.Contains(got, "#12") {
		t.Errorf("unnamed task headline = %q", got)
	}
}

// A notification that cannot be queued is logged with the task and the event. It returns, so
// the caller's containment goes on.
func TestContainmentNoticeFailureIsLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	m := &Manager{notices: &recordingNotices{err: errors.New("connection refused")}}
	m.announceContainment(&Task{ID: "7", Name: "web scan"}, notify.EventTaskQuarantined, containmentReasonForbiddenCall)
	if out := buf.String(); !strings.Contains(out, "7") || !strings.Contains(out, notify.EventTaskQuarantined) || !strings.Contains(out, "connection refused") {
		t.Errorf("the failed notification is not logged: %q", out)
	}
}

// Regression (#254): announceContainment must read Task.Name via lifecycleSnapshot so concurrent
// updateLifecycle calls do not trigger a data race.
func TestAnnounceContainmentReadsNameUnderLock(t *testing.T) {
	rec := &recordingNotices{}
	m := &Manager{notices: rec}
	task := &Task{ID: "7", Name: "initial"}
	const iters = 200
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			name := "name-" + strconv.Itoa(i)
			task.updateLifecycle(func(s *taskLifecycleState) {
				s.Name = name
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iters; i++ {
			m.announceContainment(task, notify.EventTaskCooldown, containmentReasonRepeatedDenials)
		}
	}()
	wg.Wait()
	snaps := rec.snapshots()
	if len(snaps) != iters {
		t.Fatalf("got %d notices, want %d", len(snaps), iters)
	}
	for _, snap := range snaps {
		if snap.Name != "initial" && !strings.HasPrefix(snap.Name, "name-") {
			t.Fatalf("unexpected task name in snapshot: %q", snap.Name)
		}
	}
}

// A digest channel batches findings under a "new vulnerabilities" heading. A containment notice
// must not be counted as one: it goes out on its own.
func TestDigestKeepsContainmentNoticesOutOfBatches(t *testing.T) {
	finding := &db.NotificationDelivery{ID: 1, EventKind: notify.EventFindingCreated}
	held := &db.NotificationDelivery{ID: 2, EventKind: notify.EventTaskQuarantined}
	cooled := &db.NotificationDelivery{ID: 3, EventKind: notify.EventTaskCooldown}
	findings, notices := splitContainmentDeliveries([]*db.NotificationDelivery{finding, held, cooled})
	if len(findings) != 1 || findings[0] != finding {
		t.Errorf("findings = %v", deliveryIDs(findings))
	}
	if len(notices) != 2 || notices[0] != held || notices[1] != cooled {
		t.Errorf("containment notices = %v", deliveryIDs(notices))
	}
}

func quarantineDeliveries(n int) []*db.NotificationDelivery {
	out := make([]*db.NotificationDelivery, n)
	for i := range out {
		out[i] = &db.NotificationDelivery{ID: int64(i + 1), EventKind: notify.EventTaskQuarantined}
	}
	return out
}

// A digest tick sends each containment notice as its own message, in series, under one lease.
// The tick must stay inside the same send budget as the realtime path
// (notifyMaxSendsPerChannelPerTick, derived from notifyLease), or a second process on the same
// database can reclaim the rows after the lease runs out and send them again.
func TestDigestContainmentNoticesFitTheTickBudget(t *testing.T) {
	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	ch := &db.NotificationChannel{ID: 1} // no rate limit: only the lease budget applies
	now := time.Now()
	for _, tc := range []struct {
		name     string
		hasBatch bool
		wantSend int
	}{
		// The batch message is one of the tick's sends.
		{"with a batch", true, notifyMaxSendsPerChannelPerTick - 1},
		{"notices only", false, notifyMaxSendsPerChannelPerTick},
	} {
		notices := quarantineDeliveries(8)
		send, later := n.containmentNoticeBudget(ch, notices, tc.hasBatch, now)
		if len(send) != tc.wantSend || len(send)+len(later) != len(notices) {
			t.Fatalf("%s: send %d, later %d; want send %d of %d", tc.name, len(send), len(later), tc.wantSend, len(notices))
		}
		sends := len(send)
		if tc.hasBatch {
			sends++
		}
		if worst := time.Duration(sends) * notifySendTimeout; worst >= notifyLease {
			t.Errorf("%s: worst case %v of sends does not fit the %v lease", tc.name, worst, notifyLease)
		}
		// The oldest notices go first; the rest keep their order for the next tick.
		if send[0].ID != 1 || later[0].ID != int64(len(send)+1) {
			t.Errorf("%s: order changed: send %v, later %v", tc.name, deliveryIDs(send), deliveryIDs(later))
		}
	}
	if send, later := n.containmentNoticeBudget(ch, nil, true, now); len(send)+len(later) != 0 {
		t.Errorf("no notices: send %d, later %d", len(send), len(later))
	}
}

// Every notice is its own HTTP request, so each takes a token from the channel's rate limit.
// step() has already taken one token for the tick; it pays for the batch message, or for the
// first notice when the tick has no batch.
func TestDigestContainmentNoticesTakeRateTokens(t *testing.T) {
	n := &Notifier{buckets: map[int64]*notifyBucket{}}
	ch := &db.NotificationChannel{ID: 7, RatePerMin: 3}
	now := time.Now()
	if got := n.takeTokens(ch.ID, ch.RatePerMin, 1, now); got != 1 { // step()'s token for the tick
		t.Fatalf("tick token: got %d", got)
	}
	send, later := n.containmentNoticeBudget(ch, quarantineDeliveries(4), true, now)
	if len(send) != 2 || len(later) != 2 {
		t.Fatalf("with a batch and 2 tokens left: send %d, later %d; want 2 and 2", len(send), len(later))
	}
	// The bucket is now empty: only the tick's own token is left to spend.
	send, later = n.containmentNoticeBudget(ch, quarantineDeliveries(2), false, now)
	if len(send) != 1 || len(later) != 1 {
		t.Fatalf("notices only with an empty bucket: send %d, later %d; want 1 and 1", len(send), len(later))
	}
}

// The rest needs PostgreSQL (quarantineFixture skips without it); CI runs it.

func TestCooldownAndQuarantineAreQueuedForChannels(t *testing.T) {
	t.Setenv("LIMINWALL_CONTAINMENT_DENIALS", "2")
	t.Setenv("LIMINWALL_CONTAINMENT_DURING", "1")
	m, _, task, other := quarantineFixture(t)
	rec := m.notices.(*recordingNotices)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	for _, kind := range []string{"http", "socks5"} {
		_ = m.checkTaskEgress(id, "page.invalid", kind)
	}
	if !errors.Is(m.containment.Admit(id, nil), containment.ErrCooling) {
		t.Fatal("the task is not cooling; the test would prove nothing")
	}
	_ = m.checkTaskEgress(id, "page.invalid", "http")
	if _, held := task.QuarantineReason(); !held {
		t.Fatal("the task is not quarantined; the test would prove nothing")
	}
	got := rec.snapshots()
	if len(got) != 2 || got[0].Kind != notify.EventTaskCooldown || got[1].Kind != notify.EventTaskQuarantined {
		t.Fatalf("queued notices = %+v; want one cooldown, then one quarantine", got)
	}
	for _, snap := range got {
		if snap.TaskID != id || snap.Reason != containmentReasonRepeatedDenials || snap.OccurredAt == "" {
			t.Errorf("notice = %+v", snap)
		}
		if snap.TaskID == mustID(t, other) {
			t.Error("the bystander task was reported")
		}
	}
}

func TestForbiddenCallQueuesQuarantineNotice(t *testing.T) {
	m, _, bad, _ := quarantineFixture(t)
	rec := m.notices.(*recordingNotices)
	if !call(bad, "Bash", forbidden) {
		t.Fatal("the seeded deny rule did not refuse the call; the test would prove nothing")
	}
	got := rec.snapshots()
	if len(got) != 1 || got[0].Kind != notify.EventTaskQuarantined || got[0].Reason != containmentReasonForbiddenCall {
		t.Fatalf("queued notices = %+v", got)
	}
	raw, _ := json.Marshal(got[0])
	if strings.Contains(string(raw), "rm -rf") {
		t.Errorf("the notice carries the refused command: %s", raw)
	}
}

func TestQuarantineHoldsWhenNotificationFails(t *testing.T) {
	m, s, bad, _ := quarantineFixture(t)
	m.notices = &recordingNotices{err: errors.New("notification queue unavailable")}
	if !call(bad, "Bash", forbidden) {
		t.Fatal("the seeded deny rule did not refuse the call; the test would prove nothing")
	}
	if !isQuarantined(bad) || !s.engine.IsPaused(bad.ID) {
		t.Fatal("a failed notification lifted the quarantine")
	}
	id := mustID(t, bad)
	if !errors.Is(m.containment.Admit(id, nil), containment.ErrQuarantined) {
		t.Error("a failed notification reopened the task's network")
	}
	events, err := m.pg.ContainmentEvents(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	recorded := false
	for _, e := range events {
		recorded = recorded || (e.Kind == "notify" && e.Target == notify.EventTaskQuarantined)
	}
	if !recorded {
		t.Errorf("the failed notification is not in the task's containment record: %+v", events)
	}
}

// The notice is stored in the queue the notifier fans out to every enabled channel.
func TestQuarantineNoticeIsStoredInNotificationQueue(t *testing.T) {
	m, _, bad, _ := quarantineFixture(t)
	m.notices = m.pg
	id := mustID(t, bad)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM notification_events WHERE kind=$1 AND (snapshot->>'task_id')::bigint=$2`, notify.EventTaskQuarantined, id)
	})
	call(bad, "Bash", forbidden)
	var snap []byte
	if err := m.pg.QueryRow(`SELECT snapshot FROM notification_events WHERE kind=$1 AND finding_id=0 AND (snapshot->>'task_id')::bigint=$2`,
		notify.EventTaskQuarantined, id).Scan(&snap); err != nil {
		t.Fatalf("no quarantine notice queued: %v", err)
	}
	if strings.Contains(string(snap), "rm -rf") {
		t.Errorf("stored notice carries the refused command: %s", snap)
	}
}

func mustID(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// End to end through the queue, fan-out and a local DingTalk receiver. An enabled channel with a
// severity floor gets the notice; a disabled channel does not.
func TestContainmentNoticeReachesEnabledChannelsOnly(t *testing.T) {
	f := newNotifyFixture(t)
	hook, off := newFakeWebhook(t), newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name": "containment on", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL},
		"filter": map[string]any{"min_severity": "critical"},
	})
	offID := f.createChannel(t, map[string]any{
		"name": "containment off", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": off.URL},
	})
	ctx := context.Background()
	if err := f.pg.SetNotificationChannelEnabled(ctx, offID, false); err != nil {
		t.Fatal(err)
	}
	snap := containmentSnapshot(notify.EventTaskQuarantined, f.taskID, "web scan", containmentReasonForbiddenCall, time.Now())
	if _, err := f.pg.AddNotificationEvent(ctx, snap.Kind, 0, snap); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, chID, "")
	f.n.stepRealtime(ctx, f.channel(t, offID), 50, "")
	if hook.count() != 1 || off.count() != 0 {
		t.Fatalf("enabled channel got %d, disabled channel got %d; want 1 and 0", hook.count(), off.count())
	}
	text := markdownText(t, hook.last(t))
	for _, want := range []string{"web scan", notify.ContainmentLabel(notify.EventTaskQuarantined), containmentReasonLabel(containmentReasonForbiddenCall)} {
		if !strings.Contains(text, want) {
			t.Errorf("message lacks %q:\n%s", want, text)
		}
	}
}

// On a digest channel the notice goes out on its own; the batch still counts only findings.
func TestDigestSendsContainmentNoticeOnItsOwn(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name": "digest", "kind": notify.KindDingTalk, "mode": db.NotifyModeDigest,
		"config": map[string]any{"webhook": hook.URL},
	})
	ctx := context.Background()
	f.record(t, "digest finding 1", "high")
	f.record(t, "digest finding 2", "high")
	snap := containmentSnapshot(notify.EventTaskCooldown, f.taskID, "web scan", containmentReasonRepeatedDenials, time.Now())
	if _, err := f.pg.AddNotificationEvent(ctx, snap.Kind, 0, snap); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	f.agePendingBatch(t, chID)
	f.n.stepDigest(ctx, f.channel(t, chID), 50, "")
	if hook.count() != 2 {
		t.Fatalf("got %d messages; want the notice and one batch", hook.count())
	}
	var notice, batch string
	for i := 0; i < 2; i++ {
		text := markdownText(t, hook.body(t, i))
		if strings.Contains(text, "web scan") {
			notice = text
		} else {
			batch = text
		}
	}
	if notice == "" || strings.Contains(notice, "digest finding") {
		t.Errorf("the notice was not sent on its own:\n%s", notice)
	}
	if !strings.Contains(batch, locale.T("新規脆弱性 2件")) {
		t.Errorf("the batch counts the notice as a finding:\n%s", batch)
	}
}

// End to end: a burst of notices on a digest channel is sent over several ticks. One tick sends
// at most notifyMaxSendsPerChannelPerTick messages (the batch included); the rest go back to the
// queue without using up a retry.
func TestDigestDefersContainmentNoticesBeyondTheTickBudget(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	chID := f.createChannel(t, map[string]any{
		"name": "digest burst", "kind": notify.KindDingTalk, "mode": db.NotifyModeDigest,
		"config": map[string]any{"webhook": hook.URL},
	})
	ctx := context.Background()
	f.record(t, "digest finding", "high")
	const notices = notifyMaxSendsPerChannelPerTick + 1
	for i := 0; i < notices; i++ {
		snap := containmentSnapshot(notify.EventTaskQuarantined, f.taskID, "web scan", containmentReasonForbiddenCall, time.Now())
		if _, err := f.pg.AddNotificationEvent(ctx, snap.Kind, 0, snap); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	f.agePendingBatch(t, chID)
	f.n.stepDigest(ctx, f.channel(t, chID), 50, "")
	if hook.count() != notifyMaxSendsPerChannelPerTick {
		t.Fatalf("one tick sent %d messages; want %d", hook.count(), notifyMaxSendsPerChannelPerTick)
	}
	left, _, err := f.pg.ListNotificationDeliveries(ctx, db.NotificationDeliveryFilter{
		ChannelID: chID, State: db.NotifyStatePending, EventKind: notify.EventTaskQuarantined,
	}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if want := notices - (notifyMaxSendsPerChannelPerTick - 1); len(left) != want {
		t.Fatalf("%d notices wait for the next tick; want %d", len(left), want)
	}
	for _, dl := range left {
		if dl.Attempts != 0 {
			t.Errorf("deferred notice %d used a retry: attempts=%d", dl.ID, dl.Attempts)
		}
	}
	// The next tick sends the rest.
	f.n.stepDigest(ctx, f.channel(t, chID), 50, "")
	if want := notifyMaxSendsPerChannelPerTick + len(left); hook.count() != want {
		t.Fatalf("after the second tick %d messages; want %d", hook.count(), want)
	}
}

// A channel that turns containment notices off (filter.mute_containment, set through the API) gets
// no delivery for a quarantine or a cooldown, while it still gets findings. A channel saved without
// the option keeps getting them: the default is on. The fan-out decides this, so nothing is sent.
func TestContainmentNoticeSkipsChannelsThatMuteIt(t *testing.T) {
	f := newNotifyFixture(t)
	onID := f.createChannel(t, map[string]any{
		"name": "containment default", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": "https://example.com/on"},
	})
	mutedID := f.createChannel(t, map[string]any{
		"name": "containment muted", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": "https://example.com/muted"},
		"filter": map[string]any{"mute_containment": true},
	})
	r := f.request("GET", "/api/notify/channels", "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"mute_containment":true`) {
		t.Fatalf("the API does not return the muted option: %d %s", r.Code, r.Body)
	}

	ctx := context.Background()
	for _, kind := range []string{notify.EventTaskQuarantined, notify.EventTaskCooldown} {
		snap := containmentSnapshot(kind, f.taskID, "web scan", containmentReasonRepeatedDenials, time.Now())
		if _, err := f.pg.AddNotificationEvent(ctx, kind, 0, snap); err != nil {
			t.Fatal(err)
		}
	}
	f.record(t, "muted channel finding", "high")
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}

	count := func(chID int64, containment bool) int {
		t.Helper()
		var n int
		err := f.pg.QueryRow(`SELECT count(*) FROM notification_deliveries d JOIN notification_events e ON e.id=d.event_id
WHERE d.channel_id=$1 AND (e.kind IN ($2,$3)) = $4`, chID, notify.EventTaskQuarantined, notify.EventTaskCooldown, containment).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := count(onID, true); got != 2 {
		t.Errorf("default channel got %d containment deliveries; want 2 (on by default)", got)
	}
	if got := count(mutedID, true); got != 0 {
		t.Errorf("muted channel got %d containment deliveries; want 0", got)
	}
	if got := count(mutedID, false); got != 1 {
		t.Errorf("muted channel got %d finding deliveries; want 1 (muting is for containment only)", got)
	}

	// PATCHing enabled without filter must preserve mute_containment=true.
	r = f.request("PATCH", "/api/notify/channels/"+strconv.FormatInt(mutedID, 10), `{"enabled":true}`)
	if r.Code != 200 {
		t.Fatalf("PATCH enabled failed: %d %s", r.Code, r.Body)
	}
	if !notify.ParseFilter(f.channel(t, mutedID).Filter).MuteContainment {
		t.Error("PATCH without filter cleared mute_containment")
	}

	// PATCHing filter.mute_containment=true on the default channel stops future containment notices.
	r = f.request("PATCH", "/api/notify/channels/"+strconv.FormatInt(onID, 10), `{"filter":{"mute_containment":true}}`)
	if r.Code != 200 {
		t.Fatalf("PATCH filter failed: %d %s", r.Code, r.Body)
	}
	snap := containmentSnapshot(notify.EventTaskQuarantined, f.taskID, "web scan", containmentReasonForbiddenCall, time.Now())
	if _, err := f.pg.AddNotificationEvent(ctx, snap.Kind, 0, snap); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
		t.Fatal(err)
	}
	if got := count(onID, true); got != 2 {
		t.Errorf("channel muted via PATCH still received another containment delivery: got %d; want 2", got)
	}
}

// Delivery history DTOs for containment notices keep event_kind, leave severity empty and
// finding_id zero, and fall back to "#<task_id>" when the task has no name so the history row
// never shows an anonymous blank title.
func TestContainmentDeliveryDTOMarksKindAndNamesUnnamedTask(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		kind      string
		taskName  string
		wantTitle string
	}{
		{notify.EventTaskQuarantined, "web scan", "web scan"},
		{notify.EventTaskCooldown, "", "#42"},
	} {
		snap := containmentSnapshot(tc.kind, 42, tc.taskName, containmentReasonForbiddenCall, at)
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		dto := toNotifyDeliveryDTO(&db.NotificationDelivery{
			ID:        1,
			FindingID: 0,
			EventKind: tc.kind,
			Snapshot:  raw,
		})
		if dto.EventKind != tc.kind || dto.Severity != "" || dto.FindingID != 0 {
			t.Errorf("%s: dto = %+v", tc.kind, dto)
		}
		if dto.Title != tc.wantTitle {
			t.Errorf("%s: dto.Title = %q; want %q", tc.kind, dto.Title, tc.wantTitle)
		}
	}
}

// Channel DTOs expose mute_containment (default false for old/empty filters, true when muted).
func TestNotifyChannelDTORoundTripsMuteContainment(t *testing.T) {
	enabled := true
	def := toNotifyChannelDTO(&db.NotificationChannel{
		ID: 1, Name: "default", Kind: notify.KindDingTalk, Enabled: &enabled, Filter: json.RawMessage(`{}`),
	})
	if def.Filter.MuteContainment {
		t.Error("default channel DTO has MuteContainment=true; want false")
	}
	muted := toNotifyChannelDTO(&db.NotificationChannel{
		ID: 2, Name: "muted", Kind: notify.KindDingTalk, Enabled: &enabled, Filter: json.RawMessage(`{"mute_containment":true}`),
	})
	if !muted.Filter.MuteContainment {
		t.Error("muted channel DTO lost MuteContainment=true")
	}
}

// A containment notice sent through the default webhook channel carries "event" and never leaks
// refused commands, rule text, request bodies, or credentials.
func TestContainmentWebhookDefaultTemplateCarriesEventAndNoSecrets(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	hook := newFakeWebhook(t)
	ch, ok := notify.Get(notify.KindWebhook)
	if !ok {
		t.Fatal("webhook channel not registered")
	}
	at := time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)
	for _, kind := range []string{notify.EventTaskQuarantined, notify.EventTaskCooldown} {
		snap := containmentSnapshot(kind, 7, "web scan", quarantineCategory("Bash"), at)
		raw, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := (&Notifier{}).renderSingle(context.Background(), &db.NotificationDelivery{
			ID: 1, Snapshot: raw, EventKind: kind,
		}, "https://liminwall.example")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		cfg := map[string]any{
			"url":     hook.URL,
			"headers": map[string]any{"Authorization": "Bearer secret-header-token-do-not-echo"},
		}
		if _, err := ch.Send(context.Background(), cfg, msg); err != nil {
			t.Fatalf("%s: Send: %v", kind, err)
		}
		body := hook.last(t)
		bodyJSON, _ := json.Marshal(body)
		for _, forbidden := range []string{"secret-header-token", "rm -rf", "Authorization"} {
			if strings.Contains(string(bodyJSON), forbidden) {
				t.Errorf("%s: webhook body leaked %q: %s", kind, forbidden, bodyJSON)
			}
		}
		items, ok := body["items"].([]any)
		if !ok || len(items) != 1 {
			t.Fatalf("%s: unexpected items: %s", kind, bodyJSON)
		}
		item := items[0].(map[string]any)
		if item["event"] != kind || item["severity"] != "" || item["finding_id"] != float64(0) {
			t.Errorf("%s: item = %v", kind, item)
		}
	}
}
