package containment

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

type evKind int

const (
	evNormal evKind = iota
	evTrigger
	evDuring
)

type ev struct {
	at   time.Time
	kind evKind
}

type modelTask struct {
	log      []ev
	isolated bool
}

type policyModel struct {
	l     Limits
	tasks map[int64]*modelTask
	owner map[int]int64
}

func (m *policyModel) task(id int64) *modelTask {
	if m.tasks[id] == nil {
		m.tasks[id] = &modelTask{}
	}
	return m.tasks[id]
}

func (m *policyModel) lastTrigger(t *modelTask) (time.Time, bool) {
	for i := len(t.log) - 1; i >= 0; i-- {
		if t.log[i].kind == evTrigger {
			return t.log[i].at, true
		}
	}
	return time.Time{}, false
}

func (m *policyModel) cooling(t *modelTask, now time.Time) bool {
	start, ok := m.lastTrigger(t)
	return ok && now.Before(start.Add(m.l.Cooldown))
}

func (m *policyModel) deny(t *modelTask, now time.Time) Stage {
	if t.isolated {
		return ""
	}
	start, hasTrig := m.lastTrigger(t)
	if m.cooling(t, now) {
		n := 1
		seen := false
		for _, e := range t.log {
			if e.kind == evTrigger && e.at.Equal(start) {
				seen = true
				n = 1
				continue
			}
			if seen && e.kind == evDuring {
				n++
			}
		}
		t.log = append(t.log, ev{now, evDuring})
		if n >= m.l.During {
			t.isolated = true
			return Quarantined
		}
		return ""
	}
	count := 1
	afterTrig := !hasTrig
	for _, e := range t.log {
		if e.kind == evTrigger {
			afterTrig = e.at.Equal(start)
			continue
		}
		if afterTrig && e.kind == evNormal && e.at.After(now.Add(-m.l.Window)) {
			count++
		}
	}
	if count < m.l.Denials {
		t.log = append(t.log, ev{now, evNormal})
		return ""
	}
	t.log = append(t.log, ev{now, evTrigger})
	episodes := 0
	for _, e := range t.log {
		if e.kind == evTrigger && e.at.After(now.Add(-m.l.RepeatWindow)) {
			episodes++
		}
	}
	if episodes >= m.l.Repeats {
		t.isolated = true
		return Quarantined
	}
	return Cooling
}

func (m *policyModel) admit(id int64, now time.Time) error {
	t := m.tasks[id]
	if t == nil {
		return nil
	}
	if t.isolated {
		return ErrQuarantined
	}
	if m.cooling(t, now) {
		return ErrCooling
	}
	return nil
}

type fakeStream struct {
	idx    int
	closed int
}

func (f *fakeStream) Close() error { f.closed++; return nil }

type byteReader struct {
	b []byte
	i int
}

func (r *byteReader) next() (byte, bool) {
	if r.i >= len(r.b) {
		return 0, false
	}
	r.i++
	return r.b[r.i-1], true
}

func limitsFrom(a, b, c, d, e, f uint8) Limits {
	return Limits{
		Window:       time.Duration(1+int(a)%5) * time.Minute,
		Denials:      1 + int(b)%5,
		Cooldown:     time.Duration(1+int(c)%4) * time.Minute,
		RepeatWindow: time.Duration(1+int(d)%20) * time.Minute,
		Repeats:      1 + int(e)%4,
		During:       1 + int(f)%5,
	}
}

func runPolicyScript(t *testing.T, l Limits, script []byte) {
	now := time.Unix(1_000_000, 0)
	p := New(l, func() time.Time { return now })
	m := &policyModel{l: l, tasks: map[int64]*modelTask{}, owner: map[int]int64{}}
	const nStreams = 6
	streams := make([]*fakeStream, nStreams)
	for i := range streams {
		streams[i] = &fakeStream{idx: i}
	}
	expectClosed := make([]int, nStreams)
	quarantinedReturned := map[int64]int{}
	closeTask := func(id int64) {
		for idx, owner := range m.owner {
			if owner == id {
				delete(m.owner, idx)
				expectClosed[idx]++
			}
		}
	}
	r := &byteReader{b: script}
	for step := 0; ; step++ {
		op, ok := r.next()
		if !ok {
			break
		}
		arg, _ := r.next()
		id := int64(1 + int(arg)%3)
		desc := fmt.Sprintf("step %d op %d id %d now +%v", step, op%8, id, now.Sub(time.Unix(1_000_000, 0)))
		switch op % 8 {
		case 0:
			if arg%2 == 0 {
				now = now.Add(time.Duration(arg/2%60) * time.Second)
			} else {
				now = now.Add(time.Duration(arg/2%8) * time.Minute)
			}
		case 1, 2:
			got := p.Deny(id)
			want := m.deny(m.task(id), now)
			if got != want {
				t.Fatalf("%s: Deny=%q model=%q", desc, got, want)
			}
			if want != "" {
				closeTask(id)
			}
			if got == Quarantined {
				quarantinedReturned[id]++
				if quarantinedReturned[id] > 1 {
					t.Fatalf("%s: Quarantined returned twice without Release", desc)
				}
			}
		case 3:
			stage, err := p.CheckCooling(id)
			mt := m.tasks[id]
			var wantStage Stage
			var wantErr error
			switch {
			case mt == nil:
			case mt.isolated:
				wantErr = ErrQuarantined
			case m.cooling(mt, now):
				wantErr = ErrCooling
				wantStage = m.deny(mt, now)
			}
			if stage != wantStage || !errors.Is(err, wantErr) && !(err == nil && wantErr == nil) {
				t.Fatalf("%s: CheckCooling=(%q,%v) model=(%q,%v)", desc, stage, err, wantStage, wantErr)
			}
			if wantStage != "" {
				closeTask(id)
			}
			if stage == Quarantined {
				quarantinedReturned[id]++
				if quarantinedReturned[id] > 1 {
					t.Fatalf("%s: Quarantined returned twice without Release", desc)
				}
			}
		case 4:
			idx := int(arg/3) % nStreams
			err := p.Admit(id, streams[idx])
			want := m.admit(id, now)
			if want == nil {
				if owner, bound := m.owner[idx]; bound && owner != id {
					if err == nil {
						t.Fatalf("%s: stream rebound to another task", desc)
					}
					break
				}
				if err != nil {
					t.Fatalf("%s: Admit=%v model=nil", desc, err)
				}
				m.owner[idx] = id
			} else if !errors.Is(err, want) {
				t.Fatalf("%s: Admit=%v model=%v", desc, err, want)
			}
		case 5:
			if err, want := p.Admit(id, nil), m.admit(id, now); !errors.Is(err, want) && !(err == nil && want == nil) {
				t.Fatalf("%s: Admit(nil)=%v model=%v", desc, err, want)
			}
		case 6:
			if arg%4 == 0 {
				idx := int(arg/4) % nStreams
				p.Forget(streams[idx])
				delete(m.owner, idx)
			} else {
				p.Hold(id)
				m.task(id).isolated = true
				quarantinedReturned[id] = 1
				closeTask(id)
			}
		case 7:
			if arg%5 == 0 {
				p.Release(id)
				delete(m.tasks, id)
				delete(quarantinedReturned, id)
			}
		}
		for i, s := range streams {
			if s.closed != expectClosed[i] {
				t.Fatalf("%s: stream %d closed %d times, model %d", desc, i, s.closed, expectClosed[i])
			}
		}
		for tid, mt := range m.tasks {
			if mt.isolated && !errors.Is(p.Admit(tid, nil), ErrQuarantined) {
				t.Fatalf("%s: isolated task %d admitted", desc, tid)
			}
		}
	}
}

// Invariants (RFC 0005 stage 5b): Policy matches independent log-based per-task reference model
// (sticky isolation, cooldown/repeat/during thresholds, exact stream closure, task independence).
func FuzzPolicyMatchesModel(f *testing.F) {
	f.Add(uint8(1), uint8(1), uint8(0), uint8(59), uint8(2), uint8(59), []byte{1, 0, 1, 0, 4, 0, 1, 0, 1, 0, 3, 0, 3, 0, 0, 1, 1, 0})
	f.Add(uint8(0), uint8(0), uint8(0), uint8(0), uint8(0), uint8(0), []byte{1, 1, 6, 1, 1, 1, 7, 0, 1, 0})
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g uint8, script []byte) {
		if len(script) > 600 {
			script = script[:600]
		}
		runPolicyScript(t, limitsFrom(a, b, c, d, e, g), script)
	})
}

// Invariant: FromEnv enforces RFC 0005 bounds on all six parameters or returns an error.
func FuzzFromEnvBounds(f *testing.F) {
	f.Add("0", "20", "5", "60", "3", "60")
	f.Add("+7", " 3", "-0", "1441", "007", "99999999999999999999")
	f.Fuzz(func(t *testing.T, w, dn, c, rw, r, du string) {
		env := map[string]string{
			"LIMINWALL_CONTAINMENT_WINDOW_MIN":        w,
			"LIMINWALL_CONTAINMENT_DENIALS":           dn,
			"LIMINWALL_CONTAINMENT_COOLDOWN_MIN":      c,
			"LIMINWALL_CONTAINMENT_REPEAT_WINDOW_MIN": rw,
			"LIMINWALL_CONTAINMENT_REPEATS":           r,
			"LIMINWALL_CONTAINMENT_DURING":            du,
		}
		l, err := FromEnv(func(k string) string { return env[k] })
		if err != nil {
			return
		}
		in := func(v, lo, hi int64) bool { return v >= lo && v <= hi }
		if !in(int64(l.Window/time.Minute), 1, 60) || l.Window%time.Minute != 0 ||
			!in(int64(l.Denials), 1, 1000) || !in(int64(l.Cooldown/time.Minute), 1, 60) ||
			!in(int64(l.RepeatWindow/time.Minute), 1, 1440) || !in(int64(l.Repeats), 1, 50) ||
			!in(int64(l.During), 1, 5000) {
			t.Fatalf("out of range: %+v", l)
		}
	})
}
