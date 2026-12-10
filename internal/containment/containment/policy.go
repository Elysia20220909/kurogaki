// Package containment counts authenticated task refusals and revokes open streams.
package containment

import (
	"errors"
	"io"
	"sync"
	"time"
)

type Stage string

const (
	Cooling     Stage = "cooling"
	Quarantined Stage = "quarantined"
)

var ErrCooling = errors.New("タスクの通信は冷却中です")
var ErrQuarantined = errors.New("タスクは隔離中です")

type Limits struct {
	Window       time.Duration
	Denials      int
	Cooldown     time.Duration
	RepeatWindow time.Duration
	Repeats      int
	During       int
}
type history struct {
	denials, episodes []time.Time
	until             time.Time
	during            int
	isolated          bool
}
type Policy struct {
	mu        sync.Mutex
	limits    Limits
	now       func() time.Time
	tasks     map[int64]*history
	streams   map[io.Closer]int64
	nextSweep time.Time
}

func New(l Limits, now func() time.Time) *Policy {
	return &Policy{limits: l, now: now, tasks: make(map[int64]*history), streams: make(map[io.Closer]int64)}
}
func recent(times []time.Time, cutoff time.Time) []time.Time {
	for len(times) > 0 && !times[0].After(cutoff) {
		times = times[1:]
	}
	return times
}
func (p *Policy) trim(h *history, now time.Time) {
	h.denials = recent(h.denials, now.Add(-p.limits.Window))
	h.episodes = recent(h.episodes, now.Add(-p.limits.RepeatWindow))
}

// Admit binds a live stream under the same lock as transitions. A nil stream is a status check.
func (p *Policy) Admit(id int64, c io.Closer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h := p.tasks[id]; h != nil {
		if h.isolated {
			return ErrQuarantined
		}
		if p.now().Before(h.until) {
			return ErrCooling
		}
	}
	if c != nil {
		if prior, ok := p.streams[c]; ok && prior != id {
			return errors.New("同じ接続のタスクを変更できません")
		}
		p.streams[c] = id
	}
	return nil
}
func (p *Policy) Forget(c io.Closer) { p.mu.Lock(); delete(p.streams, c); p.mu.Unlock() }
func (p *Policy) Release(id int64)   { p.mu.Lock(); delete(p.tasks, id); p.mu.Unlock() }

func (p *Policy) historyLocked(id int64, now time.Time) *history {
	if !now.Before(p.nextSweep) {
		for key, h := range p.tasks {
			p.trim(h, now)
			if !h.isolated && !now.Before(h.until) && len(h.denials)+len(h.episodes) == 0 {
				delete(p.tasks, key)
			}
		}
		p.nextSweep = now.Add(time.Minute)
	}
	h := p.tasks[id]
	if h == nil {
		h = &history{}
		p.tasks[id] = h
	}
	p.trim(h, now)
	return h
}
func (p *Policy) detachLocked(id int64) []io.Closer {
	var closed []io.Closer
	for c, owner := range p.streams {
		if owner == id {
			delete(p.streams, c)
			closed = append(closed, c)
		}
	}
	return closed
}
func closeStreams(closed []io.Closer) {
	for _, c := range closed {
		_ = c.Close()
	}
}
func (p *Policy) Hold(id int64) {
	p.mu.Lock()
	p.historyLocked(id, p.now()).isolated = true
	closed := p.detachLocked(id)
	p.mu.Unlock()
	closeStreams(closed)
}
func (p *Policy) Deny(id int64) Stage {
	p.mu.Lock()
	now := p.now()
	h := p.historyLocked(id, now)
	return p.denyLocked(id, h, now)
}

// CheckCooling counts an attempted connection in the same epoch that rejected it.
func (p *Policy) CheckCooling(id int64) (Stage, error) {
	p.mu.Lock()
	now := p.now()
	h := p.tasks[id]
	if h == nil {
		p.mu.Unlock()
		return "", nil
	}
	if h.isolated {
		p.mu.Unlock()
		return "", ErrQuarantined
	}
	if !now.Before(h.until) {
		p.mu.Unlock()
		return "", nil
	}
	return p.denyLocked(id, h, now), ErrCooling
}

// Called with mu held. Unlock before closing sockets or calling into the proxy.
func (p *Policy) denyLocked(id int64, h *history, now time.Time) Stage {
	var stage Stage
	switch {
	case h.isolated:
	case now.Before(h.until):
		h.during++
		if h.during >= p.limits.During {
			stage = Quarantined
		}
	default:
		h.denials = append(h.denials, now)
		if len(h.denials) >= p.limits.Denials {
			h.denials = nil
			h.during = 0
			h.until = now.Add(p.limits.Cooldown)
			h.episodes = append(h.episodes, now)
			stage = Cooling
			if len(h.episodes) >= p.limits.Repeats {
				stage = Quarantined
			}
		}
	}
	if stage == Quarantined {
		h.isolated = true
	}
	var closed []io.Closer
	if stage != "" {
		closed = p.detachLocked(id)
	}
	p.mu.Unlock()
	closeStreams(closed)
	return stage
}
