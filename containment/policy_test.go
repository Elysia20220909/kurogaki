package containment

import (
	"net"
	"testing"
	"time"
)

func TestCoolingAndIsolation(t *testing.T) {
	now := time.Unix(100, 0)
	p := New(Limits{Window: time.Minute, Denials: 2, Cooldown: time.Minute, RepeatWindow: time.Hour, Repeats: 2, During: 3}, func() time.Time { return now })
	c, peer := net.Pipe()
	defer peer.Close()
	if err := p.Admit(1, c); err != nil {
		t.Fatal(err)
	}
	if got := p.Deny(1); got != "" {
		t.Fatal(got)
	}
	if got := p.Deny(1); got != Cooling {
		t.Fatal(got)
	}
	if _, err := peer.Write([]byte("x")); err == nil {
		t.Fatal("old connection survived cooling")
	}
	if err := p.Admit(2, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Admit(1, nil); err == nil {
		t.Fatal("allowed during cooling")
	}
	now = now.Add(time.Minute)
	if err := p.Admit(1, nil); err != nil {
		t.Fatal(err)
	}
	p.Deny(1)
	if got := p.Deny(1); got != Quarantined {
		t.Fatal(got)
	}
	now = now.Add(2 * time.Hour)
	if p.Admit(1, nil) == nil {
		t.Fatal("quarantine expired")
	}
	p.Release(1)
	if err := p.Admit(1, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReleasedOrExpiredRequestDoesNotCreateHistory(t *testing.T) {
	now := time.Unix(100, 0)
	p := New(Limits{time.Minute, 1, time.Minute, time.Hour, 3, 1}, func() time.Time { return now })
	p.Deny(7)
	now = now.Add(time.Minute)
	if stage, err := p.CheckCooling(7); err != nil || stage != "" {
		t.Fatal(stage, err)
	}
	p.Deny(7)
	p.Release(7)
	if stage, err := p.CheckCooling(7); err != nil || stage != "" {
		t.Fatal(stage, err)
	}
}

func TestSlidingWindowAndCoolingAttempts(t *testing.T) {
	now := time.Unix(100, 0)
	p := New(Limits{time.Minute, 2, time.Minute, time.Hour, 3, 2}, func() time.Time { return now })
	p.Deny(8)
	now = now.Add(time.Minute)
	if p.Deny(8) != "" {
		t.Fatal("expired denial counted")
	}
	if p.Deny(8) != Cooling {
		t.Fatal("cooldown missing")
	}
	if p.Deny(8) != "" || p.Deny(8) != Quarantined {
		t.Fatal("continued attempts did not isolate")
	}
}
