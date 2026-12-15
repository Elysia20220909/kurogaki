package server

import (
	"context"
	"errors"
	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	"strconv"
	"testing"
)

func TestEgressDenialsCoolAndQuarantineOnlyTheirTask(t *testing.T) {
	t.Setenv("LIMINWALL_CONTAINMENT_DENIALS", "2")
	t.Setenv("LIMINWALL_CONTAINMENT_DURING", "1")
	m, _, task, other := quarantineFixture(t)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	for _, kind := range []string{"http", "socks5"} {
		if m.checkTaskEgress(id, "page.invalid", kind) == nil {
			t.Fatal("scope allowed unexpected host")
		}
	}
	if !errors.Is(m.containment.Admit(id, nil), containment.ErrCooling) {
		t.Fatal("denials across transports not counted")
	}
	if err := m.containment.Admit(otherID, nil); err != nil {
		t.Fatal(err)
	}
	if err := m.checkTaskEgress(id, "page.invalid", "http"); !errors.Is(err, containment.ErrCooling) {
		t.Fatal(err)
	}
	if _, held := task.QuarantineReason(); !held {
		t.Fatal("repeated requests did not quarantine")
	}
	if cause := task.QuarantineCause(); cause != quarantineCauseRepeatedDenials {
		t.Errorf("quarantine cause = %q, want %q: the screen would say a forbidden call was tried", cause, quarantineCauseRepeatedDenials)
	}
	events, err := m.pg.ContainmentEvents(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 3 {
		t.Fatalf("only %d recorded events", len(events))
	}
	var cold, held bool
	for _, e := range events {
		cold = cold || e.Stage == "cooling"
		held = held || e.Stage == "quarantined"
	}
	if !cold || !held {
		t.Fatal("missing transition audit")
	}
}
