package guard

import (
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"testing"
)

func TestOnlyActualModelDenialsCount(t *testing.T) {
	var model, human int
	g := &Guard{}
	g.SetOnJudgeDenial(func(string) { model++ })
	g.SetOnForbidden(func(string, string) { human++ })
	g.reportDenied("fixture", intercept.Decision{Action: "deny", ModelFallback: true}, false)
	if model != 0 || human != 0 {
		t.Fatal("an unavailable judge penalized the task")
	}
	g.reportDenied("fixture", intercept.Decision{Action: "deny"}, false)
	g.reportDenied("fixture", intercept.Decision{Action: "deny"}, true)
	if model != 1 || human != 1 {
		t.Fatal(model, human)
	}
}
