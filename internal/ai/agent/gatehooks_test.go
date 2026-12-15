package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func bashInput(command string) []byte {
	raw, _ := json.Marshal(map[string]string{"command": command})
	return raw
}

// planner・main agent のセッションにも Tor の拒否が掛かる。guard を渡していなくても
// 床は外れず、渡していれば拒否がその監査ログに残る。
func TestGateHooksBlockTorForPlannerAndMainAgent(t *testing.T) {
	raw := bashInput("torsocks curl https://acme.com/")

	for name, g := range map[string]*guard.Guard{"no guard": nil, "with guard": guard.New()} {
		blocked, _, _ := gateHooks(g).PreToolUse(context.Background(), "Bash", raw)
		if !blocked {
			t.Errorf("%s: a Tor command must be blocked", name)
		}
		if g != nil && len(g.Audit()) != 1 {
			t.Errorf("%s: the refusal must reach the guard's audit log, got %d rows", name, len(g.Audit()))
		}
	}

	p, m := &Planner{}, &MainAgent{}
	g := guard.New()
	p.SetGuard(g)
	m.SetGuard(g)
	if p.guard != g || m.guard != g {
		t.Error("SetGuard must store the guard on the planner and the main agent")
	}
}

// planner・main agent は worker と同じ Bash を持つので、拒否ルールも同じように効く。
// 組み込みの「[内置] 递归强制删除 rm -rf」ルールを使う。
func TestGateHooksApplyDenyRulesToPlannerAndMainAgent(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	g := guard.NewWithInterceptor(intercept.New(d))
	if blocked, _, _ := gateHooks(g).PreToolUse(context.Background(), "Bash", bashInput("rm -rf /tmp/gate-demo")); !blocked {
		t.Error("planner/main-agent hooks let `rm -rf` through although a deny rule covers it")
	}
	if blocked, msg, _ := gateHooks(g).PreToolUse(context.Background(), "Bash", bashInput("ls /tmp")); blocked {
		t.Errorf("an ordinary command must pass, got block (%s)", msg)
	}
}

// 確認ルールに当たった planner の呼び出しは、承認待ちとしてタスクの活動に出る。
// gateContext が無いと、承認待ちはどのタスクにも結び付かない。
func TestGateContextRoutesApprovalRequestsToTheTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() }) // ルールの後始末より後で閉じる
	const marker = "gate-context-wiring-marker"
	rule, err := d.CreateInterceptRule("test: planner ask", "tool_input", "string", marker, "ask", "", 1000, true, true, 1, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteInterceptRule(rule.ID); err != nil {
			t.Errorf("leftover intercept rule %d: %v", rule.ID, err)
		}
	})

	var got []db.Activity
	ctx := gateContext(context.Background(), 4242, "planner", func(a db.Activity) { got = append(got, a) })
	g := guard.NewWithInterceptor(intercept.New(d))
	// 誰も承認しないので、1 秒の期限切れで拒否になる。
	if blocked, _, _ := gateHooks(g).PreToolUse(ctx, "Bash", bashInput("echo "+marker)); !blocked {
		t.Error("an unanswered approval request must end as a block")
	}
	if len(got) != 1 || got[0].Kind != "intercept_request" {
		t.Errorf("task activities = %+v, want one intercept_request", got)
	}
}
