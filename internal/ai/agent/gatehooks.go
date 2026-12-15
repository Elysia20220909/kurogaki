package agent

import (
	"context"
	"strconv"

	"github.com/Autumn-27/norma/hook"
	"github.com/Elysia20220909/liminwall/internal/containment/guard"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// gateHooks は、planner・main agent のセッションに付けるフックを返す。worker・chat と
// 同じ Bash・WebFetch を持つので、同じ承認ゲート（Tor の拒否、遮断ルール、LLM 判定）を
// 通す。g が nil でも Tor の拒否は必ず掛かる（遮断ルールと記録先が無いだけである）。
func gateHooks(g *guard.Guard) *hook.Registry {
	if g == nil {
		g = guard.New()
	}
	return g.Hooks()
}

// gateContext は、承認ゲートの記録と承認待ちをタスクに結び付ける。これが無いと、
// 確認ルールに当たった planner・main agent の呼び出しが、どのタスクの画面にも出ない。
func gateContext(ctx context.Context, taskID int64, agentName string, emit func(db.Activity)) context.Context {
	return intercept.WithTaskContext(ctx, strconv.FormatInt(taskID, 10), agentName, emit)
}
