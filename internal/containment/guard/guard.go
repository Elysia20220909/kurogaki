// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
//
// 例外が一つある。Tor の拒否（torFloor）は DB ルールではなく、ここに置く固定の床で
// ある。利用者が無効化・削除できてはならない規則なので、interceptor の有無や
// ツールごとの有効/無効に関係なく、applyIntercept より前に必ず評価する
// （docs/whitehat-policy.md §2-3 監査性 / §2-6 検知回避をしない、package torpolicy）。
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/Elysia20220909/liminwall/internal/containment/intercept"
	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu            sync.Mutex
	audit         []AuditEntry
	attrib        map[string]int // failure attribution counts (Observer / G5)
	reg           *hook.Registry
	interceptor   *intercept.Interceptor // optional; nil disables user-configured rules
	onJudgeDenial func(tool string)
	onForbidden   func(tool, reason string)
}

// SetOnForbidden registers what follows a call refused by the fixed floor (Tor) or by a deny
// rule a person wrote: the owner of the guard quarantines its task (RFC 0005). A refusal by
// the LLM judge, or by a person asked for approval, is not reported here. Set before use.
func (g *Guard) SetOnForbidden(fn func(tool, reason string)) { g.onForbidden = fn }

func (g *Guard) SetOnJudgeDenial(fn func(string)) { g.onJudgeDenial = fn }

func (g *Guard) forbidden(tool, reason string) {
	if g.onForbidden != nil {
		g.onForbidden(tool, reason)
	}
}

// New creates a Guard without user-configured intercept rules: only the fixed Tor
// floor applies. Tasks and chats use NewWithInterceptor; this is the fallback for a
// session that was given no guard, and for tests.
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	cmd := shellCommand(ev)
	if reason, blocked := torFloor(ev.ToolName, cmd, ev.Input); blocked {
		// 拒否も監査ログに残す（Command 付き）。g.block は allow を記録しないので、
		// 一つの呼び出しにつき記録は block の 1 行だけになる。
		g.forbidden(ev.ToolName, torQuarantineReason)
		return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
	}
	// ファイルの道具の範囲（RFC 0004 の 3c）。パスの誤りは悪用と限らないので、隔離には回さない。
	input, reason, blocked := checkFileScope(ctx, ev.ToolName, ev.Input)
	if blocked {
		return g.block(ev.ToolName, systemBlockMessage(reason), "")
	}
	g.record(ev.ToolName, "allow", "", cmd)
	if string(input) == string(ev.Input) {
		return g.applyIntercept(ctx, ev)
	}
	// 遮断ルールにも、ツールが実際に開くパスを見せる。
	ev.Input = input
	res := g.applyIntercept(ctx, ev)
	if res.Decision != "block" {
		res.UpdatedInput = input
	}
	return res
}

// TorBlockMessage は、Tor の拒否をエージェントへ返すときの文言である。guard のフックを
// 通らない実行境界（利用者定義の HTTP ツールなど）で同じ拒否を返すために公開する。
func TorBlockMessage() string { return systemBlockMessage(torBlockReason) }

// shellCommand は、シェル系ツール（Bash / shell_open の command、shell_send の text）
// からコマンド文字列を取り出す。それ以外のツールでは空を返す。
func shellCommand(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Text
	}
	return ""
}

// torBlockReason は Tor の拒否理由である。systemBlockMessage に包まれてエージェントへ
// 返る tool_result になるので、同関数の他の理由（F14 頭脳保全の判断）と同じく中国語の
// 原文で書く。意味: 「匿名化ネットワーク（Tor / .onion）を経由または対象とする操作は
// 許可されない。許可された診断は出どころを追跡できなければならない。別のポートや
// 別のツールへ替えて迂回せず、直結または設定済みの出口プロキシを使うこと」。
const torBlockReason = "不允许经由或针对匿名网络（Tor / .onion）的操作：授权测试必须可追溯来源。" +
	"请勿更换端口或工具绕过，改用直连或已配置的出口代理"

// torQuarantineReason は、Tor の拒否で隔離したタスクの理由として、人に見せる文言である
// （RFC 0005）。エージェントへ返る torBlockReason とは別に持つ。隔離の理由はエージェントへ
// 返らない（タスクの API・ログ・隔離の表に残るだけ）。
var torQuarantineReason = locale.T("匿名化ネットワーク（Tor / .onion）を経由する、または対象とする操作を試みました。許可された診断は、出どころを追跡できなければなりません")

// ReasonForDisplay は、保存された隔離の理由を、人に見せる文言にする。以前の版は Tor の拒否の
// 原文（torBlockReason）をそのまま隔離の理由として保存していたので、それだけを日本語に置き
// 換える。ほかの理由（人が書いたルールの文面など）は、そのまま返す。
func ReasonForDisplay(reason string) string {
	if reason == torBlockReason {
		return torQuarantineReason
	}
	return reason
}

// isNetworkTool は、URL を宛先として外へ接続する（シェル以外の）ツールかを返す。
// .onion の検査はこれらの入力の "url" にだけ掛ける。所見の記録など、文章として
// .onion に言及するだけのツール入力まで止めないためである。
//
// ブラウザー MCP のツール名は mcp__<server>__<tool> で、組み込みの Playwright MCP では
// mcp__browser__browser_navigate になる（server/assembly.go）。サーバー名や
// ツール名の版による違いに左右されないよう、MCP ツールは名前を決め打ちにせず、
// すべて "url" 引数を検査する（"url" を持たないツールには何も起きない）。
func isNetworkTool(tool string) bool {
	return tool == "WebFetch" || strings.HasPrefix(tool, "mcp__")
}

// torFloor は、利用者が外せない Tor の拒否を判定する。cmd はシェル系ツール
// （Bash / shell_open / shell_send）から取り出したコマンド文字列で、それ以外の
// ツールでは空である。
func torFloor(tool, cmd string, input []byte) (string, bool) {
	if cmd != "" {
		if hit, _ := torpolicy.CommandUsesTor(cmd); hit {
			return torBlockReason, true
		}
		return "", false
	}
	if isNetworkTool(tool) && torpolicy.InputTargetsOnion(input) {
		return torBlockReason, true
	}
	return "", false
}

// alwaysAsk は、毎回、人の承認を待つ道具である。Tor の拒否と同じ固定の床で、承認ゲートの
// 対象の設定や「許可」のルールでは外せない。取り消せない操作を、エージェントが読んだ文章に
// 混ざった指示だけで実行させないためである。
var alwaysAsk = map[string]bool{
	"delete_assets_by_host": true, // 全タスク共通の資産を、ホストごとまとめて消す
}

// msgAlwaysAsk は、承認の記録と承認のカードに出る理由である。
var msgAlwaysAsk = locale.T("取り消せない操作のため、毎回、人の承認が必要です")

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if alwaysAsk[ev.ToolName] {
		if g.interceptor == nil {
			// 意味: 「この操作は人の承認が要るが、このセッションからは承認を求められない」。
			return g.block(ev.ToolName, systemBlockMessage("此操作每次都需要人工审批，而当前会话无法发起审批"), "")
		}
		ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
		return g.act(ctx, ev, intercept.Decision{Action: "ask", Message: msgAlwaysAsk, Source: db.DecisionSourcePolicy}, false)
	}
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	return g.act(ctx, ev, dec, matched)
}

func (g *Guard) reportDenied(tool string, dec intercept.Decision, matched bool) {
	if matched {
		g.forbidden(tool, dec.Message)
	} else if !dec.ModelFallback && g.onJudgeDenial != nil {
		g.onJudgeDenial(tool)
	}
}

// act carries out a decision: deny blocks, allow is recorded, ask waits for a person.
// matched is true when a rule a person wrote made the decision (not the judge).
func (g *Guard) act(ctx context.Context, ev hook.Event, dec intercept.Decision, matched bool) hook.Result {
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		g.reportDenied(ev.ToolName, dec, matched)
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// F14 頭脳保全の判断: 下の二つのブロック理由と systemBlockMessage のフレーミングは翻訳せず、
		// 中国語の原文を維持する。この文字列は g.block → hook.Result.Message としてエージェント
		// に返る tool_result（ペンテストエージェントがブロックを標的側の防御と誤解して回避を
		// 試みないよう誘導する、意図的な操縦文。BRIEF 段[A] の性能保全対象）である。さらに
		// ask のブロック経路は deny 経路と違い Interceptor.Log を通らないため、g.block → g.record が
		// 同じフレーミング全文を監査ログ（GET /api/audit → entries[].reason）にもそのまま載せる。
		// つまり一つの文字列がエージェント入力と表示を兼ねる（F16 と同型）。表示だけを日本語に切り離すには
		// g.block が二つの文字列を運ぶよう構造を変える必要があり、高リスク・低価値なので見送る。
		//
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as a Liminwall platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【LIMINWALL 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case isBlockedResult(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
