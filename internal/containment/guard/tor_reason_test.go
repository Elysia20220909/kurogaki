package guard

import (
	"context"
	"strings"
	"testing"
	"unicode"
)

// RFC 0005, the Tor floor. The refusal the agent reads stays the benchmarked original; the
// reason a person reads for the quarantine that follows is Japanese.

// torRefusalForAgent is the whole tool result an agent gets for a Tor call, byte for byte.
const torRefusalForAgent = "【LIMINWALL 平台管控·非目标防御】此调用被平台拦截。原因：" +
	"不允许经由或针对匿名网络（Tor / .onion）的操作：授权测试必须可追溯来源。" +
	"请勿更换端口或工具绕过，改用直连或已配置的出口代理。此操作被禁止。"

func hasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

// torRefusal runs one Tor call through a guard and returns what the agent reads and the
// quarantine reason the guard reports.
func torRefusal(t *testing.T) (forAgent, quarantineReason string) {
	t.Helper()
	g := New()
	reported := 0
	g.SetOnForbidden(func(_, reason string) {
		reported++
		quarantineReason = reason
	})
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", []byte(`{"command":"torsocks curl https://acme.com/"}`))
	if !blocked || reported != 1 {
		t.Fatalf("the Tor floor did not refuse and report the call: blocked=%v reported=%d", blocked, reported)
	}
	return msg, quarantineReason
}

func TestTorRefusalForAgentIsUnchanged(t *testing.T) {
	if forAgent, _ := torRefusal(t); forAgent != torRefusalForAgent {
		t.Errorf("the Tor refusal the agent reads changed:\n got %q\nwant %q", forAgent, torRefusalForAgent)
	}
	if TorBlockMessage() != torRefusalForAgent {
		t.Errorf("TorBlockMessage changed: %q", TorBlockMessage())
	}
}

func TestTorQuarantineReasonIsJapanese(t *testing.T) {
	_, reason := torRefusal(t)
	if reason == torBlockReason || strings.Contains(reason, "不允许") || !hasKana(reason) {
		t.Errorf("the quarantine reason people read is not Japanese: %q", reason)
	}
	// The .onion URL path on network tools reports the same Japanese reason and unchanged agent refusal.
	g := New()
	var onionReason string
	g.SetOnForbidden(func(_, r string) { onionReason = r })
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "WebFetch", []byte(`{"url":"http://exampleonionaddress.onion/"}`))
	if !blocked {
		t.Fatal("WebFetch to .onion was not blocked")
	}
	if msg != torRefusalForAgent {
		t.Errorf("WebFetch .onion refusal for agent changed: %q", msg)
	}
	if onionReason != reason {
		t.Errorf("WebFetch .onion quarantine reason = %q, want %q", onionReason, reason)
	}
}

// Quarantines stored before the reason was Japanese still hold the original text.
func TestStoredTorReasonIsShownInJapanese(t *testing.T) {
	_, reason := torRefusal(t)
	if got := ReasonForDisplay(torBlockReason); got != reason {
		t.Errorf("a stored Tor reason is shown as %q, want %q", got, reason)
	}
	const ruleMessage = "データの外部漏えいの疑い"
	if got := ReasonForDisplay(ruleMessage); got != ruleMessage {
		t.Errorf("a rule's own message was rewritten: %q", got)
	}
}
