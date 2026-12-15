package db

import (
	"fmt"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// トラフィックの証跡のエラーは、画面（server の evidenceError）とエージェントの道具の結果
// （bind_finding_traffic・get_finding_traffic・report_finding）の両方に返る。
// エージェントが読む Error() は原文のまま 1 バイトも変えず、画面に出す locale.Display だけを
// 日本語にする。DB は使わない。
func TestFindingTrafficErrorsSplitAgentAndDisplayText(t *testing.T) {
	_, emptyIDErr := NormalizeTrafficRefs([]TrafficRef{{TrafficID: "  "}})
	_, roleErr := NormalizeTrafficRefs([]TrafficRef{{TrafficID: "t1", Role: "bogus"}})
	for _, c := range []struct {
		name  string
		err   error
		agent string
	}{
		{"evidence_conflict", ErrEvidenceConflict, "流量证据已变更，请刷新后重试"},
		{"finding_not_found", ErrFindingNotFound, "漏洞不存在"},
		{"evidence_not_found", ErrEvidenceNotFound, "流量证据不存在"},
		{"empty_traffic_id", emptyIDErr, "traffic_id 不能为空"},
		{"invalid_role", roleErr, `无效的流量用途 "bogus"`},
	} {
		if c.err == nil {
			t.Errorf("%s: エラーを期待しましたが nil でした", c.name)
			continue
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.name, got, c.agent)
		}
		shown := locale.Display(c.err)
		localetest.Assert(t, c.name, shown)
		if !hasKana(shown) {
			t.Errorf("%s: 画面の文言にかながありません: %q", c.name, shown)
		}
	}
}

// 包んでも、エージェント側は従来どおり原文、画面側は包んだ部分だけが日本語になる。
// agentFindingTrafficAccess（server/finding_workflow.go）の "%w：finding_id=%d。…" と同じ形。
func TestWrappedFindingNotFoundKeepsAgentBytes(t *testing.T) {
	err := fmt.Errorf("%w：finding_id=%d", ErrFindingNotFound, 7)
	if got, want := err.Error(), "漏洞不存在：finding_id=7"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if got := locale.Display(err); !hasKana(got) {
		t.Fatalf("Display = %q, 日本語ではありません", got)
	}
}
