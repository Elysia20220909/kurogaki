package agent

import (
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/ai/untrusted"
	"github.com/Elysia20220909/liminwall/internal/ai/webfetch"
)

// webFetchTool は、エージェントに渡す WebFetch を作る。proxy は記録プロキシのアドレス
// （タスクの認証情報を含む）で、空なら直接つなぐ。
//
// norma の WebFetch（agentcore の EnableWebFetch）は使わない。プロキシを通した取得が失敗すると、
// プロキシを通さずに取り直すためである（#177）。webfetch パッケージは、その取り直しを外した写し。
// webfetch パッケージの同等性試験（webfetch/equivalence_test.go）を壊さないよう、
// 不信頼データの枠づけ（#247）は webfetch の外側（この入口）で包む。
func webFetchTool(proxy, caCert string) actool.CoreTool {
	return untrusted.WrapTool(webfetch.New(webfetch.Config{Proxy: proxy, CACert: caCert}))
}
