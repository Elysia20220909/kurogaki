package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// countingServer is a loopback server that counts the requests reaching it.
type countingServer struct {
	*httptest.Server
	hits int
}

func newCountingServer(t *testing.T, h http.HandlerFunc) *countingServer {
	t.Helper()
	c := &countingServer{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits++
		if h != nil {
			h(w, r)
			return
		}
		_, _ = w.Write([]byte("INTERNAL-SECRET"))
	}))
	t.Cleanup(c.Close)
	return c
}

func callHTTPTool(t *testing.T, s *Server, url string, params map[string]any) (refused bool, text string) {
	t.Helper()
	res, err := s.runHTTPTool(context.Background(), jsonOf(t, map[string]any{"url": url}), params, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	return res.IsError, res.Flatten()
}

// HTTP 型の道具は、サーバーのプロセスから直接つなぐ。ループバックには、liminwall 自身の API や
// DB、同じ機械のほかのサービスがいるので、エージェントが選んだ宛先でそこへは届かせない。
func TestHTTPToolRefusesLoopbackWhenDirect(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "")
	internal := newCountingServer(t, nil)

	refused, text := callHTTPTool(t, &Server{}, "{url}", map[string]any{"url": internal.URL + "/admin"})
	if !refused || internal.hits != 0 || strings.Contains(text, "INTERNAL-SECRET") {
		t.Errorf("an HTTP tool reached a loopback service directly (refused=%v, hits=%d): %s", refused, internal.hits, text)
	}
}

// ローカルのサービスを呼ぶ道具は、管理者が環境変数で明示すれば使える。
func TestHTTPToolAllowsLoopbackWhenOptedIn(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1")
	local := newCountingServer(t, nil)

	if refused, text := callHTTPTool(t, &Server{}, local.URL+"/x", nil); refused || local.hits != 1 {
		t.Errorf("the opt-in did not let a local call through (refused=%v, hits=%d): %s", refused, local.hits, text)
	}
}

// WebFetch に掛けた拒否ルールが、HTTP 型の道具に包むだけで外れてはいけない（コマンド型と Bash の関係と同じ）。
func TestHTTPToolObeysWebFetchDenyRules(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1")
	s := registeredToolsFixture(t)
	const marker = "http-tool-gate-marker"
	rule, err := s.m.pg.CreateInterceptRule("test: http tool gate", "tool_input", "string", marker, "deny", "", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.m.pg.DeleteInterceptRule(rule.ID); err != nil {
			t.Errorf("leftover intercept rule %d: %v", rule.ID, err)
		}
	})
	target := newCountingServer(t, nil)

	if refused, text := callHTTPTool(t, s, target.URL+"/{path}", map[string]any{"path": marker}); !refused || target.hits != 0 {
		t.Errorf("a URL covered by a deny rule was requested through an HTTP tool (refused=%v, hits=%d): %s", refused, target.hits, text)
	}
	if refused, text := callHTTPTool(t, s, target.URL+"/{path}", map[string]any{"path": "ok"}); refused || target.hits != 1 {
		t.Errorf("an ordinary URL must still be requested (refused=%v, hits=%d): %s", refused, target.hits, text)
	}
}

// ひな形 http://allowed{path} に「@別のホスト/」を入れると、allowed はユーザー名になり、
// 宛先のホストが入れ替わる。ヘッダーに入れた API キーも、そのホストへ送られる。
func TestHTTPToolRefusesUserinfoInURL(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1")
	allowed, internal := newCountingServer(t, nil), newCountingServer(t, nil)

	swap := "@" + strings.TrimPrefix(internal.URL, "http://") + "/x"
	if refused, text := callHTTPTool(t, &Server{}, allowed.URL+"{path}", map[string]any{"path": swap}); !refused || internal.hits != 0 {
		t.Errorf("a parameter replaced the host of the template (refused=%v, internal hits=%d): %s", refused, internal.hits, text)
	}
	if refused, text := callHTTPTool(t, &Server{}, allowed.URL+"{path}", map[string]any{"path": "/v1/items"}); refused || allowed.hits != 1 {
		t.Errorf("an ordinary path must still be requested (refused=%v, hits=%d): %s", refused, allowed.hits, text)
	}
}

// 別のホストへのリダイレクトは追わない。追うと、検査した宛先とは別の相手に、道具のヘッダーごと届く。
// 同じホストの中のリダイレクトは、これまでどおり追う。
func TestHTTPToolDoesNotFollowRedirectToAnotherHost(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1")
	other := newCountingServer(t, nil)
	first := newCountingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/landed", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/done", http.StatusFound)
		default:
			_, _ = w.Write([]byte("SAME-HOST-OK"))
		}
	})

	if refused, text := callHTTPTool(t, &Server{}, first.URL+"/away", nil); !refused || other.hits != 0 {
		t.Errorf("a redirect to another host was followed (refused=%v, other hits=%d): %s", refused, other.hits, text)
	}
	if refused, text := callHTTPTool(t, &Server{}, first.URL+"/here", nil); refused || !strings.Contains(text, "SAME-HOST-OK") {
		t.Errorf("a redirect inside the same host must still be followed (refused=%v): %s", refused, text)
	}
}

// chatSession は、タスクの外（チャット）のエージェントが記録中に受け取る環境。記録用プロキシに、
// タスクの認証情報が付いていない。
func chatSession(proxyURL string) *actool.ToolContext {
	return &actool.ToolContext{Env: proxyEnvForTest(proxyURL, "/nonexistent/ca.pem")}
}

// プロキシを通すと、宛先へつなぐのはプロキシになり、直接つなぐときの検査は効かない。タスクの
// 認証情報がないプロキシは許可ルールでも判定しないので、ループバックは送る前に断る。
func TestHTTPToolRefusesLocalTargetsThroughUntaggedProxy(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "")
	internal := newCountingServer(t, nil)
	call := func(target string, tc *actool.ToolContext) (refused bool) {
		t.Helper()
		res, err := (&Server{}).runHTTPTool(context.Background(), jsonOf(t, map[string]any{"url": target}), nil, tc)
		if err != nil {
			t.Fatalf("runHTTPTool: %v", err)
		}
		return res.IsError
	}

	byName := strings.Replace(internal.URL, "127.0.0.1", "localhost", 1)
	for _, target := range []string{internal.URL + "/admin", byName + "/admin"} {
		proxy := newFakeProxy(t)
		if refused := call(target, chatSession(proxy.URL)); !refused || proxy.hits != 0 {
			t.Errorf("%s was sent through a proxy without a task credential (refused=%v, proxy hits=%d)", target, refused, proxy.hits)
		}
	}

	// タスクの認証情報があれば、プロキシが許可ルールで判定する。ここでは断らない。
	proxy := newFakeProxy(t)
	if refused := call(internal.URL+"/x", recordingSession(proxy.URL)); refused || proxy.hits != 1 {
		t.Errorf("task traffic must still reach its proxy (refused=%v, proxy hits=%d)", refused, proxy.hits)
	}

	t.Setenv(httpToolAllowLocalEnv, "1")
	proxy = newFakeProxy(t)
	if refused := call(internal.URL+"/x", chatSession(proxy.URL)); refused || proxy.hits != 1 {
		t.Errorf("the opt-in did not let a local call through the proxy (refused=%v, proxy hits=%d)", refused, proxy.hits)
	}
}
