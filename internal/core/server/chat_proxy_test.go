package server

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
)

// RFC 0004 の決定事項 2 を、サーバーのプロセスの中で動く道具にも当てはめる（#175 の案 G）。
// ランナーを使う構成では、タスクに属さないチャットのエージェントに、チャットだと分かる
// プロキシのアドレスを渡し、記録プロキシがそれを断る。

// chatProxyManager は、記録プロキシだけを持つ Manager。withRunner のときは、ランナーを使う構成。
// start のときは、記録プロキシを実際に動かす。
func chatProxyManager(t *testing.T, withRunner, start bool) *Manager {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetConnectGate(func(int64, string) error { return nil }) // 許可ルールは、何でも許す
	if withRunner {
		SandboxNet = testSandbox(t)
		t.Cleanup(func() { SandboxNet = nil })
		tr.SetSandboxNet(SandboxNet)
	}
	if start {
		go tr.Start()
		for i := 0; ; i++ {
			c, err := net.Dial("tcp", addr)
			if err == nil {
				c.Close()
				break
			}
			if i > 100 {
				t.Fatal("proxy did not start")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return &Manager{traffic: tr, trafficOn: true}
}

// ランナーを使う構成では、チャットのアドレスは、認証情報のないアドレスでも、タスクの
// アドレスでもない。ランナーを使わない構成では、これまでどおり認証情報のないアドレス。
func TestChatProxyAddrNamesTheChatOnlyWithARunner(t *testing.T) {
	m := chatProxyManager(t, false, false)
	if got := m.ChatProxyAddr(); got != m.ProxyAddr() {
		t.Errorf("without a runner: chat proxy %q, want the plain address %q (unchanged)", got, m.ProxyAddr())
	}

	m = chatProxyManager(t, true, false)
	chat, err := url.Parse(m.ChatProxyAddr())
	if err != nil || chat.User == nil {
		t.Fatalf("with a runner: the chat's proxy address must carry a credential that names a chat: %q", m.ChatProxyAddr())
	}
	plain, _ := url.Parse(m.ProxyAddr())
	if chat.Host != plain.Host {
		t.Errorf("with a runner: the chat's proxy %q must still be the recording proxy %q", chat.Host, plain.Host)
	}
	task, _ := url.Parse(m.TaskProxyAddr("7"))
	if chat.User.Username() == task.User.Username() || strings.HasPrefix(chat.User.Username(), "task-") {
		t.Errorf("with a runner: the chat's credential %q must not read as a task's", chat.User.Username())
	}
}

// ランナーを使う構成なのに記録プロキシがない（起動時に断るので、ふつうは起きない）ときも、
// チャットに「直接つなぐ」アドレス（空）や、全体の出口プロキシを渡さない。
func TestChatProxyAddrFailsClosedWithoutARecordingProxy(t *testing.T) {
	SandboxNet = testSandbox(t)
	t.Cleanup(func() { SandboxNet = nil })
	for _, m := range []*Manager{{}, {globalProxy: "http://127.0.0.1:9"}} {
		got := m.ChatProxyAddr()
		u, err := url.Parse(got)
		if got == "" || got == m.globalProxy || (err == nil && u.Host != "") {
			t.Errorf("with a runner and no recording proxy, the chat got a usable way out: %q", got)
		}
	}
}

// チャットの HTTP のカスタムツールも、サーバーのプロセスから、セッションのプロキシを通る
// （sessionRecordingProxy）。チャットのアドレスを使うので、WebFetch と同じく断られ、対象には
// つながない。ランナーを使わない構成では、これまでどおり届く。
func TestChatHTTPToolIsRefusedOnlyWithARunner(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1") // 対象の代わりがループバックにあるため
	for _, withRunner := range []bool{true, false} {
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Write([]byte("reached the target"))
		}))
		t.Cleanup(target.Close)
		m := chatProxyManager(t, withRunner, true)
		// チャットの Bash と道具が受け取る環境（agent の shellEnv と同じ変数）。
		session := &actool.ToolContext{Env: proxyEnvForTest(m.ChatProxyAddr(), m.ProxyCACert())}
		execRaw, _ := json.Marshal(map[string]any{"url": target.URL + "/x"})

		res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, session)
		if err != nil {
			t.Fatalf("runner=%v: runHTTPTool: %v", withRunner, err)
		}
		out, _ := json.Marshal(res)

		if withRunner {
			if hits.Load() != 0 || strings.Contains(string(out), "reached the target") {
				t.Errorf("with a runner: a chat's HTTP tool reached the target (hits=%d): %s", hits.Load(), out)
			}
			if !strings.Contains(string(out), "403") || !strings.Contains(string(out), "不属于任务的会话") {
				t.Errorf("with a runner: the agent must read why it was refused: %s", out)
			}
		} else if hits.Load() != 1 || !strings.Contains(string(out), "reached the target") {
			t.Errorf("without a runner (unchanged): hits=%d, output: %s", hits.Load(), out)
		}
	}
}

// countHTTPToolLookups は、HTTP 型のカスタムツールがサーバーの側で名前を引いた回数を数える。
// どの名前も、ループバックに解決する。
func countHTTPToolLookups(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	saved := httpToolLookupIP
	httpToolLookupIP = func(context.Context, string, string) ([]net.IP, error) {
		n.Add(1)
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	t.Cleanup(func() { httpToolLookupIP = saved })
	return &n
}

// チャットの HTTP 型のカスタムツールは、ランナーを使う構成では、サーバーの側で対象の名前を
// 引かない。タスクの認証情報のないプロキシを通る要求は、送る前に名前を引いてアドレスを調べるが
// （checkProxiedHTTPToolTarget）、チャットの要求は記録プロキシが必ず断るので、調べる意味がない。
// 引くと、エージェントが決めた名前の問い合わせが、サーバーから外へ出る。
func TestChatHTTPToolDoesNotResolveTheTargetInTheServer(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "")
	lookups := countHTTPToolLookups(t)
	m := chatProxyManager(t, true, true)
	session := &actool.ToolContext{Env: proxyEnvForTest(m.ChatProxyAddr(), m.ProxyCACert())}
	execRaw, _ := json.Marshal(map[string]any{"url": "http://chat-target.liminwall-test.invalid:9/x"})

	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, session)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	out, _ := json.Marshal(res)

	if n := lookups.Load(); n != 0 {
		t.Errorf("the server resolved the target's name %d time(s) for a chat; output: %s", n, out)
	}
	if !strings.Contains(string(out), "403") || !strings.Contains(string(out), "不属于任务的会话") {
		t.Errorf("the agent must read the recording proxy's refusal: %s", out)
	}
}

// ランナーを使う構成なのに記録プロキシがない（起動時に断るので、ふつうは起きない）とき、
// チャットの環境のプロキシは使えないアドレスになる。HTTP 型のカスタムツールは、それを
// 「記録していない」と読んで、道具自身のプロキシや直接の接続に切り替えてはいけない。
func TestChatHTTPToolFailsClosedWithoutARecordingProxy(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1") // 対象の代わりがループバックにあるため
	SandboxNet = testSandbox(t)
	t.Cleanup(func() { SandboxNet = nil })
	m := &Manager{}
	own := newFakeProxy(t)
	for name, spec := range map[string]map[string]any{
		"direct":               {},
		"the tool's own proxy": {"proxy": own.URL},
	} {
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Write([]byte("reached the target"))
		}))
		t.Cleanup(target.Close)
		spec["url"] = target.URL + "/x"
		execRaw, _ := json.Marshal(spec)
		session := &actool.ToolContext{Env: proxyEnvForTest(m.ChatProxyAddr(), m.ProxyCACert())}

		res, err := (&Server{m: m}).runHTTPTool(context.Background(), execRaw, map[string]any{}, session)
		if err != nil {
			t.Fatalf("%s: runHTTPTool: %v", name, err)
		}
		out, _ := json.Marshal(res)

		if hits.Load() != 0 || own.hits != 0 || !res.IsError {
			t.Errorf("%s: a chat's HTTP tool went out without the recording proxy (target hits=%d, own proxy hits=%d): %s", name, hits.Load(), own.hits, out)
		}
	}
}

// チャットのエージェントには、ChatProxyAddr を渡す。認証情報のない ProxyAddr を渡すと、
// ランナーを使う構成で、判定を受けないエージェントができる。タスクのエージェントは
// TaskProxyAddr を使う。ソースを構文木で読んで、次の 2 つを見る。
//   - SetProxy の 1 つ目の引数は、s.m.ChatProxyAddr() か s.m.TaskProxyAddr(…) の呼び出し
//     そのもの（変数に入れて渡すと、何が入っているかをここで見られない）。
//   - agent.NewChatAgent で作ったものには、同じ関数の中で SetProxy(s.m.ChatProxyAddr(), …) を呼ぶ。
func TestAgentsGetTheirProxyAddrFromTheManager(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	// managerCall は、e が s.m.<name>(…) の呼び出しなら name を返す。
	managerCall := func(e ast.Expr) string {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return ""
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		if m, ok := sel.X.(*ast.SelectorExpr); !ok || m.Sel.Name != "m" {
			return ""
		}
		return sel.Sel.Name
	}
	chatAgents, setProxies := 0, 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			built := map[string]token.Pos{} // NewChatAgent の結果を受けた式 → 場所
			wired := map[string]bool{}      // SetProxy(s.m.ChatProxyAddr(), …) を呼んだ式
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for i, rhs := range n.Rhs {
						call, ok := rhs.(*ast.CallExpr)
						if !ok || i >= len(n.Lhs) {
							continue
						}
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewChatAgent" {
							built[types.ExprString(n.Lhs[i])] = n.Pos()
						}
					}
				case *ast.CallExpr:
					sel, ok := n.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "SetProxy" || len(n.Args) == 0 {
						return true
					}
					setProxies++
					switch managerCall(n.Args[0]) {
					case "ChatProxyAddr":
						wired[types.ExprString(sel.X)] = true
					case "TaskProxyAddr":
					default:
						t.Errorf("%s: SetProxy gets %s; pass s.m.ChatProxyAddr() (chat) or s.m.TaskProxyAddr(…) (task) directly",
							fset.Position(n.Pos()), types.ExprString(n.Args[0]))
					}
				}
				return true
			})
			for recv, pos := range built {
				chatAgents++
				if !wired[recv] {
					t.Errorf("%s: the chat agent %s is built without SetProxy(s.m.ChatProxyAddr(), …)", fset.Position(pos), recv)
				}
			}
		}
	}
	// 見張りが、何も見ていない状態で通らないようにする。
	if chatAgents < 2 || setProxies < 5 {
		t.Errorf("found %d chat agent(s) and %d SetProxy call(s); the code moved, so update this test", chatAgents, setProxies)
	}
}
