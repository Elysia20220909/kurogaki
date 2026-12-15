package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/webfetch"
)

// RFC 0004 の決定事項 2：ランナーを使う構成では、タスクに属さないチャットは外へ通信できない。
// チャットのコマンドはランナーで動くので、認証情報がなければ記録プロキシが断る。WebFetch は
// サーバーのプロセスの中で動くので、同じ扱いにするには、チャットだと分かる形で記録プロキシに
// 届く必要がある（#175 の案 G）。ここのテストは、チャットに渡すアドレス（ChatProxyAddr）で、
// 本物の WebFetch を、動いている記録プロキシに通す。

// 外の対象の代わり。記録プロキシの出口プロキシとして置くので、記録プロキシが外へ出ようと
// したら、ここに届く（つなぐ先は、どのテストでもループバックだけになる）。go-mitmproxy は、
// 出口プロキシに CONNECT でトンネルを頼むので、トンネルを開いたことにして、中の要求に自分で答える。
func newFakeEgress(t *testing.T) (addr string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		const page = "page from the outside"
		if r.Method != http.MethodConnect {
			io.WriteString(w, page)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(rw.Reader); err != nil {
			return // HTTPS の対象なら、ここには TLS の最初の挨拶が来る。答えない
		}
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(page), page)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hits
}

// runningProxy は、動いている記録プロキシ。withRunner のときは、ランナーを使う構成
// （SetSandboxNet 済み）で、タスク 7 は allowed のホストにだけ届く。
func runningProxy(t *testing.T, withRunner bool, allowed ...string) *Traffic {
	t.Helper()
	if withRunner {
		return newOwnSideProxy(t, allowed...).tr
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetConnectGate(func(int64, string) error { return nil })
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
	return tr
}

// webFetchVia は、エージェントが持つのと同じ WebFetch を、proxy を通して呼ぶ。
func webFetchVia(t *testing.T, proxy, target string) string {
	t.Helper()
	in, _ := json.Marshal(map[string]string{"url": target})
	res, err := webfetch.New(webfetch.Config{Proxy: proxy}).Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("WebFetch: %v", err)
	}
	out, _ := json.Marshal(res)
	return string(out)
}

const outsideName = "public.liminwall-test.invalid"

// ランナーを使う構成で、タスクに属さないチャットの WebFetch は、外の対象に届かない。
// 記録プロキシが、つなぐ前に断る（名前も引かない）。タスク 7 の許可ルールが同じ名前を
// 許していても、チャットには関係がない。
func TestChatWebFetchIsRefusedWithARunner(t *testing.T) {
	for _, target := range []string{"http://" + outsideName + ":8080/page", "https://" + outsideName + "/page"} {
		egress, hits := newFakeEgress(t)
		lookups := stubLookup(t, map[string]string{outsideName: "198.19.0.7"})
		serverNetworksWithout(t, net.ParseIP("198.19.0.7"))
		tr := runningProxy(t, true, outsideName)
		if err := tr.SetUpstreamProxy(egress); err != nil {
			t.Fatal(err)
		}

		out := webFetchVia(t, tr.ChatProxyAddr(), target)

		if n := hits.Load(); n != 0 {
			t.Errorf("%s: the recording proxy went out %d time(s) for a chat without a task; output: %s", target, n, out)
		}
		if n := lookups.Load(); n != 0 {
			t.Errorf("%s: the name was resolved %d time(s) for a refused chat request", target, n)
		}
		if strings.Contains(out, "page from the outside") {
			t.Errorf("%s: the output carries the outside page: %s", target, out)
		}
		// HTTP では、断りの本文がそのままエージェントに届く。HTTPS（CONNECT）では、
		// クライアントが本文を捨てるので、エラーだけが届く。
		if strings.HasPrefix(target, "http://") && (!strings.Contains(out, "[403 ") || !strings.Contains(out, "不属于任务的会话")) {
			t.Errorf("%s: the agent must read why it was refused (403, 不属于任务的会话): %s", target, out)
		}
	}
}

// 同じ構成で、タスクのエージェントの WebFetch（タスクの認証情報付き）は、許可した対象に
// これまでどおり届く。チャットを断る変更が、タスクの側を止めない。
func TestTaskWebFetchStillWorksWithARunner(t *testing.T) {
	egress, hits := newFakeEgress(t)
	stubLookup(t, map[string]string{outsideName: "198.19.0.7"})
	serverNetworksWithout(t, net.ParseIP("198.19.0.7"))
	tr := runningProxy(t, true, outsideName)
	if err := tr.SetUpstreamProxy(egress); err != nil {
		t.Fatal(err)
	}

	out := webFetchVia(t, tr.TaskProxyAddr(7), "http://"+outsideName+":8080/page")

	if hits.Load() != 1 || !strings.Contains(out, "page from the outside") {
		t.Errorf("task 7, allowed target: hits=%d, output: %s", hits.Load(), out)
	}
	// 許可の外は、タスクでも届かない（これまでどおり）。
	out = webFetchVia(t, tr.TaskProxyAddr(7), "http://other.liminwall-test.invalid:8080/page")
	if hits.Load() != 1 || strings.Contains(out, "page from the outside") {
		t.Errorf("task 7, target outside the allow rules: hits=%d, output: %s", hits.Load(), out)
	}
}

// ランナーを使わない構成は、変えない。チャットは認証情報のないアドレスを使い、記録プロキシは
// 判定せずに通す（RFC 0002 の決定事項 4 の限界のまま）。
func TestChatWebFetchIsUnchangedWithoutARunner(t *testing.T) {
	egress, hits := newFakeEgress(t)
	tr := runningProxy(t, false)
	if err := tr.SetUpstreamProxy(egress); err != nil {
		t.Fatal(err)
	}
	if got := tr.ChatProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("without a runner the chat uses the plain proxy address: got %q, want %q", got, tr.ProxyAddr())
	}

	out := webFetchVia(t, tr.ChatProxyAddr(), "http://"+outsideName+":8080/page")

	if hits.Load() != 1 || !strings.Contains(out, "page from the outside") {
		t.Errorf("hits=%d, output: %s", hits.Load(), out)
	}
}

// チャットのコマンドが proxychains を使うと、包み（scripts/proxychains-task.sh）が、つなぐ前に
// 「タスクのコマンドからだけ使えます」と断る。SOCKS5 の待ち受けも、タスクの認証情報でないので
// 断るが、理由が利用者に伝わるのは包みの文言である。
func TestProxychainsWrapperRefusesAChatBeforeItConnects(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the wrapper")
	}
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	cmd := exec.Command(sh, "../../../scripts/dev/proxychains-task.sh", "true")
	cmd.Env = append(os.Environ(), "HTTP_PROXY="+tr.ChatProxyAddr())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 126 || !strings.Contains(string(out), "proxychains") {
		t.Errorf("want the wrapper's own refusal (exit 126), got %v: %q", err, out)
	}
}

// チャットの認証情報は、入口の判定（authorize）で断る。ランナーから来ても（チャットの
// コマンド）、サーバー自身から来ても（WebFetch、HTTP のカスタムツール）、同じ。
//   - 403 で、認証は求め直さない（求め直しても、同じ認証情報で試すだけになる）。
//   - タスクの判定（許可ルール、RFC 0005 の拒否の回数）には渡さない。タスクがないため。
//   - ほかの断りと同じ形でログに残す。
func TestProxyRefusesTheChatCredential(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	var judged atomic.Int32
	tr.SetConnectGate(func(int64, string) error { judged.Add(1); return nil })
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	chat, err := url.Parse(tr.ChatProxyAddr())
	if err != nil || chat.User == nil {
		t.Fatalf("with a runner, the chat's proxy address must say it is a chat: %q", tr.ChatProxyAddr())
	}
	pw, _ := chat.User.Password()

	for _, method := range []string{"GET", "CONNECT"} {
		for _, from := range []string{"127.0.0.1:40000", "172.31.255.3:40000"} {
			target := "http://example.test/"
			if method == "CONNECT" {
				target = "example.test:443"
			}
			req := httptest.NewRequest(method, target, nil)
			req.RemoteAddr = from
			req.SetBasicAuth(chat.User.Username(), pw)
			req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
			req.Header.Del("Authorization")
			rec := httptest.NewRecorder()
			logged.Reset()

			ok, _ := tr.authorize(rec, req)

			if ok || rec.Code != http.StatusForbidden || rec.Header().Get("Proxy-Authenticate") != "" {
				t.Errorf("%s from %s: want 403 without a challenge, got ok=%v %d %q", method, from, ok, rec.Code, rec.Header().Get("Proxy-Authenticate"))
			}
			body := rec.Body.String()
			if !strings.Contains(body, "【LIMINWALL 平台管控·非目标防御】") || !strings.Contains(body, "不属于任务的会话") {
				t.Errorf("%s from %s: the refusal must read as a platform decision about a chat without a task: %q", method, from, body)
			}
			if !strings.Contains(logged.String(), "[traffic] 平台管控：拒绝") || !strings.Contains(logged.String(), "example.test") {
				t.Errorf("%s from %s: the refusal must be logged like the others: %q", method, from, logged.String())
			}
		}
	}
	if n := judged.Load(); n != 0 {
		t.Errorf("the task gate was asked %d time(s) about a chat, which has no task", n)
	}
}

// ランナーを使う構成では、Proxy-Authorization があるのに読めない要求を、「認証情報なし」として
// 通さない。認証情報のない要求は、ランナーのネットワークの外からなら判定せずに通すので、
// 読めない形で名乗れば、チャットやタスクの名前の判定を避けられることになる。どこから来ても
// 403 で断り、認証は求め直さない。ランナーを使わない構成は、変えない。
func TestProxyRefusesACredentialItCannotRead(t *testing.T) {
	tr := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")}
	tr.SetConnectGate(func(int64, string) error { return nil })
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	plain := &Traffic{addr: "127.0.0.1:8788", proxyKey: []byte("test-key")} // ランナーを使わない構成
	plain.SetConnectGate(func(int64, string) error { return nil })
	send := func(tr *Traffic, from, header string) (bool, *httptest.ResponseRecorder) {
		req := httptest.NewRequest("GET", "http://example.test/", nil)
		req.RemoteAddr = from
		if header != "" {
			req.Header.Set("Proxy-Authorization", header)
		}
		rec := httptest.NewRecorder()
		ok, _ := tr.authorize(rec, req)
		return ok, rec
	}

	for _, header := range []string{"Basic %%%", "Digest x", "chat"} {
		for _, from := range []string{"127.0.0.1:40000", "172.31.255.3:40000"} {
			ok, rec := send(tr, from, header)
			if ok || rec.Code != http.StatusForbidden || rec.Header().Get("Proxy-Authenticate") != "" {
				t.Errorf("runner setup, %q from %s: want 403 without a challenge, got ok=%v %d", header, from, ok, rec.Code)
			}
		}
		if ok, _ := send(plain, "127.0.0.1:40000", header); !ok {
			t.Errorf("no runner, %q: refused, want it to pass (unchanged)", header)
		}
	}
	// ヘッダーのない要求は、これまでどおり（ランナーの外からは通り、ランナーからは 407）。
	if ok, _ := send(tr, "127.0.0.1:40000", ""); !ok {
		t.Error("runner setup, no header, from outside the runner: refused, want it to pass (unchanged)")
	}
	if ok, rec := send(tr, "172.31.255.3:40000", ""); ok || rec.Code != http.StatusProxyAuthRequired {
		t.Errorf("runner setup, no header, from the runner: want 407, got ok=%v %d", ok, rec.Code)
	}
}

// A global egress proxy that is stored but cannot be used (its password does not open:
// RFC 0006) blocks the recording proxy's way out. The request is not dialed directly, which
// would go around the egress the operator set. Setting a proxy, or none, lifts the block.
func TestBlockedUpstreamDialsNothing(t *testing.T) {
	svc := newCountingServer(t, nil, false, nil)
	tr := runningProxy(t, false)
	tr.BlockUpstreamProxy()
	if got := getVia(proxyClient(t, tr.ProxyAddr()), svc.URL); got == http.StatusOK {
		t.Errorf("GET %s with the egress blocked: status %d", svc.URL, got)
	}
	if n := svc.hits.Load(); n != 0 {
		t.Fatalf("the target was reached %d time(s) directly while the egress proxy is blocked", n)
	}
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if got := getVia(proxyClient(t, tr.ProxyAddr()), svc.URL); got != http.StatusOK || svc.hits.Load() != 1 {
		t.Fatalf("after clearing the block: status %d, hits %d; want 200, 1", got, svc.hits.Load())
	}
}
