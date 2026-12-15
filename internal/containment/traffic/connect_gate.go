package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
)

// The connect gate (RFC 0002, stage 2). A task's agent gets a proxy URL that names its task
// (TaskProxyAddr); the proxy asks the gate about every host such a request wants to reach and
// refuses before any connection is made. Requests without a credential — the chat agent and the
// browser MCP server without a runner, the asset probes, a person using the proxy by hand — are
// not judged by the task gate.
// From the command runner's network (RFC 0004) a request without a credential is refused: there,
// everything must be judged. With a runner, a chat that belongs to no task names itself as a chat
// (ChatProxyAddr) and is refused too, wherever its request comes from.
// Tor hidden services (.onion) are refused for every request, with or without a credential.
//
// This stops tools that follow the proxy environment. A tool that ignores it, or raw sockets,
// is not stopped here; the runner's network, which has no other way out, stops those.

const taskProxyUserPrefix = "task-"

// SetConnectGate installs the judge for task traffic. Call it before Start. gate returns nil to
// allow the host, or the reason to refuse it.
func (t *Traffic) SetConnectGate(gate func(taskID int64, host string) error) { t.connectGate = gate }

// taskProxySecret is what proves a request speaks for taskID: only this process can compute it,
// so an agent cannot claim another task's allow rules.
func (t *Traffic) taskProxySecret(taskID int64) string {
	mac := hmac.New(sha256.New, t.proxyKey)
	fmt.Fprintf(mac, "liminwall-proxy-task-v1\x00%d", taskID)
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// TaskProxyAddr is ProxyAddr carrying the task's credential, for the agents of that task.
func (t *Traffic) TaskProxyAddr(taskID int64) string {
	u, err := url.Parse(t.ProxyAddr())
	if err != nil {
		return t.ProxyAddr()
	}
	u.User = url.UserPassword(taskProxyUserPrefix+strconv.FormatInt(taskID, 10), t.taskProxySecret(taskID))
	return u.String()
}

// ChatProxyUser is the proxy user name of a chat that belongs to no task. It proves nothing and opens nothing, so no
// secret goes with it: authorize refuses the name whatever comes with it.
const ChatProxyUser = "chat"

// ChatProxyAddr is ProxyAddr for a chat that belongs to no task. With a runner it says so, and the
// proxy refuses it (RFC 0004, decision 2: such a chat does not reach the outside; its commands
// are already refused from the runner's network). WebFetch and the HTTP tools of a chat run in
// this process, where a request without a credential would pass unjudged; the name is what lets
// the proxy tell them from the asset probes and a person using the proxy by hand.
// Without a runner it is plain ProxyAddr, as before (RFC 0002, decision 4).
func (t *Traffic) ChatProxyAddr() string {
	if t.sandbox == nil {
		return t.ProxyAddr()
	}
	return (&url.URL{
		Scheme: "http",
		User:   url.User(ChatProxyUser),
		Host:   strings.TrimPrefix(t.ProxyAddr(), "http://"),
	}).String()
}

// taskOf returns the task a proxy credential speaks for. ok is false for a credential this
// process did not issue.
func (t *Traffic) taskOf(user, secret string) (taskID int64, ok bool) {
	taskID, err := strconv.ParseInt(strings.TrimPrefix(user, taskProxyUserPrefix), 10, 64)
	return taskID, err == nil && taskID > 0 && strings.HasPrefix(user, taskProxyUserPrefix) &&
		hmac.Equal([]byte(secret), []byte(t.taskProxySecret(taskID)))
}

// authorize is the proxy's entry check (go-mitmproxy calls it for every request, CONNECT
// included, before it dials or tunnels). It refuses with 403 (407 when the runner sent no credential) and
// returns false.
func (t *Traffic) authorize(res http.ResponseWriter, req *http.Request) (bool, error) {
	// BasicAuth only reads Authorization, so hand it the proxy header's value.
	sent := req.Header.Get("Proxy-Authorization")
	user, secret, tagged := (&http.Request{Header: http.Header{"Authorization": {sent}}}).BasicAuth()
	req.Header.Del("Proxy-Authorization") // the credential is for this proxy only: never forward or record it
	refuseWith := func(status int, reason string) (bool, error) {
		log.Printf("[traffic] 平台管控：拒绝 %q 经代理访问 %s：%s", user, req.Host, reason)
		// Written first so the agent reads a platform refusal, not the library's bare 407.
		http.Error(res, "【LIMINWALL 平台管控·非目标防御】此连接被平台拦截。原因："+reason+"。此操作被禁止。", status)
		return false, errors.New(reason)
	}
	refuse := func(reason string) (bool, error) { return refuseWith(http.StatusForbidden, reason) }
	host := req.URL.Hostname() // plain HTTP carries an absolute URL; CONNECT carries host:port
	if host == "" {
		host = hostOnly(req.Host)
	}
	// Tor hidden services are refused for everyone, task or not (package torpolicy's fixed floor).
	if torpolicy.HostIsOnion(host) {
		return refuse("Tor 隐藏服务(.onion)不允许访问")
	}
	// With a runner, a credential that cannot be read is not "no credential": that would pass
	// unjudged from outside the runner's network, whatever name the sender meant to give.
	if !tagged && sent != "" && t.sandbox != nil {
		return refuse("代理凭据无法识别")
	}
	// A chat that belongs to no task (ChatProxyAddr): there are no allow rules to hold it to, so
	// it goes nowhere. Not a task's refusal, so nothing is counted for a task (RFC 0005).
	if tagged && user == ChatProxyUser {
		return refuse("不属于任务的会话不能访问外部（要访问外部目标，请创建任务）")
	}
	if !tagged {
		if t.sandbox != nil && runner.InSandbox(req.RemoteAddr, t.sandbox) {
			// RFC 0004, 3d: ask for the credential instead of a bare refusal. Chromium (the browser
			// MCP) sends its proxy credential only when challenged. Invalid credentials and gate
			// refusals below stay 403, so a client does not retry them.
			res.Header().Set("Proxy-Authenticate", `Basic realm="liminwall"`)
			return refuseWith(http.StatusProxyAuthRequired, "来自命令运行器的连接必须携带任务的代理凭据（不属于任务的会话不能访问外部）")
		}
		return true, nil
	}
	taskID, ok := t.taskOf(user, secret)
	if !ok {
		return refuse("代理凭据无效")
	}
	if t.connectGate == nil && t.taskGate == nil {
		return refuse("平台未配置连接校验，无法判定")
	}
	if err := t.checkTask(taskID, host, "http"); err != nil {
		return refuse(err.Error())
	}
	// With a runner, also check the address the proxy would dial, as the SOCKS5 gate does. This is
	// not an allow-rule decision, so it is not counted as the task's refusal (RFC 0005). The reason
	// (which names the server's networks) goes to the log only.
	if t.sandbox != nil && (req.Method == http.MethodConnect || req.URL.IsAbs()) {
		ip, err := t.targetAddr(host)
		if err != nil {
			log.Printf("[traffic] 记录代理：任务 %d 的 %s 不予连接：%v", taskID, req.Host, err)
			return refuse("目标地址属于平台服务器自身的网络，或无法确认")
		}
		target := &checkedTarget{addr: dialAddr(req.URL), ip: ip}
		t.checked.Store(req.RemoteAddr, target)
		*req = *req.WithContext(context.WithValue(req.Context(), checkedTargetKey{}, target))
	}
	if err := t.bindHTTP(taskID, req); err != nil {
		return refuse(err.Error())
	}
	return true, nil
}

// checkedTarget is the address authorize checked for a task's request (see pinDial).
type checkedTarget struct {
	addr string // host:port the request names, as go-mitmproxy dials it
	ip   net.IP // the address checked for it, which is what is dialed
}

type checkedTargetKey struct{}

// pinDial runs right before go-mitmproxy dials for req: go-mitmproxy asks the upstream-proxy
// function (set in Open) just before each dial, and then dials req.URL (helper.CanonicalAddr), to
// the egress proxy when one is set. With a runner it rewrites req.URL to the address authorize
// checked, so the name is not resolved a second time.
//
// The dials it sees: the plain HTTP request and the CONNECT that authorize judged (they carry the
// checked target), and, inside an intercepted HTTPS tunnel, a WebSocket upgrade, which go-mitmproxy
// dials anew to the inner request's Host header. That one never passed authorize: it may only go
// where its connection's checked target goes. Other requests on a kept-alive connection or
// inside a tunnel reuse the connection already dialed, and redirects are new requests from the
// client. (go-mitmproxy's separate client, which dials by itself, is used only when an addon
// changes a request's URL or asks for it; sink does neither.)
//
// Only the request's own URL field is replaced: the flow keeps the original URL for the record
// and the Host header, and TLS keeps the client's server name.
func (t *Traffic) pinDial(req *http.Request) error {
	if t.sandbox == nil {
		return nil
	}
	target, ok := req.Context().Value(checkedTargetKey{}).(*checkedTarget)
	if !ok {
		v, known := t.checked.Load(req.RemoteAddr)
		if !known {
			if runner.InSandbox(req.RemoteAddr, t.sandbox) {
				return errors.New("连接目标未经校验")
			}
			return nil // a request without a credential, which is not judged (RFC 0002)
		}
		target = v.(*checkedTarget)
		if dialAddr(req.URL) != target.addr {
			return fmt.Errorf("连接目标 %s 与校验过的 %s 不一致", dialAddr(req.URL), target.addr)
		}
	}
	_, port, _ := net.SplitHostPort(target.addr)
	u := *req.URL
	u.Host = net.JoinHostPort(target.ip.String(), port)
	req.URL = &u
	return nil
}

// dialAddr is the host:port go-mitmproxy dials for u (helper.CanonicalAddr).
func dialAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "ws": "80", "https": "443", "wss": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// SetSandboxNet names the network the command runner is on (RFC 0004). Call it before Start.
func (t *Traffic) SetSandboxNet(n *net.IPNet) { t.sandbox = n }
