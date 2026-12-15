package server

import (
	"log"
	"net"
	"net/http"

	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// SandboxNet is the network the command runner is on (RFC 0004), or nil without a runner.
// Set it before NewManager. While it is set, traffic recording is always on: the recording
// proxy is the only place where a command's traffic is judged.
var SandboxNet *net.IPNet

// SocksAddr is where the SOCKS5 gate listens for the runner's commands (RFC 0004, 3b), or ""
// for none. Set it before NewManager.
var SocksAddr string

// SandboxGuard refuses every request that comes from the sandbox network: a command in the
// runner has no reason to call the API, and must not reach it with a token it found.
func SandboxGuard(next http.Handler, sandbox *net.IPNet) http.Handler {
	if sandbox == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if runner.InSandbox(r.RemoteAddr, sandbox) {
			log.Printf(locale.T("[auth] コマンドの実行環境（%s）からの要求を拒否しました"), r.RemoteAddr)
			writeErr(w, http.StatusForbidden, locale.T("コマンドの実行環境からは、この画面と API を利用できません"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
