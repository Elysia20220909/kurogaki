package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// First-run setup and DNS rebinding. Until the admin password is set, POST /api/auth/init needs
// a setup token that only the operator can read (the server log or LIMINWALL_SETUP_TOKEN), so the
// first visitor to the port cannot claim the instance. HostGuard answers the API only for Hosts
// a rebinding page cannot present.

const setupTokenMinLen = 16

var authErrSetupToken = locale.T("初期設定のトークンが正しくありません。サーバーのログに出たトークンを入力してください")

// newSetupToken returns the token init requires: LIMINWALL_SETUP_TOKEN when set (automated setup),
// otherwise a random one for this run.
func newSetupToken(getenv func(string) string) (token string, fromEnv bool, err error) {
	if v := strings.TrimSpace(getenv("LIMINWALL_SETUP_TOKEN")); v != "" {
		if len(v) < setupTokenMinLen {
			return "", false, fmt.Errorf("LIMINWALL_SETUP_TOKEN must be at least %d characters", setupTokenMinLen)
		}
		return v, true, nil
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", false, fmt.Errorf("generate setup token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), false, nil
}

// setupTokenMatches compares in constant time; a server without a token refuses every attempt.
func setupTokenMatches(want, got string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// AnnounceSetup logs how to finish setup while no admin password is set, and warns when the
// server also listens beyond loopback during that window.
func (s *Server) AnnounceSetup(addr string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if hash, _, err := s.m.pg.GetSetting(authPassKey); err == nil && hash != "" {
		return
	}
	if s.setupTokenFromEnv {
		log.Print(locale.T("[auth] 管理者パスワードが未設定です。初期設定の画面で LIMINWALL_SETUP_TOKEN の値を入力してください"))
	} else {
		log.Printf(locale.T("[auth] 管理者パスワードが未設定です。初期設定のトークン: %s"), s.setupToken)
	}
	if !loopbackListen(addr) {
		log.Printf(locale.T("[auth] 警告: パスワードの設定前に %s で待ち受けています。初期設定が終わるまで、このポートを外部に公開しないでください"), addr)
	}
}

// PlainHTTPWarning returns the startup warning for an API that other hosts can reach without
// TLS, or "" when it listens on this host only.
func PlainHTTPWarning(addr string) string {
	if loopbackListen(addr) {
		return ""
	}
	return fmt.Sprintf(locale.T("[config] 警告: %s で、暗号化なし（HTTP）で待ち受けています。ログインのトークンと LLM の API キーが、そのままネットワークを流れます。-tls-cert と -tls-key で HTTPS にするか、127.0.0.1 で待ち受けてください"), addr)
}

// loopbackListen reports whether addr accepts connections from this host only.
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ParseAllowedHosts reads LIMINWALL_ALLOWED_HOSTS: comma-separated names (a port is ignored) that the
// API answers to besides addresses and localhost, such as the name a reverse proxy serves.
func ParseAllowedHosts(v string) []string {
	var out []string
	for _, h := range strings.Split(v, ",") {
		if h = normalizeRequestHost(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// HostGuard refuses /api/* requests whose Host is a name other than localhost or an allowed one.
// An IP address cannot be rebound, so it always passes. X-Forwarded-Host is not trusted.
func HostGuard(next http.Handler, allowed []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && !hostAllowed(r.Host, allowed) {
			log.Printf(locale.T("[auth] 許可されていない Host %q からの API 要求を拒否しました（LIMINWALL_ALLOWED_HOSTS で許可できます）"), r.Host)
			writeErr(w, http.StatusForbidden, locale.T("この Host 名では API を利用できません"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hostAllowed(host string, allowed []string) bool {
	h := normalizeRequestHost(host)
	switch {
	case h == "":
		return false
	case net.ParseIP(h) != nil, h == "localhost", strings.HasSuffix(h, ".localhost"):
		return true
	}
	for _, a := range allowed {
		if h == a {
			return true
		}
	}
	return false
}

// normalizeRequestHost lower-cases a Host value and drops a port, IPv6 brackets and a trailing dot.
func normalizeRequestHost(host string) string {
	h := strings.TrimSpace(host)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.TrimSuffix(strings.ToLower(h), ".")
}
