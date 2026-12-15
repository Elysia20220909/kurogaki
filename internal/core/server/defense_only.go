package server

import (
	"net/http"
	"net/url"
	"path"
	"strings"
)

// DefenseOnly は、攻撃シミュレーションを動かさない構成かどうか（RFC 0003）。
// cmd/liminwall が、ビルドタグ offensive のないビルドで起動時に一度だけ真にする。
var DefenseOnly bool

// 防御専用の構成で通す API。拒否リストにしないのは、上流の取り込みで増えた
// 攻撃系の経路が、ここに足さないかぎり既定のビルドに出ないようにするため。
var defenseOnlyAPI = []string{
	"/api/auth",
	"/api/health",
	"/api/stats",
	"/api/logs",
	"/api/update",
	"/api/settings",
	"/api/llm",
	"/api/notify",
	"/api/tokens",
	"/api/aegis",
	"/api/defensive",
	"/api/ice",
	"/api/game",
	"/api/purple/sources",
	"/api/closed-loop/suggest",
	"/api/closed-loop/evaluate",
	"/api/closed-loop/iterations",
}

func hasForbiddenPathEncoding(p string) bool {
	if strings.ContainsRune(p, '\\') {
		return true
	}
	lower := strings.ToLower(p)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
		if strings.ContainsRune(seg, '%') {
			unescaped, err := url.PathUnescape(seg)
			if err != nil || unescaped == "." || unescaped == ".." {
				return true
			}
		}
	}
	return false
}

func matchesDefenseOnlyPrefix(p string) bool {
	for _, prefix := range defenseOnlyAPI {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

func defenseOnlyAllowed(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	if hasForbiddenPathEncoding(p) || hasDotSegment(p) {
		return false
	}
	return matchesDefenseOnlyPrefix(path.Clean(p))
}

// defenseOnlyRequestAllowed は、ServeMux が参照する EscapedPath とデコード済みの Path の
// 両方を検証し、%2F/%5C やドットセグメント（. / ..）、あるいは正規化後の不一致を使って
// 攻撃系ルートへすり抜ける細工を fail-closed で遮断する（#251）。
func defenseOnlyRequestAllowed(u *url.URL) bool {
	if u == nil {
		return false
	}
	escaped := u.EscapedPath()
	decoded := u.Path
	if u.RawPath != "" && (u.RawPath != escaped || hasForbiddenPathEncoding(u.RawPath) || hasDotSegment(u.RawPath)) {
		return false
	}
	if !defenseOnlyAllowed(escaped) || !defenseOnlyAllowed(decoded) {
		return false
	}
	cleanEscaped := path.Clean(escaped)
	cleanDecoded := path.Clean(decoded)
	unescapedClean, err := url.PathUnescape(cleanEscaped)
	if err != nil || unescapedClean != cleanDecoded {
		return false
	}
	return true
}

func defenseOnlyGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if DefenseOnly && !defenseOnlyRequestAllowed(r.URL) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
