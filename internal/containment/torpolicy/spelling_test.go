package torpolicy

// 同じ宛先の別の綴りで、Tor の床をすり抜けられないことの試験（#233）。
//
// 正解は、この包みの実装ではなく標準ライブラリに問う。
//   - ポート: net.LookupPort（dial がポートの文字列を数にするのと同じ解析）
//   - 名前:   net/http の Transport が実際に dial する宛先（DialContext で受け取り、
//     つながずに失敗させる。外への通信もループバックの通信もしない）

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/idna"
)

// 先頭に 0 を付けても、dial は同じポートへつなぐ。既定のポートの別の書き方は Tor とみなす。
func TestProxyIsTorLeadingZeroPort(t *testing.T) {
	for raw, want := range map[string]bool{
		"socks5://127.0.0.1:09050":                true,
		"socks5h://localhost:009150":              true,
		"soCks://:09050":                          true, // fuzz が見つけた形
		"socks5://h:0000000000000000000000009050": true,
		"socks5://h:90500":                        false, // 末尾の 0 は別の数
		"socks5://h:0":                            false,
		"socks5://h:01080":                        false,
		"http://127.0.0.1:09050":                  false, // HTTP の 9050 は Tor の SOCKS ではない
	} {
		if got := ProxyIsTor(raw); got != want {
			t.Errorf("ProxyIsTor(%q) = %v, want %v", raw, got, want)
		}
	}
}

// 全角のドット・句点・全角の文字は、net/http が IDNA（UTS #46）で写すと .onion になる。
var onionSpellings = []string{
	"https://abcdefghijklmnop\uff0eonion/",                     // 全角の終止符
	"https://abcdefghijklmnop\u3002onion/",                     // 句点
	"https://abcdefghijklmnop\uff61onion/",                     // 半角の句点
	"https://abcdefghijklmnop.\uff4f\uff4e\uff49\uff4f\uff4e/", // 全角の onion
	"https://abcdefghijklmnop.\uff2f\uff2e\uff29\uff2f\uff2e/", // 全角の大文字の ONION
	"https://abcdefghijklmnop.onion\uff0e/",                    // 末尾の全角のドット
	"http://user@abcdefghijklmnop\uff0eonion:8080/x?q=1",
	"https://abcdefghijklmnop%EF%BC%8Eonion/", // 全角の終止符を % で書いたもの（url.Parse が戻す）
}

func TestHostIsOnionIDNASpellings(t *testing.T) {
	for _, raw := range onionSpellings {
		if !HostIsOnion(raw) {
			t.Errorf("HostIsOnion(%q) = false, want true", raw)
		}
		in, _ := json.Marshal(map[string]string{"url": raw})
		if !InputTargetsOnion(in) {
			t.Errorf("InputTargetsOnion(%s) = false, want true", in)
		}
	}
	// スキームの無い名前だけの形（スコープの登録、CONNECT の宛先、SOCKS の名前）。
	for _, raw := range []string{"abcdefghijklmnop\uff0eonion", "abcdefghijklmnop\u3002onion:443", "\uff4f\uff4e\uff49\uff4f\uff4e"} {
		if !HostIsOnion(raw) {
			t.Errorf("HostIsOnion(%q) = false, want true", raw)
		}
	}
	// .onion の宛先ではないものは、写したあとも通す。
	for _, raw := range []string{
		"https://example\uff0ecom/",
		"\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com",
		"https://example.com/\uff41\uff0eonion",        // パスの中の文字列
		"https://example.com/?q=x%EF%BC%8Eonion",       // クエリの中の文字列
		"https://\u30c6\u30b9\u30c8.example/abc.onion", // 日本語の名前、パスに .onion
		"https://onion\uff0eexample.com/",
	} {
		if HostIsOnion(raw) {
			t.Errorf("HostIsOnion(%q) = true, want false", raw)
		}
	}
}

// golang.org/x/net v0.64.0 から、IDNA の写しは 256 文字を超えるラベルと中身の無い xn-- の
// ラベルを誤りにする（GO-2026-7051 の修正）。写しが誤りになっても、.onion で終わる名前は止める。
func TestHostIsOnionWhenIDNAMappingFails(t *testing.T) {
	long := strings.Repeat("\u00e4", 300)
	for _, raw := range []string{
		long + "\uff0eonion",
		"https://" + long + ".\uff4f\uff4e\uff49\uff4f\uff4e/",
		"xn--\uff0eonion",
		"socks5h://xn--.\u00e4\uff0eonion:9050",
	} {
		if _, err := idna.Lookup.ToASCII(hostPart(raw)); err == nil {
			t.Errorf("idna.Lookup.ToASCII(%q) succeeded; this case is meant to cover a failing mapping", hostPart(raw))
		}
		if !HostIsOnion(raw) {
			t.Errorf("HostIsOnion(%q) = false, want true", raw)
		}
	}
}

// プロキシの名前も、net/http は同じ写しで dial する。
func TestProxyIsTorIDNAOnionHost(t *testing.T) {
	for _, raw := range []string{"http://proxy\uff0eonion:3128", "socks5://abcdefghijklmnop\u3002onion:1080"} {
		if !ProxyIsTor(raw) {
			t.Errorf("ProxyIsTor(%q) = false, want true", raw)
		}
	}
}

// 上の綴りは、実際に net/http が .onion へ dial する形である（試験の前提の確認）。
func TestOnionSpellingsAreDialedAsOnionByNetHTTP(t *testing.T) {
	for _, raw := range onionSpellings {
		addr, ok := netHTTPDialAddr(raw)
		if !ok || !addrIsOnion(addr) {
			t.Errorf("net/http dial target for %q = %q (ok=%v), want a .onion name", raw, addr, ok)
		}
	}
}

var errNoDial = errors.New("test: dial refused")

// netHTTPDialAddr は、net/http が raw へ GET するときに dial する宛先（host:port）を返す。
// DialContext で宛先を受け取ったら、つながずに失敗させる。
func netHTTPDialAddr(raw string) (string, bool) {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return "", false
	}
	got := make(chan string, 1)
	tr := &http.Transport{
		Proxy: nil, // 環境変数のプロキシを使わない
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			select {
			case got <- addr:
			default:
			}
			return nil, errNoDial
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	if resp, err := tr.RoundTrip(req); err == nil {
		resp.Body.Close()
	}
	select {
	case addr := <-got:
		return addr, true
	default:
		return "", false
	}
}

func addrIsOnion(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "onion" || strings.HasSuffix(host, ".onion")
}

// 差分: net/http が .onion へ dial する URL は、HostIsOnion と InputTargetsOnion が必ず拒む。
func FuzzHostIsOnionCoversNetHTTPDialTarget(f *testing.F) {
	for _, s := range onionSpellings {
		f.Add(s)
	}
	for _, s := range []string{"http://abc.onion/", "https://u:p@abc.onion:443/x", "https://example.com/abc.onion", "http://a\uff0eb/", "http://[::1]/a.onion"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		addr, ok := netHTTPDialAddr(raw)
		if !ok || !addrIsOnion(addr) {
			return
		}
		if !HostIsOnion(raw) {
			t.Errorf("HostIsOnion(%q) = false, but net/http dials %q", raw, addr)
		}
		in, _ := json.Marshal(map[string]string{"url": raw})
		if !InputTargetsOnion(in) {
			t.Errorf("InputTargetsOnion(%s) = false, but net/http dials %q", in, addr)
		}
	})
}

// 差分: ProxyIsTor は「名前が .onion」か「SOCKS 系で、dial が数として読むポートが 9050/9150」と一致する。
func FuzzProxyIsTorNumericPort(f *testing.F) {
	for _, s := range []string{
		"socks5://127.0.0.1:9050", "socks5h://localhost:9150", "socks5://127.0.0.1:09050", "soCks://:09050",
		"http://127.0.0.1:9050", "socks5://h:1080", "socks5://h:90500", "socks5://abc.onion:1080",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		want := false
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
			if HostIsOnion(u.Hostname()) {
				want = true
			} else if strings.HasPrefix(strings.ToLower(u.Scheme), "socks") && u.Port() != "" {
				if n, err := net.LookupPort("tcp", u.Port()); err == nil && (n == 9050 || n == 9150) {
					want = true
				}
			}
		}
		if got := ProxyIsTor(raw); got != want {
			t.Errorf("ProxyIsTor(%q) = %v, want %v", raw, got, want)
		}
	})
}
