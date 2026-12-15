package server

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/quick"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// プロキシを設定したなら、そのプロキシを通るか、何も送らない（#234）。打ち間違えたプロキシを
// 解析できないとき、HTTP 型のカスタムツールと検索は、プロキシを付けずにこの機械から直接
// つないでいた。保存のときに断り、保存済みの値でも実行のときに送らない。

// unparsableProxies は、#234 で直結に落ちると確かめた打ち間違いと、スキームを書き忘れた値。
var unparsableProxies = []string{
	"http://proxy corp:8080", // ホスト名に空白
	"http://[::1:3128",       // 閉じていない IPv6 の括弧
	"http://proxy.corp:80%",  // 不完全なパーセントエンコーディング
	"proxy.corp:8080",        // スキームの書き忘れ（"proxy.corp" がスキームになり、ホストが空）
}

// noDatabase runs f against a Manager without a database and reports whether f got as far as
// the database. A refusal returns before it; a save that goes on panics on the nil pg.
func noDatabase(f func()) (reached bool) {
	defer func() {
		if recover() != nil {
			reached = true
		}
	}()
	f()
	return false
}

// HTTP 型のカスタムツールは、自分のプロキシを解析できないとき、送らずにエラーを返す。
// 直結なら届く手元のサーバー（ループバックを許す）に、何も届かないことを確かめる。
func TestRunHTTPToolRefusesUnparsableProxy(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1") // a direct request to the loopback target would get through
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("direct"))
	}))
	defer target.Close()
	s := &Server{m: &Manager{}}
	for _, proxy := range unparsableProxies {
		execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": target.URL + "/x", "proxy": proxy})
		res, err := s.runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("proxy %q: unexpected error %v", proxy, err)
		}
		if !res.IsError {
			t.Errorf("proxy %q: the call succeeded (%s), want an error", proxy, res.Flatten())
		}
		if strings.Contains(res.Flatten(), "direct") {
			t.Errorf("proxy %q: the call was sent directly: %s", proxy, res.Flatten())
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the target got %d direct request(s), want 0", n)
	}
}

func httpToolBody(proxy string) string {
	b, _ := json.Marshal(map[string]any{
		"key": "proxy_typo_tool", "kind": "http", "enabled": true,
		"schema": map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
		"exec":   map[string]any{"method": "GET", "url": "http://example.invalid/{q}", "proxy": proxy},
	})
	return string(b)
}

// 画面からのカスタムツールの作成は、解析できないプロキシを 400 で断る（DB に進む前に）。
// 断りの文言は日本語で、入力した URL を引用しない（パスワードが入りうるため）。
func TestCreateCustomToolRejectsUnparsableProxy(t *testing.T) {
	for _, proxy := range append([]string{"http://u:pw@proxy corp:8080"}, unparsableProxies...) {
		s := newCustomToolServer()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(httpToolBody(proxy)))
		if noDatabase(func() { s.pgCreateCustomTool(rec, req) }) {
			t.Errorf("proxy %q: the create went on to the database", proxy)
			continue
		}
		if rec.Code != 400 {
			t.Errorf("proxy %q: status %d (%s), want 400", proxy, rec.Code, rec.Body.String())
			continue
		}
		got := decodeErrorField(t, rec.Body.Bytes())
		if got != errCustomToolProxyInvalid {
			t.Errorf("proxy %q: error %q, want %q", proxy, got, errCustomToolProxyInvalid)
		}
		assertJapaneseError(t, "customtool.create.proxy", got)
		if strings.Contains(got, "pw") || strings.Contains(got, "proxy corp") {
			t.Errorf("proxy %q: the error quotes the input: %q", proxy, got)
		}
	}
}

// 正しいプロキシと、プロキシなしは、これまでどおり検証を通って保存に進む。
func TestCreateCustomToolAcceptsValidProxy(t *testing.T) {
	for _, proxy := range []string{"", "http://proxy.corp:8080", "https://u:pw@proxy.corp:8443", "socks5://10.0.0.5:1080"} {
		s := newCustomToolServer()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/tools/custom", strings.NewReader(httpToolBody(proxy)))
		if !noDatabase(func() { s.pgCreateCustomTool(rec, req) }) {
			t.Errorf("proxy %q: refused before the database: %d %s", proxy, rec.Code, rec.Body.String())
		}
	}
}

// 画面からのカスタムツールの書き換えも、解析できないプロキシを 400 で断り、保存済みの行を変えない。
func TestUpdateCustomToolRejectsUnparsableProxy(t *testing.T) {
	s := registeredToolsFixture(t)
	const key = "proxy_typo_tool_update"
	_ = s.m.pg.DeleteCustomTool(key)
	t.Cleanup(func() { _ = s.m.pg.DeleteCustomTool(key) })
	stored := jsonOf(t, map[string]any{"method": "GET", "url": "http://example.invalid/{q}", "proxy": "http://proxy.corp:8080"})
	schema := jsonOf(t, map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}})
	if err := s.m.pg.CreateCustomTool(&db.Tool{Key: key, Kind: "http", Exec: stored, Schema: schema, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, proxy := range unparsableProxies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/api/tools/custom/"+key, strings.NewReader(httpToolBody(proxy)))
		req.SetPathValue("key", key)
		s.pgUpdateCustomTool(rec, req)
		if rec.Code != 400 || decodeErrorField(t, rec.Body.Bytes()) != errCustomToolProxyInvalid {
			t.Errorf("proxy %q: %d %s, want 400 with errCustomToolProxyInvalid", proxy, rec.Code, rec.Body.String())
		}
	}
	row, err := s.m.pg.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("tool not found: %v", err)
	}
	var got, want map[string]any
	_ = json.Unmarshal(row.Exec, &got)
	_ = json.Unmarshal(stored, &want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a refused update changed the stored exec: %s", row.Exec)
	}
}

// 検索の設定は、解析できないプロキシを、何も保存する前に断る。
func TestSetWebSearchRejectsUnparsableProxyBeforeSaving(t *testing.T) {
	for _, proxy := range append([]string{"http://u:pw@proxy corp:8080"}, unparsableProxies...) {
		m := &Manager{}
		var err error
		if noDatabase(func() { err = m.SetWebSearch(true, "ddgs", nil, nil, &proxy) }) {
			t.Errorf("proxy %q: SetWebSearch went on to save", proxy)
			continue
		}
		if !errors.Is(err, errWebSearchProxyInvalid) {
			t.Errorf("proxy %q: err = %v, want errWebSearchProxyInvalid", proxy, err)
			continue
		}
		assertJapaneseError(t, "websearch.proxy", err.Error())
		if strings.Contains(err.Error(), "pw") || strings.Contains(err.Error(), "proxy corp") {
			t.Errorf("proxy %q: the error quotes the input: %q", proxy, err)
		}
		if m.webSearchOn || m.webSearchProxy != "" {
			t.Errorf("proxy %q: a refused request changed the settings: on=%v proxy=%q", proxy, m.webSearchOn, m.webSearchProxy)
		}
	}
}

// 設定の保存（PUT /api/settings）は、検索の解析できないプロキシを、入力の誤り（400）として返す。
func TestPutSettingsRejectsUnparsableWebSearchProxy(t *testing.T) {
	s := &Server{m: &Manager{}}
	body, _ := json.Marshal(map[string]any{"web_search_proxy": "http://proxy corp:8080"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(string(body)))
	if noDatabase(func() { s.putSettings(rec, req) }) {
		t.Fatal("putSettings went on to save the proxy")
	}
	if rec.Code != 400 || decodeErrorField(t, rec.Body.Bytes()) != errWebSearchProxyInvalid.Error() {
		t.Fatalf("putSettings = %d %s, want 400 with errWebSearchProxyInvalid", rec.Code, rec.Body.String())
	}
}

// 検索の「テスト」も、解析できないプロキシでは送らずに 400 を返す。直結で成功して、設定が
// 正しいように見せない。キーのない brave-free にしてあるので、断らなくても外へは出ない。
func TestTestWebSearchRejectsUnparsableProxy(t *testing.T) {
	for _, proxy := range unparsableProxies {
		s := &Server{m: &Manager{}}
		body, _ := json.Marshal(map[string]any{"web_search_backend": "brave-free", "web_search_proxy": proxy})
		rec := httptest.NewRecorder()
		s.testWebSearch(rec, httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(string(body))))
		if rec.Code != 400 || decodeErrorField(t, rec.Body.Bytes()) != errWebSearchProxyInvalid.Error() {
			t.Errorf("proxy %q: testWebSearch = %d %s, want 400 with errWebSearchProxyInvalid", proxy, rec.Code, rec.Body.String())
		}
	}
}

// 保存済みの検索用プロキシ（以前の版で保存された値）を解析できないときは、エージェントに検索を
// 渡さない。norma は解析できないプロキシを付けずに直接つなぐため。
func TestWebSearchOptsDisablesSearchOnUnparsableProxy(t *testing.T) {
	for _, proxy := range unparsableProxies {
		m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: proxy}
		if o := m.WebSearchOpts(); o.Enabled {
			t.Errorf("proxy %q: search stays enabled with a proxy it would drop", proxy)
		}
	}
	for _, proxy := range []string{"", "http://proxy.corp:8080", "socks5h://10.0.0.5:1080"} {
		m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: proxy}
		if o := m.WebSearchOpts(); !o.Enabled || o.Proxy != proxy {
			t.Errorf("proxy %q: opts = enabled %v proxy %q, want enabled with the proxy as is", proxy, o.Enabled, o.Proxy)
		}
	}
}

// mangledProxy is a proxy address with one character put somewhere into a valid one: the
// typos of #234 and many more.
type mangledProxy string

func (mangledProxy) Generate(r *rand.Rand, _ int) reflect.Value {
	const base = "http://u:pw@proxy.corp:8080"
	const chars = " %[]@:/?#\\\"<>{}|^`\t" + "abcXYZ019.-_~"
	i := r.Intn(len(base) + 1)
	c := chars[r.Intn(len(chars))]
	return reflect.ValueOf(mangledProxy(base[:i] + string(c) + base[i:]))
}

// 性質: どんな検索用プロキシが保存されていても、エージェントに検索を渡すなら、そのプロキシは
// 空か、norma がホスト付きで解析できるもの（norma が付けずに落とさないもの）である。
func TestWebSearchOptsNeverHandsADroppedProxy(t *testing.T) {
	prop := func(p mangledProxy) bool {
		m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: string(p)}
		o := m.WebSearchOpts()
		if !o.Enabled || o.Proxy == "" {
			return true
		}
		u, err := url.Parse(o.Proxy)
		return err == nil && u.Host != ""
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 2000}); err != nil {
		t.Fatal(err)
	}
}
