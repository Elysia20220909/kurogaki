package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 出口プロキシに Tor は設定できない。拒否は何も保存する前に返るので、DB 無しの
// Manager で確かめられる（保存に進んでいれば nil の pg で落ちる）。
func TestSetGlobalProxyRejectsTor(t *testing.T) {
	m := &Manager{}
	for _, raw := range []string{
		"socks5://127.0.0.1:9050",
		"socks5://user:pw@10.0.0.5:9150",
		"http://proxy.abcdefghijklmnop.onion:3128",
	} {
		if err := m.SetGlobalProxy(raw); !errors.Is(err, ErrTorProxy) {
			t.Errorf("SetGlobalProxy(%q) err = %v, want ErrTorProxy", raw, err)
		}
		if got := m.GlobalProxy(); got != "" {
			t.Errorf("refused proxy must not be applied, GlobalProxy() = %q", got)
		}
	}
}

func TestSetWebSearchRejectsTorProxyBeforeSaving(t *testing.T) {
	m := &Manager{}
	tor := "socks5://127.0.0.1:9050"
	if err := m.SetWebSearch(true, "ddgs", nil, nil, &tor); !errors.Is(err, ErrTorProxy) {
		t.Fatalf("SetWebSearch with a Tor proxy err = %v, want ErrTorProxy", err)
	}
	if m.webSearchOn || m.webSearchProxy != "" {
		t.Errorf("a refused request must change nothing: on=%v proxy=%q", m.webSearchOn, m.webSearchProxy)
	}
}

// 利用者定義の HTTP ツールは guard のフックでは捕まえられないので、送信の直前で断る。
// 断れば通信は起きない（Tor プロキシも .onion も、このテスト環境には存在しない）。
func TestRunHTTPToolRejectsTor(t *testing.T) {
	s := &Server{m: &Manager{}}
	for name, exec := range map[string]string{
		"onion destination": `{"method":"GET","url":"http://{host}/"}`,
		"tor proxy":         `{"method":"GET","url":"https://acme.com/","proxy":"socks5://127.0.0.1:9050"}`,
	} {
		res, err := s.runHTTPTool(context.Background(), json.RawMessage(exec), map[string]any{"host": "abcdefghijklmnop.onion"}, nil)
		if err != nil {
			t.Fatalf("%s: unexpected error %v", name, err)
		}
		b, _ := json.Marshal(res)
		if !strings.Contains(string(b), "Tor") {
			t.Errorf("%s: want the Tor refusal, got %s", name, b)
		}
	}
}

// 検索の「テスト」は保存前のプロキシで実際に通信を出すので、保存と同じく Tor を断る。
// 断れば probe は走らない（走れば nil の設定で落ちる）。
func TestTestWebSearchRejectsTorProxy(t *testing.T) {
	s := &Server{m: &Manager{}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/settings/web-search/test", strings.NewReader(`{"web_search_proxy":"socks5://127.0.0.1:9050"}`))
	s.testWebSearch(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Tor") {
		t.Errorf("testWebSearch with a Tor proxy = %d %s, want 400 with the Tor refusal", rec.Code, rec.Body.String())
	}
}

// 利用者定義のコマンド型ツールも、組み立てた後のコマンドを実行の直前に検査する。
// 断ればコマンドは走らない。
func TestRunCommandToolRejectsTor(t *testing.T) {
	s := &Server{m: &Manager{}}
	for name, exec := range map[string]string{
		"tor wrapper in the template": `{"command":"torsocks curl {url}"}`,
		"onion destination by param":  `{"command":"curl {url}"}`,
	} {
		params := map[string]any{"url": "https://acme.com/"}
		if name == "onion destination by param" {
			params["url"] = "http://abcdefghijklmnop.onion/"
		}
		res, err := s.runCommandTool(context.Background(), json.RawMessage(exec), params, nil)
		if err != nil {
			t.Fatalf("%s: unexpected error %v", name, err)
		}
		b, _ := json.Marshal(res)
		if !strings.Contains(string(b), "Tor") {
			t.Errorf("%s: want the Tor refusal, got %s", name, b)
		}
	}
}

// 利用者定義の HTTP ツールは、リダイレクト先が .onion のときも断る。
// 手元のサーバーが .onion へ 302 を返す。断れば、その先への通信は起きない。
func TestRunHTTPToolRejectsRedirectToOnion(t *testing.T) {
	t.Setenv(httpToolAllowLocalEnv, "1") // the fake server is on loopback
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://abcdefghijklmnop.onion/", http.StatusFound)
	}))
	defer srv.Close()
	s := &Server{m: &Manager{}}
	exec, _ := json.Marshal(map[string]string{"method": "GET", "url": srv.URL})
	res, err := s.runHTTPTool(context.Background(), exec, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), "Tor") {
		t.Errorf("want the Tor refusal on redirect, got %s", b)
	}
}
