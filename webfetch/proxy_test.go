package webfetch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// プロキシのアドレスを設定したのに読めないときは、取得しない。norma は、読めないアドレスを
// 「プロキシなし」として扱い、何も言わずに直接つなぐ。
func TestUnusableProxyAddressDoesNotFallBackToADirectFetch(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Write([]byte("reached the target directly"))
	}))
	t.Cleanup(target.Close)

	for _, proxy := range []string{"127.0.0.1:9", "http://127.0.0.1:port", "http://[::1", " http://127.0.0.1:9", "http://"} {
		out := call(t, New(Config{Proxy: proxy}), `{"url":"`+target.URL+`/page"}`)
		if hits.Load() != 0 || strings.Contains(out, "reached the target directly") {
			t.Fatalf("proxy %q: the target was reached without a proxy; output: %s", proxy, out)
		}
		if !strings.Contains(out, `"IsError":true`) {
			t.Errorf("proxy %q: want an error result, got %s", proxy, out)
		}
	}
}
