package webfetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/containment/egresstest"
)

func TestMain(m *testing.M) { os.Exit(egresstest.Run(m)) }

const page = `<!doctype html><html><head><title>Shop</title><meta name="generator" content="Acme 1.2">
<script src="/static/app.js"></script><script>fetch("/api/v1/orders?id=1")</script></head>
<body><!-- TODO: remove /debug before launch --><h1>Orders</h1><p>Hello <b>world</b> &amp; <a href="/next">next</a>.</p>
<ul><li>one</li><li>two</li></ul><pre><code>x = 1</code></pre>
<form action="/login" method="post"><input type="hidden" name="csrf" value="t0k"><input name="user"><input type="password" name="pw"></form>
<table><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table></body></html>`

// userAgents は、fixture に届いた要求の User-Agent を、届いた順に持つ。
var userAgents struct {
	sync.Mutex
	seen []string
}

func fixture(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgents.Lock()
		userAgents.seen = append(userAgents.seen, r.UserAgent())
		userAgents.Unlock()
		w.Header().Set("Server", "acme-httpd")
		w.Header().Set("X-Powered-By", "Acme/1.2")
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(page))
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true,"items":[1,2,3]}`))
		case "/long":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(strings.Repeat("日本語のテキスト。", 9000)))
		case "/missing":
			http.Error(w, "nope", http.StatusNotFound)
		case "/moved":
			http.Redirect(w, r, "/api", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, tool actool.CoreTool, input string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	out, _ := json.Marshal(res)
	if err != nil {
		return "error: " + err.Error()
	}
	return string(out)
}

// エージェントが読むもの（道具の名前、説明、引数）は、norma の WebFetch と同じ。
func TestToolLooksTheSameAsNormas(t *testing.T) {
	ours, theirs := New(Config{}), actool.NewWebFetch(actool.WebFetchConfig{})
	if ours.Name() != theirs.Name() {
		t.Errorf("name: %q, norma has %q", ours.Name(), theirs.Name())
	}
	if ours.Description() != theirs.Description() {
		t.Errorf("description differs from norma's:\n%s\n---\n%s", ours.Description(), theirs.Description())
	}
	if ours.Prompt() != theirs.Prompt() {
		t.Errorf("prompt differs from norma's")
	}
	if !reflect.DeepEqual(ours.InputSchema(), theirs.InputSchema()) {
		t.Errorf("input schema differs from norma's")
	}
}

// 道具の結果も、norma の WebFetch と 1 バイトも変わらない。プロキシのない構成で突き合わせる
// （norma の取り直しは、プロキシがあるときだけ働く）。
func TestOutputIsByteIdenticalToNormas(t *testing.T) {
	srv := fixture(t)
	ours, theirs := New(Config{}), actool.NewWebFetch(actool.WebFetchConfig{})
	for name, input := range map[string]string{
		"html":           `{"url":"` + srv.URL + `/page"}`,
		"html extract":   `{"url":"` + srv.URL + `/page","extract":true}`,
		"json":           `{"url":"` + srv.URL + `/api"}`,
		"long, cut":      `{"url":"` + srv.URL + `/long"}`,
		"404":            `{"url":"` + srv.URL + `/missing"}`,
		"redirect":       `{"url":"` + srv.URL + `/moved"}`,
		"static asset":   `{"url":"` + srv.URL + `/static/app.js"}`,
		"not http":       `{"url":"ftp://127.0.0.1/x"}`,
		"refused port":   `{"url":"http://127.0.0.1:1/"}`,
		"malformed JSON": `{"url":`,
	} {
		if got, want := call(t, ours, input), call(t, theirs, input); got != want {
			t.Errorf("%s: output differs from norma's\n ours: %.300s\nnorma: %.300s", name, got, want)
		}
	}
}

// 対象に名乗る User-Agent も、norma と同じ。配布している検知ルールが、この値を見ている。
func TestUserAgentIsTheSameAsNormas(t *testing.T) {
	srv := fixture(t)
	userAgents.Lock()
	userAgents.seen = nil
	userAgents.Unlock()
	input := `{"url":"` + srv.URL + `/api"}`
	call(t, New(Config{}), input)
	call(t, actool.NewWebFetch(actool.WebFetchConfig{}), input)

	userAgents.Lock()
	defer userAgents.Unlock()
	if len(userAgents.seen) != 2 || userAgents.seen[0] == "" || userAgents.seen[0] != userAgents.seen[1] {
		t.Fatalf("User-Agent: ours and norma's = %q", userAgents.seen)
	}
}

// 写した元のファイルが変わったら、落とす。上の突き合わせは、用意した入力でしか比べないので、
// norma を上げたときに、比べていない所の変更を見落とす。落ちたら、norma の差分を webfetch.go に
// 取り込み（取り直しは入れない）、下の値を新しくする。
func TestNormaSourceIsTheVersionThisWasCopiedFrom(t *testing.T) {
	fn := runtime.FuncForPC(reflect.ValueOf(actool.NewWebFetch).Pointer())
	if fn == nil {
		t.Skip("cannot locate norma's source")
	}
	src, _ := fn.FileLine(fn.Entry())
	want := map[string]string{
		"webfetch.go": "6fd787bae9636da90e212f91e14619dc9b3eb2260fecf8b221c422c75e7cd1fb",
		"helpers.go":  "e600c5f3ad1b95cf035501164887c9df6e69cbc77b45857968d67d7425ae2fda",
	}
	for name, sum := range want {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(src), name))
		if err != nil {
			t.Skipf("norma's source is not readable here (%v); the check runs where the module cache is", err)
		}
		got := sha256.Sum256(b)
		if hex.EncodeToString(got[:]) != sum {
			t.Errorf("norma's tool/%s changed since v0.4.4: re-diff it against webfetch/webfetch.go, then update this hash", name)
		}
	}
}
