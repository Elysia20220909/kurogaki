package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func setDefenseOnly(t *testing.T, on bool) {
	t.Helper()
	prev := DefenseOnly
	DefenseOnly = on
	t.Cleanup(func() { DefenseOnly = prev })
}

func statusOf(s *Server, method, path string) int {
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code
}

// RFC 0003 ルール 1：許可リストにない API は、認証より前に 404。防御の API は認証（401）まで届く。
func TestDefenseOnlyGate(t *testing.T) {
	s := &Server{jwtKey: []byte("defense-only-test-key")}
	offensive := []struct{ method, path string }{
		{"GET", "/api/tasks"},
		{"POST", "/api/tasks"},
		{"POST", "/api/tasks/t1/control"},
		{"GET", "/api/exploration/findings"},
		{"POST", "/api/exploration/findings/f1/retests"},
		{"POST", "/api/exploration/findings/f1/investigations"},
		{"POST", "/api/assets"},
		{"POST", "/api/chat"},
		{"POST", "/api/conversations/c1/messages"},
		{"POST", "/api/agents"},
		{"POST", "/api/tools/custom"},
		{"POST", "/api/mcp"},
		{"POST", "/api/skills"},
		{"POST", "/api/workspace/write"},
		{"GET", "/api/intercept/pending"},
		{"POST", "/api/closed-loop/live-cycles"},
		{"GET", "/api/closed-loop/range/status"},
		{"GET", "/api/purple/overview"},
		{"GET", "/api/defensive-bypass"},        // 前方一致は区切りまで見る
		{"GET", "/api/not-registered-anywhere"}, // 未知の経路は既定で断る
	}
	defensive := []struct{ method, path string }{
		{"GET", "/api/aegis/overview"},
		{"GET", "/api/defensive/cases"},
		{"POST", "/api/defensive/cases/c1/runs"},
		{"GET", "/api/ice/status"},
		{"GET", "/api/ice/decoys"},
		{"GET", "/api/ice/evidence"},
		{"GET", "/api/purple/sources"},
		{"POST", "/api/closed-loop/evaluate"},
		{"GET", "/api/closed-loop/iterations"},
		{"GET", "/api/llm/profiles"},
		{"POST", "/api/llm/playground"},
		{"GET", "/api/llm/batches"},
		{"POST", "/api/llm/batches"},
		{"GET", "/api/llm/batches/batch_1/poll"},
		{"GET", "/api/llm/agent-sdk/bundle"},
		{"GET", "/api/settings"},
		{"GET", "/api/notify/channels"},
		{"GET", "/api/logs"},
	}

	setDefenseOnly(t, true)
	for _, r := range offensive {
		if got := statusOf(s, r.method, r.path); got != 404 {
			t.Errorf("defense-only %s %s = %d, want 404", r.method, r.path, got)
		}
	}
	for _, r := range defensive {
		if got := statusOf(s, r.method, r.path); got != 401 {
			t.Errorf("defense-only %s %s = %d, want 401 (reaches auth)", r.method, r.path, got)
		}
	}
	if got := statusOf(s, "GET", "/api/health"); got != 200 {
		t.Errorf("defense-only health = %d, want 200", got)
	}

	// 許可された経路を足場にしない。HTTP では ServeMux が先に 307 で正規化するので、判定を直接確かめる。
	if defenseOnlyAllowed("/api/defensive/../tasks") {
		t.Error("defenseOnlyAllowed accepted a path that cleans to /api/tasks")
	}

	// offensive タグのビルド（DefenseOnly=false）は従来どおり。
	DefenseOnly = false
	for _, r := range [][2]string{{"GET", "/api/tasks"}, {"POST", "/api/closed-loop/live-cycles"}} {
		if got := statusOf(s, r[0], r[1]); got != 401 {
			t.Errorf("full build %s %s = %d, want 401", r[0], r[1], got)
		}
	}
}

// RFC 0003 ルール 2：Engine.Run は何もしない。ゼロ値の Engine は、起動へ進めば nil 参照で落ちる。
func TestDefenseOnlyEngineDoesNotRun(t *testing.T) {
	setDefenseOnly(t, true)
	e := &Engine{}
	e.Run(context.Background(), &Task{ID: "t1"})
	if _, started := e.started.Load("t1"); started {
		t.Fatal("engine started a task in a defense-only build")
	}
}

func sendRawHTTPStatus(t *testing.T, addr, method, rawTarget string) int {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	reqLine := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, rawTarget, addr)
	if _, err := conn.Write([]byte(reqLine)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read response for %s %s: %v", method, rawTarget, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// #251: 実 TCP の httptest.NewServer 経由で Go 標準の HTTP パーサと ServeMux を通し、
// %2F/%5C/%2E を含む細工パスが defenseOnlyGate をすり抜けて requireAuth（401）や攻撃系ハンドラに
// 届かないこと（404 になること）と、正規の防御 API が壊れないことを検証する。
func TestDefenseOnlyGateRejectsEncodedTraversalOverRealHTTP(t *testing.T) {
	setDefenseOnly(t, true)
	s := &Server{jwtKey: []byte("defense-only-test-key")}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	blocked := []struct {
		name      string
		method    string
		rawTarget string
	}{
		{"uppercase %2F traversal to defensive", "POST", "/api/tasks/..%2F..%2Fapi%2Fdefensive/control"},
		{"lowercase %2f traversal to defensive", "POST", "/api/tasks/..%2f..%2fapi%2fdefensive/control"},
		{"encoded backslash %5C traversal", "POST", "/api/tasks/..%5C..%5Capi%5Cdefensive/control"},
		{"encoded backslash %5c traversal", "GET", "/api/defensive/..%5ctasks"},
		{"encoded slash under defensive", "GET", "/api/defensive/..%2ftasks"},
		{"encoded dot segments %2e%2e", "GET", "/api/defensive/%2e%2e/tasks"},
		{"mixed dot segment .%2e", "GET", "/api/defensive/.%2e/tasks"},
		{"encoded single dot %2e", "GET", "/api/defensive/%2e/cases"},
		{"double-encoded slash %252F", "POST", "/api/tasks/..%252F..%252Fapi%252Fdefensive/control"},
		{"encoded allowed prefix segment", "GET", "/api/%64efensive/cases"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			got := sendRawHTTPStatus(t, addr, tc.method, tc.rawTarget)
			if got != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404 (blocked before requireAuth/ServeMux)", tc.method, tc.rawTarget, got)
			}
		})
	}

	allowed := []struct {
		name      string
		method    string
		rawTarget string
		want      int
	}{
		{"health", "GET", "/api/health", http.StatusOK},
		{"defensive cases", "GET", "/api/defensive/cases", http.StatusUnauthorized},
		{"defensive case with percent-encoded space", "GET", "/api/defensive/cases/case%201", http.StatusUnauthorized},
		{"defensive case with dot inside id", "GET", "/api/defensive/cases/v1.0", http.StatusUnauthorized},
		{"purple source with utf8 percent encoding", "GET", "/api/purple/sources/%E3%83%86%E3%82%B9%E3%83%88", http.StatusUnauthorized},
		{"closed-loop evaluate", "POST", "/api/closed-loop/evaluate", http.StatusUnauthorized},
	}
	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			got := sendRawHTTPStatus(t, addr, tc.method, tc.rawTarget)
			if got != tc.want {
				t.Errorf("%s %s = %d, want %d", tc.method, tc.rawTarget, got, tc.want)
			}
		})
	}
}

func TestDefenseOnlyGateDirectEdgeCases(t *testing.T) {
	setDefenseOnly(t, true)
	reached := false
	gate := defenseOnlyGate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}))

	blockedURLs := []*url.URL{
		{Path: "/api/defensive/../tasks"},
		{Path: "/api/defensive/./cases"},
		{Path: "/api/defensive/..\\tasks"},
		{Path: "/api/tasks/../../api/defensive/control", RawPath: "/api/tasks/..%2F..%2Fapi%2Fdefensive/control"},
		{Path: "/api/defensive/cases", RawPath: "/api/tasks/1"},
		{Path: ""},
		{Path: "api/defensive/cases"},
	}
	for _, u := range blockedURLs {
		reached = false
		req := &http.Request{Method: http.MethodGet, URL: u}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound || reached {
			t.Errorf("URL(Path=%q, RawPath=%q) got status=%d reached=%v, want 404/false", u.Path, u.RawPath, w.Code, reached)
		}
	}

	allowedURLs := []*url.URL{
		{Path: "/api/defensive"},
		{Path: "/api/defensive/"},
		{Path: "/api/defensive/cases/case 1", RawPath: "/api/defensive/cases/case%201"},
		{Path: "/api/defensive/cases/a..b"},
	}
	for _, u := range allowedURLs {
		reached = false
		req := &http.Request{Method: http.MethodGet, URL: u}
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, req)
		if w.Code != http.StatusTeapot || !reached {
			t.Errorf("URL(Path=%q, RawPath=%q) got status=%d reached=%v, want 418/true", u.Path, u.RawPath, w.Code, reached)
		}
	}
}
