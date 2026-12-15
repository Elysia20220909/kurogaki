package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func TestEventStreamAuthentication(t *testing.T) {
	s := &Server{jwtKey: []byte("sse-test-key-only")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := cors(s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
	})))
	for _, path := range []string{
		"/api/logs/stream", "/api/update/stream", "/api/exploration/activity/stream",
		"/api/side-questions/test-id/events", "/api/workspace/list",
	} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				setup  func(*http.Request)
				status int
			}{
				{"cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "liminwall_token", Value: token}) }, http.StatusOK},
				{"header", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }, http.StatusOK},
				{"query", func(r *http.Request) { r.URL.RawQuery = url.Values{"token": {token}}.Encode() }, http.StatusUnauthorized},
				{"missing", func(*http.Request) {}, http.StatusUnauthorized},
			} {
				r := httptest.NewRequest("GET", path, nil)
				tc.setup(r)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Errorf("%s: got %d, want %d", tc.name, w.Code, tc.status)
				}
			}
			r := httptest.NewRequest("OPTIONS", path, nil)
			r.Header.Set("Origin", "http://localhost:5173")
			r.Header.Set("Access-Control-Request-Method", "GET")
			r.Header.Set("Access-Control-Request-Headers", "authorization,last-event-id")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			headers := w.Header().Get("Access-Control-Allow-Headers")
			wantStreamHeaders := path != "/api/workspace/list"
			if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Origin") != "*" ||
				strings.Contains(headers, "Authorization") != wantStreamHeaders ||
				strings.Contains(headers, "Last-Event-ID") != wantStreamHeaders {
				t.Errorf("unexpected preflight: status %d, allowed headers %q", w.Code, headers)
			}
		})
	}
}

func TestEventStreamReplay(t *testing.T) {
	s := &Server{jwtKey: []byte("sse-replay-test-key-only")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logSink.Write([]byte("sse-test-log-line\n")); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	for _, tc := range []struct{ path, payload string }{
		{"/api/logs/stream?since=0", "sse-test-log-line"},
		{"/api/update/stream", `"phase":`},
	} {
		w := readEventStream(handler, tc.path, token, "")
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") ||
			!strings.Contains(w.Body.String(), tc.payload) {
			t.Errorf("%s: status %d, expected event containing %q", tc.path, w.Code, tc.payload)
		}
	}
}

func TestEventStreamActivityResumesAfterLastEvent(t *testing.T) {
	if os.Getenv("LIMINWALL_PG_DSN") == "" {
		t.Skip("LIMINWALL_PG_DSN is required for the isolated activity stream test")
	}
	f := newSideHTTPFixture(t)
	task, err := f.m.CreateTaskWithOptions("SSE test", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	first, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "text", Summary: "already received"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "text", Summary: "receive after reconnect"})
	if err != nil {
		t.Fatal(err)
	}
	w := readEventStream(f.handler, "/api/exploration/activity/stream?task="+url.QueryEscape(task.ID)+"&since=0",
		f.token, fmt.Sprint(first))
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), fmt.Sprintf("id: %d\n", second)) != 1 ||
		strings.Contains(w.Body.String(), fmt.Sprintf("id: %d\n", first)) {
		t.Fatalf("activity stream did not resume at the requested cursor: status %d, body %s", w.Code, w.Body)
	}
}

func readEventStream(handler http.Handler, path, token, lastID string) *httptest.ResponseRecorder {
	// Replay happens before the live loop, so a canceled request returns its
	// snapshot and does not need a timer to stop the HTTP handler.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if lastID != "" {
		r.Header.Set("Last-Event-ID", lastID)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}
