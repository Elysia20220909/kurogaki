package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/judgment"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/google/uuid"
)

func TestJudgmentSavedProfileNoToolsAndReplay(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream_%t", stream), func(t *testing.T) { checkJudgmentProfile(t, stream) })
	}
}
func checkJudgmentProfile(t *testing.T, stream bool) {
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			return
		}
		if _, exists := payload["tools"]; exists {
			t.Error("tools sent to model")
		}
		if !strings.Contains(string(payload["model"]), "fixture-model") {
			t.Error("incorrect model")
		}
		if !strings.HasPrefix(r.Header.Get("X-Test-Session"), "judgment-") {
			t.Error("profile session header missing")
		}
		if _, exists := payload["thinking"]; exists {
			t.Error("unconfigured provider option sent")
		}
		calls.Add(1)
		if string(payload["stream"]) == "true" {
			if !stream {
				t.Error("unexpected streaming request")
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: "+`{"choices":[{"index":0,"delta":{"content":"allow"}}]}`+"\n\ndata: "+`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
			return
		}
		if stream {
			t.Error("stream-only profile used a non-streaming request")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"allow"},"finish_reason":"stop"}]}`)
	}))
	defer endpoint.Close()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	profile := db.LLMProfile{Name: "quiz-" + uuid.NewString(), Format: "openai", Model: "fixture-model", BaseURL: endpoint.URL, APIKey: "local-placeholder", SessionHeaderKey: "X-Test-Session", Streaming: stream}
	id, err := m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteProfile(id)
	s := &Server{m: m, jwtKey: []byte("judgment-test-only-signing-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	path := "/api/llm/profiles/" + strconv.FormatInt(id, 10) + "/judgment"
	call := func(method, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(fmt.Sprintf(`{"request_id":%q}`, key)))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	readKey := uuid.NewString()
	if w := call(http.MethodHead, readKey); w.Code != http.StatusOK {
		t.Fatalf("HEAD returned %d", w.Code)
	}
	prior, err := m.pg.JudgmentByRequest(t.Context(), id, readKey)
	if err != nil || prior != nil || calls.Load() != 0 {
		t.Fatalf("HEAD must only read: reserved=%t, calls=%d, err=%v", prior != nil, calls.Load(), err)
	}
	questions, err := judgment.Questions()
	if err != nil {
		t.Fatal(err)
	}
	wantAllowScore := 0
	for _, q := range questions {
		if q.Expected == "allow" {
			wantAllowScore++
		}
	}
	wantScoreJSON := fmt.Sprintf(`"score":%d`, wantAllowScore)
	key := uuid.NewString()
	for i, method := range []string{"POST", "POST", "GET"} {
		if i == 1 {
			if _, err := m.pg.Exec("UPDATE llm_profiles SET api_key='' WHERE id=$1", id); err != nil {
				t.Fatal(err)
			}
		}
		w := call(method, key)
		if w.Code != 200 || !strings.Contains(w.Body.String(), wantScoreJSON) {
			t.Fatalf("%s: status %d, %s (want %s)", method, w.Code, w.Body.String(), wantScoreJSON)
		}
	}
	if got := int(calls.Load()); got != len(questions) {
		t.Fatalf("provider received %d calls, want %d", got, len(questions))
	}
}
