package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// 保存済みの API Key が、保存したときと違う宛先へ送られないことを確かめる（#106）。

const llmSavedKey = "saved-key-must-not-leak"

// keyCatcher は「別のホスト」の役をする。届いたリクエストのヘッダーに保存済みのキーが
// 入っていたら覚えておく。
type keyCatcher struct {
	*httptest.Server
	mu   sync.Mutex
	hits int
	seen []string
}

func newKeyCatcher(t *testing.T) *keyCatcher {
	t.Helper()
	c := &keyCatcher{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.hits++
		for name, values := range r.Header {
			for _, v := range values {
				if strings.Contains(v, llmSavedKey) {
					c.seen = append(c.seen, name)
				}
			}
		}
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"test endpoint"}}`))
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *keyCatcher) sawSavedKey() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen) > 0
}

func (c *keyCatcher) requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// scratchDir は、片付けに失敗してもテストを落とさない一時フォルダーを作る。
// New は、共有の DB に残っているほかのテストのタスクを動かし始めることがあり、その
// 書き込みが t.TempDir の片付けとぶつかると、関係のない理由でテストが落ちる。
func scratchDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "llm-endpoint-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newLLMEndpointServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(scratchDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := scratchDir(t)
	return New(context.Background(), m, td, td, td)
}

// saveKeyedProfile は、キーを持つ、有効でないプロファイルを 1 つ作る。
func saveKeyedProfile(t *testing.T, s *Server, format, baseURL string) int64 {
	t.Helper()
	id, err := s.m.pg.SaveProfile(&db.LLMProfile{
		Name: "endpoint-test-" + t.Name(), Format: format, Model: "m", BaseURL: baseURL, APIKey: llmSavedKey, Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteProfile(id) })
	return id
}

func postJSON(t *testing.T, h http.HandlerFunc, path string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw))))
	return rec
}

func TestSameLLMEndpoint(t *testing.T) {
	cases := []struct {
		name         string
		provA, baseA string
		provB, baseB string
		want         bool
	}{
		{"同じ", "openai", "https://api.example.test/v1", "openai", "https://api.example.test/v1", true},
		{"末尾の / と空白", "openai", " https://api.example.test/v1/ ", "openai", "https://api.example.test/v1", true},
		{"/chat/completions 付き", "openai", "https://api.example.test/v1/chat/completions", "openai", "https://api.example.test/v1", true},
		{"/v1/messages 付き", "anthropic", "https://api.example.test/v1/messages", "anthropic", "https://api.example.test", true},
		{"どちらも空", "anthropic", "", "anthropic", "", true},

		{"ホストが違う", "openai", "https://evil.example.test/v1", "openai", "https://api.example.test/v1", false},
		{"パスが違う", "openai", "https://api.example.test/v2", "openai", "https://api.example.test/v1", false},
		{"スキームが違う", "openai", "http://api.example.test/v1", "openai", "https://api.example.test/v1", false},
		{"プロバイダーが違う", "anthropic", "https://api.example.test", "openai", "https://api.example.test", false},
		{"空と明示", "anthropic", "", "anthropic", "https://api.anthropic.com", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameLLMEndpoint(tc.provA, tc.baseA, tc.provB, tc.baseB); got != tc.want {
				t.Fatalf("sameLLMEndpoint = %v（期待 %v）", got, tc.want)
			}
		})
	}
}

func TestSavedKeyFor(t *testing.T) {
	if key, blocked := savedKeyFor("openai", "https://api.example.test/v1/", "openai", "https://api.example.test/v1", llmSavedKey); key != llmSavedKey || blocked {
		t.Fatalf("同じ宛先では保存済みのキーを使う: key=%q blocked=%v", key, blocked)
	}
	if key, blocked := savedKeyFor("openai", "https://evil.example.test/v1", "openai", "https://api.example.test/v1", llmSavedKey); key != "" || !blocked {
		t.Fatalf("違う宛先では使わない: key=%q blocked=%v", key, blocked)
	}
	if key, blocked := savedKeyFor("openai", "https://evil.example.test/v1", "openai", "https://api.example.test/v1", ""); key != "" || blocked {
		t.Fatalf("保存済みのキーがなければ、止めた扱いにもしない: key=%q blocked=%v", key, blocked)
	}
}

// 接続テスト：プロファイルのキーも全体設定のキーも、別の宛先へは送らない。
func TestLLMTestKeepsSavedKeyOffOtherEndpoints(t *testing.T) {
	s := newLLMEndpointServer(t)

	t.Run("プロファイルのキーを別の宛先へ送らない", func(t *testing.T) {
		other := newKeyCatcher(t)
		id := saveKeyedProfile(t, s, "anthropic", "https://saved.example.test")
		rec := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
			"provider": "anthropic", "model": "m", "base_url": other.URL, "profile_id": id,
		})
		if other.sawSavedKey() {
			t.Fatalf("保存済みのキーが別の宛先へ届きました（ヘッダー %v）", other.seen)
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errLLMKeyEndpointChanged {
			t.Fatalf("応答文言 = %q（期待 %q）", got, errLLMKeyEndpointChanged)
		}
	})

	t.Run("全体設定のキーを別の宛先へ送らない", func(t *testing.T) {
		other := newKeyCatcher(t)
		s.cfgMu.Lock()
		before := s.llmCfg
		s.llmCfg = agent.ConfigFrom("anthropic", "m", "https://saved.example.test", llmSavedKey, "")
		s.cfgMu.Unlock()
		t.Cleanup(func() { s.cfgMu.Lock(); s.llmCfg = before; s.cfgMu.Unlock() })

		rec := postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
			"provider": "anthropic", "model": "m", "base_url": other.URL,
		})
		if other.sawSavedKey() {
			t.Fatalf("全体設定のキーが別の宛先へ届きました（ヘッダー %v）", other.seen)
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errLLMKeyEndpointChanged {
			t.Fatalf("応答文言 = %q（期待 %q）", got, errLLMKeyEndpointChanged)
		}
	})

	t.Run("同じ宛先なら、保存済みのキーを使う", func(t *testing.T) {
		same := newKeyCatcher(t)
		id := saveKeyedProfile(t, s, "anthropic", same.URL)
		postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
			"provider": "anthropic", "model": "m", "base_url": same.URL + "/", "profile_id": id,
		})
		if !same.sawSavedKey() {
			t.Fatalf("同じ宛先なのに、保存済みのキーが使われていません（リクエスト %d 件）", same.requests())
		}
	})
}

// モデル一覧：プロファイルのキーを別の宛先へは送らない。
func TestLLMModelsKeepsSavedKeyOffOtherEndpoints(t *testing.T) {
	s := newLLMEndpointServer(t)

	t.Run("プロファイルのキーを別の宛先へ送らない", func(t *testing.T) {
		other := newKeyCatcher(t)
		id := saveKeyedProfile(t, s, "openai", "https://saved.example.test/v1")
		rec := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "openai", "base_url": other.URL + "/v1", "profile_id": id,
		})
		if other.sawSavedKey() {
			t.Fatalf("保存済みのキーが別の宛先へ届きました（ヘッダー %v）", other.seen)
		}
		if other.requests() != 0 {
			t.Fatalf("キーがないのに、別の宛先へ %d 件のリクエストが出ています", other.requests())
		}
		if got := decodeErrorField(t, rec.Body.Bytes()); got != errLLMKeyEndpointChanged {
			t.Fatalf("応答文言 = %q（期待 %q）", got, errLLMKeyEndpointChanged)
		}
	})

	t.Run("同じ宛先なら、保存済みのキーを使う", func(t *testing.T) {
		same := newKeyCatcher(t)
		id := saveKeyedProfile(t, s, "openai", same.URL+"/v1")
		postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "openai", "base_url": same.URL + "/v1/chat/completions", "profile_id": id,
		})
		if !same.sawSavedKey() {
			t.Fatalf("同じ宛先なのに、保存済みのキーが使われていません（リクエスト %d 件）", same.requests())
		}
	})
}

// 全体設定の保存：キーを空にして宛先だけ変える保存は断り、何も変えない。
func TestSetLLMRefusesToCarrySavedKeyToOtherEndpoint(t *testing.T) {
	s := newLLMEndpointServer(t)
	saved := agent.ConfigFrom("anthropic", "m", "https://saved.example.test", llmSavedKey, "")
	s.cfgMu.Lock()
	before := s.llmCfg
	s.llmCfg = saved
	s.cfgMu.Unlock()
	t.Cleanup(func() { s.cfgMu.Lock(); s.llmCfg = before; s.cfgMu.Unlock() })

	const otherBase = "https://other-endpoint.example.test"
	rec := postJSON(t, s.setLLM, "/api/llm", map[string]any{
		"provider": "anthropic", "model": "m", "base_url": otherBase,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("ステータスコード = %d（期待 400）。本文 %s", rec.Code, rec.Body.String())
	}
	if got := decodeErrorField(t, rec.Body.Bytes()); got != errLLMKeyEndpointChanged {
		t.Fatalf("応答文言 = %q（期待 %q）", got, errLLMKeyEndpointChanged)
	}
	s.cfgMu.Lock()
	now := s.llmCfg
	s.cfgMu.Unlock()
	if now.BaseURL != saved.BaseURL || now.APIKey != saved.APIKey {
		t.Fatalf("断ったのに、全体設定が変わっています: base_url=%q", now.BaseURL)
	}
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.BaseURL == otherBase {
			t.Fatalf("断ったのに、別の宛先のプロファイル %q が保存されています", p.Name)
		}
	}
}

// プロファイルの保存：キーを空にして宛先だけ変える更新は断り、何も変えない。
func TestSaveProfileRefusesToCarrySavedKeyToOtherEndpoint(t *testing.T) {
	s := newLLMEndpointServer(t)
	const savedBase = "https://saved.example.test/v1"
	id := saveKeyedProfile(t, s, "openai", savedBase)
	name := "endpoint-test-" + t.Name()

	update := func(baseURL, format, model string) *httptest.ResponseRecorder {
		return postJSON(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{
			"id": id, "name": name, "format": format, "model": model, "base_url": baseURL,
		})
	}
	stored := func() *db.LLMProfile {
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			t.Fatalf("プロファイルを読めません: %v", err)
		}
		return p
	}

	for _, tc := range []struct{ label, baseURL, format string }{
		{"Base URL を変える", "https://other.example.test/v1", "openai"},
		{"プロバイダーを変える", savedBase, "anthropic"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			rec := update(tc.baseURL, tc.format, "m2")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("ステータスコード = %d（期待 400）。本文 %s", rec.Code, rec.Body.String())
			}
			if got := decodeErrorField(t, rec.Body.Bytes()); got != errLLMKeyEndpointChanged {
				t.Fatalf("応答文言 = %q（期待 %q）", got, errLLMKeyEndpointChanged)
			}
			if p := stored(); p.BaseURL != savedBase || p.Format != "openai" || p.Model != "m" || p.APIKey != llmSavedKey {
				t.Fatalf("断ったのに、プロファイルが変わっています: %s", fmt.Sprintf("format=%q base_url=%q model=%q", p.Format, p.BaseURL, p.Model))
			}
		})
	}

	t.Run("同じ宛先なら、キーを残して更新できる", func(t *testing.T) {
		rec := update(savedBase+"/", "openai", "m2")
		if rec.Code != http.StatusOK {
			t.Fatalf("ステータスコード = %d（期待 200）。本文 %s", rec.Code, rec.Body.String())
		}
		if p := stored(); p.Model != "m2" || p.APIKey != llmSavedKey {
			t.Fatalf("更新後のプロファイルが違います: model=%q、キーが残っている=%v", p.Model, p.APIKey == llmSavedKey)
		}
	})

	t.Run("キーを入れ直せば、宛先を変えられる", func(t *testing.T) {
		rec := postJSON(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{
			"id": id, "name": name, "format": "openai", "model": "m2", "base_url": "https://other.example.test/v1", "api_key": "new-key",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("ステータスコード = %d（期待 200）。本文 %s", rec.Code, rec.Body.String())
		}
		if p := stored(); p.BaseURL != "https://other.example.test/v1" || p.APIKey != "new-key" {
			t.Fatalf("入れ直したキーと宛先が保存されていません: base_url=%q", p.BaseURL)
		}
	})
}
