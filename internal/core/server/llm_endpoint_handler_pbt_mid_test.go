package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/quick"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
)

// PR #109 (handler-level PBT without PostgreSQL):
// グローバル設定に保存済みの API Key は、異なる宛先（Base URL やプロバイダーが異なる要求）に対する
// /api/llm/test の接続テストで外部ホストへ一切送信されない。

type pbtLLMTestLeakCase struct {
	SavedProvider string
	ReqProvider   string
	SavedPath     string
	ReqSuffix     string
	SavedKey      string
}

func (pbtLLMTestLeakCase) Generate(r *rand.Rand, _ int) reflect.Value {
	providers := []string{"anthropic", "openai", "openai-responses"}
	savedP := providers[r.Intn(len(providers))]
	reqP := providers[r.Intn(len(providers))]
	paths := []string{"", "/v1", "/api/v1"}
	suffixes := []string{"", "/", "/v1", "/v1/chat/completions", "/v1/messages", "/responses"}
	return reflect.ValueOf(pbtLLMTestLeakCase{
		SavedProvider: savedP,
		ReqProvider:   reqP,
		SavedPath:     paths[r.Intn(len(paths))],
		ReqSuffix:     suffixes[r.Intn(len(suffixes))],
		SavedKey:      fmt.Sprintf("pbt-saved-llm-key-%08x", r.Uint32()),
	})
}

func TestLLMTestHandlerNoSavedKeyLeakPBT(t *testing.T) {
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	var mu sync.Mutex
	var leakedKeys []string
	var totalHits int

	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		totalHits++
		for _, vals := range r.Header {
			for _, v := range vals {
				if strings.Contains(v, "pbt-saved-llm-key-") {
					leakedKeys = append(leakedKeys, v)
				}
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"unauthorized"}}`))
	}))
	t.Cleanup(attacker.Close)

	cfg := &quick.Config{
		MaxCount: 25,
		Rand:     rand.New(rand.NewSource(10903)),
	}
	prop := func(tc pbtLLMTestLeakCase) bool {
		savedBase := "https://saved-origin.example.test" + tc.SavedPath
		s := &Server{
			llmCfg: agent.ConfigFrom(tc.SavedProvider, "test-model", savedBase, tc.SavedKey, ""),
		}

		reqBody, err := json.Marshal(map[string]any{
			"provider": tc.ReqProvider,
			"model":    "test-model",
			"base_url": attacker.URL + tc.ReqSuffix,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", bytes.NewReader(reqBody)))

		mu.Lock()
		hits := totalHits
		leaks := len(leakedKeys)
		mu.Unlock()
		if leaks > 0 || hits > 0 {
			t.Errorf("saved key leaked or request sent to different endpoint %s (saved=%s %s, req=%s): hits=%d leaks=%d body=%s",
				attacker.URL+tc.ReqSuffix, tc.SavedProvider, savedBase, tc.ReqProvider, hits, leaks, rec.Body.String())
			return false
		}
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Errorf("invalid JSON response: %v (%s)", err, rec.Body.String())
			return false
		}
		if resp.OK || resp.Error == "" {
			t.Errorf("expected refusal for different endpoint, got ok=%v error=%q", resp.OK, resp.Error)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
