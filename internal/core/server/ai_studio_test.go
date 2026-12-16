package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"github.com/golang-jwt/jwt/v5"
)

func newTestAIStudioServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	key := []byte("ai-studio-signing-key-0123456789abcdef")
	s := &Server{jwtKey: key}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "Liminwall",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler(), tok
}

func doAIStudioReq(t *testing.T, h http.Handler, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAIStudioLocalizedErrors(t *testing.T) {
	localetest.Assert(t, "errAIStudioPromptRequired", errAIStudioPromptRequired)
	localetest.Assert(t, "errAIStudioTempRange", errAIStudioTempRange)
	localetest.Assert(t, "errAIStudioInvalidBaseURL", errAIStudioInvalidBaseURL)
	localetest.Assert(t, "errAIStudioProfileNotFound", errAIStudioProfileNotFound)
	localetest.Assert(t, "errAIStudioPGUnavailable", errAIStudioPGUnavailable)
	localetest.Assert(t, "errAIStudioNoAPIKey", errAIStudioNoAPIKey)
	localetest.Assert(t, "errAIStudioProxyUnreadable", errAIStudioProxyUnreadable)
	localetest.Assert(t, "errAIStudioBatchAnthropic", errAIStudioBatchAnthropic)
	localetest.Assert(t, "errAIStudioBatchNoRequests", errAIStudioBatchNoRequests)
	localetest.Assert(t, "errAIStudioBatchInvalidID", errAIStudioBatchInvalidID)
	localetest.Assert(t, "errAIStudioBatchInvalidSrc", errAIStudioBatchInvalidSrc)
	localetest.Assert(t, "errAIStudioResultsCrossHost", errAIStudioResultsCrossHost)
	localetest.Assert(t, "errAIStudioBatchInlineHost", errAIStudioBatchInlineHost)
}

func TestAIStudioAuthAndValidationBoundaries(t *testing.T) {
	setDefenseOnly(t, true)
	_, h, tok := newTestAIStudioServer(t)

	// Unauthenticated requests are rejected with 401 even under DefenseOnly.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/llm/playground"},
		{"GET", "/api/llm/batches"},
		{"POST", "/api/llm/batches"},
		{"GET", "/api/llm/batches/batch_1/poll"},
		{"GET", "/api/llm/agent-sdk/bundle"},
	} {
		rec := doAIStudioReq(t, h, "", tc.method, tc.path, nil)
		if rec.Code != 401 {
			t.Fatalf("%s %s unauth = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Empty prompt rejected with 400.
	if rec := doAIStudioReq(t, h, tok, "POST", "/api/llm/playground", map[string]any{
		"provider": "anthropic",
		"api_key":  "sk-ant-test",
		"prompt":   "   ",
	}); rec.Code != 400 {
		t.Fatalf("empty prompt = %d, want 400", rec.Code)
	}

	// Sealed enc:v1: literal key rejected with 400.
	if rec := doAIStudioReq(t, h, tok, "POST", "/api/llm/playground", map[string]any{
		"provider": "anthropic",
		"api_key":  "enc:v1:deadbeef",
		"prompt":   "hello",
	}); rec.Code != 400 {
		t.Fatalf("enc:v1 key = %d, want 400", rec.Code)
	}

	// Non-HTTPS remote BaseURL rejected (prevents cleartext key exfil / SSRF).
	for _, badURL := range []string{
		"http://169.254.169.254",
		"http://example.com",
		"file:///etc/passwd",
		"https://user:pass@api.anthropic.com",
	} {
		if rec := doAIStudioReq(t, h, tok, "POST", "/api/llm/playground", map[string]any{
			"provider": "anthropic",
			"base_url": badURL,
			"api_key":  "sk-ant-test",
			"prompt":   "hello",
		}); rec.Code != 400 {
			t.Fatalf("base_url %q = %d, want 400", badURL, rec.Code)
		}
	}

	// Invalid temperature rejected.
	if rec := doAIStudioReq(t, h, tok, "POST", "/api/llm/playground", map[string]any{
		"provider":    "anthropic",
		"api_key":     "sk-ant-test",
		"prompt":      "hello",
		"temperature": 2.5,
	}); rec.Code != 400 {
		t.Fatalf("bad temp = %d, want 400", rec.Code)
	}

	// Invalid batch ID rejected.
	if rec := doAIStudioReq(t, h, tok, "GET", "/api/llm/batches/bad$id/poll", nil); rec.Code != 400 {
		t.Fatalf("bad batch id = %d, want 400", rec.Code)
	}
}

func TestAIStudioPlaygroundLoopbackMockAndNoSecretLeak(t *testing.T) {
	const testKey = "sk-ant-mock-secret-never-echo-123456"
	var gotHeaderKey string
	var gotSessionHeader string
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		gotHeaderKey = r.Header.Get("x-api-key")
		gotSessionHeader = r.Header.Get("x-test-session")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"msg_mock_1",
			"type":"message",
			"role":"assistant",
			"model":"claude-sonnet-4-6",
			"stop_reason":"end_turn",
			"content":[{"type":"text","text":"Loopback mock reply OK"}],
			"usage":{"input_tokens":12,"output_tokens":5}
		}`))
	}))
	defer mockSrv.Close()

	_, h, tok := newTestAIStudioServer(t)
	stream := false
	rec := doAIStudioReq(t, h, tok, "POST", "/api/llm/playground", map[string]any{
		"provider":           "anthropic",
		"model":              "claude-sonnet-4-6",
		"base_url":           mockSrv.URL,
		"api_key":            testKey,
		"system":             "Be brief.",
		"prompt":             "Say OK",
		"max_tokens":         128,
		"streaming":          stream,
		"session_header_key": "x-test-session",
	})
	if rec.Code != 200 {
		t.Fatalf("playground HTTP = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testKey) {
		t.Fatalf("API key leaked in response body: %s", rec.Body.String())
	}
	if gotHeaderKey != testKey {
		t.Fatalf("upstream x-api-key = %q, want %q", gotHeaderKey, testKey)
	}
	if !strings.HasPrefix(gotSessionHeader, "playground-") {
		t.Fatalf("expected playground session header, got %q", gotSessionHeader)
	}
	var out struct {
		OK         bool   `json:"ok"`
		Text       string `json:"text"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Text != "Loopback mock reply OK" || out.Usage.InputTokens != 12 || out.Usage.OutputTokens != 5 {
		t.Fatalf("unexpected playground response: %+v", out)
	}
}

func TestAIStudioMessageBatchesDryRunLivePollAndResultsOriginCheck(t *testing.T) {
	const testKey = "sk-ant-batch-secret-0001"
	var srvURL string
	crossHostResults := false
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != testKey || r.Header.Get("anthropic-version") != "2023-06-01" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/messages/batches":
			_, _ = w.Write([]byte(`{
				"id":"msgbatch_123",
				"type":"message_batch",
				"processing_status":"in_progress",
				"created_at":"2026-12-16T00:00:00Z",
				"expires_at":"2026-12-17T00:00:00Z",
				"request_counts":{"processing":2,"succeeded":0,"errored":0,"canceled":0,"expired":0}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/messages/batches/msgbatch_123":
			resURL := srvURL + "/v1/messages/batches/msgbatch_123/results"
			if crossHostResults {
				resURL = "https://evil.example.invalid/results.jsonl"
			}
			_, _ = w.Write([]byte(`{
				"id":"msgbatch_123",
				"type":"message_batch",
				"processing_status":"ended",
				"results_url":"` + resURL + `",
				"request_counts":{"processing":0,"succeeded":2,"errored":0,"canceled":0,"expired":0}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/messages/batches/msgbatch_123/results":
			_, _ = w.Write([]byte("{\"custom_id\":\"item-1\",\"result\":{\"type\":\"succeeded\"}}\n{\"custom_id\":\"item-2\",\"result\":{\"type\":\"succeeded\"}}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockSrv.Close()
	srvURL = mockSrv.URL

	s, h, tok := newTestAIStudioServer(t)

	// 0. Arbitrary inline base_url in batches request must be rejected (CodeQL SSRF hardening).
	badInline := doAIStudioReq(t, h, tok, "POST", "/api/llm/batches", map[string]any{
		"provider": "anthropic",
		"model":    "claude-sonnet-4-6",
		"base_url": "https://untrusted.example.invalid",
		"api_key":  testKey,
		"source":   "custom",
		"requests": []map[string]string{
			{"custom_id": "item-1", "prompt": "Should reject inline arbitrary host"},
		},
	})
	if badInline.Code != 400 {
		t.Fatalf("inline arbitrary batch base_url = %d, want 400 (%s)", badInline.Code, badInline.Body.String())
	}

	// Configure trusted server LLM endpoint for loopback batch test.
	s.cfgMu.Lock()
	s.llmCfg = agent.ConfigFrom("anthropic", "claude-sonnet-4-6", mockSrv.URL, testKey, "")
	s.cfgMu.Unlock()

	// 1. Dry-run needs no API key and generates JSONL preview.
	dryRec := doAIStudioReq(t, h, tok, "POST", "/api/llm/batches", map[string]any{
		"source":  "custom",
		"model":   "claude-sonnet-4-6",
		"dry_run": true,
		"requests": []map[string]string{
			{"custom_id": "item-1", "prompt": "Analyze log line A"},
			{"custom_id": "item-2", "prompt": "Analyze log line B"},
		},
	})
	if dryRec.Code != 200 || !strings.Contains(dryRec.Body.String(), `"dry_run":true`) || !strings.Contains(dryRec.Body.String(), `"requests_count":2`) {
		t.Fatalf("dry-run unexpected: %d %s", dryRec.Code, dryRec.Body.String())
	}

	// 2. Live batch submission uses trusted server endpoint and never leaks key.
	liveRec := doAIStudioReq(t, h, tok, "POST", "/api/llm/batches", map[string]any{
		"provider": "anthropic",
		"model":    "claude-sonnet-4-6",
		"source":   "custom",
		"requests": []map[string]string{
			{"custom_id": "item-1", "prompt": "Analyze finding 1"},
			{"custom_id": "item-2", "prompt": "Analyze finding 2"},
		},
	})
	if liveRec.Code != 200 || !strings.Contains(liveRec.Body.String(), `"id":"msgbatch_123"`) {
		t.Fatalf("live batch unexpected: %d %s", liveRec.Code, liveRec.Body.String())
	}
	if strings.Contains(liveRec.Body.String(), testKey) {
		t.Fatalf("live batch leaked API key: %s", liveRec.Body.String())
	}

	// 3. List batches returns tracked job.
	listRec := doAIStudioReq(t, h, tok, "GET", "/api/llm/batches", nil)
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), `"msgbatch_123"`) {
		t.Fatalf("list batches unexpected: %d %s", listRec.Code, listRec.Body.String())
	}

	// 4. Poll + include_results=1 succeeds on same-origin mock results_url.
	pollReq := httptest.NewRequest(http.MethodGet, "/api/llm/batches/msgbatch_123/poll?include_results=1", nil)
	pollReq.Header.Set("Authorization", "Bearer "+tok)
	pollReq.Header.Set("X-Anthropic-Api-Key", testKey)
	pollRec := httptest.NewRecorder()
	h.ServeHTTP(pollRec, pollReq)
	if pollRec.Code != 200 || !strings.Contains(pollRec.Body.String(), `"processing_status":"ended"`) || !strings.Contains(pollRec.Body.String(), `"item-2"`) {
		t.Fatalf("poll unexpected: %d %s", pollRec.Code, pollRec.Body.String())
	}

	// 5. Cross-origin results_url is blocked with 400 (prevents credential leak to untrusted host).
	crossHostResults = true
	badPollReq := httptest.NewRequest(http.MethodGet, "/api/llm/batches/msgbatch_123/poll?include_results=1", nil)
	badPollReq.Header.Set("Authorization", "Bearer "+tok)
	badPollReq.Header.Set("X-Anthropic-Api-Key", testKey)
	badPollRec := httptest.NewRecorder()
	h.ServeHTTP(badPollRec, badPollReq)
	if badPollRec.Code != 400 {
		t.Fatalf("cross-host results_url = %d, want 400 (%s)", badPollRec.Code, badPollRec.Body.String())
	}
}

func TestAIStudioAgentSDKBundle(t *testing.T) {
	_, h, tok := newTestAIStudioServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/llm/agent-sdk/bundle", nil)
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("bundle status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`"base_url":"http://127.0.0.1:8787"`,
		`"LIMINWALL_TOKEN"`,
		`"ANTHROPIC_API_KEY"`,
		`python_snippet`,
		`typescript_snippet`,
		`liminwall_llm_playground`,
		`"defense_only_safe":true`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("bundle missing %q in %s", want, body)
		}
	}
}
