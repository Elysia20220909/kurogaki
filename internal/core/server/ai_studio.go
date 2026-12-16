package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

const (
	defaultAnthropicAPIBase = "https://api.anthropic.com"
	maxBatchItems           = 100
	maxBatchItemChars       = 4000
	maxBatchResponseBytes   = 1 << 20
	maxBatchResultsBytes    = 512 << 10
)

var (
	reSafeBatchID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	reSafeCustomBatchID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

	errAIStudioPromptRequired   = locale.T("プロンプトを入力してください")
	errAIStudioTempRange        = locale.T("temperature は 0 から 2 の範囲で指定してください")
	errAIStudioInvalidBaseURL   = locale.T("Base URL は https://（またはローカルテスト用の http://localhost / 127.0.0.1 / [::1]）を指定してください")
	errAIStudioProfileNotFound  = locale.T("指定された LLM プロファイルが見つかりません")
	errAIStudioPGUnavailable    = locale.T("データベースに接続されていないため、プロファイルまたは保存データを取得できません")
	errAIStudioNoAPIKey         = locale.T("実行に使用できる API Key が設定されていません")
	errAIStudioProxyUnreadable  = locale.T("保存済みプロキシ設定を復号できません")
	errAIStudioBatchAnthropic   = locale.T("Message Batches API は anthropic フォーマットのプロファイルでのみ利用できます")
	errAIStudioBatchNoRequests  = locale.T("バッチ化するリクエストが 1 件も生成されませんでした")
	errAIStudioBatchInvalidID   = locale.T("無効なバッチ ID です")
	errAIStudioBatchInvalidSrc  = locale.T("source は findings / logs / custom のいずれかを指定してください")
	errAIStudioResultsCrossHost = locale.T("結果取得 URL のホストが元のエンドポイントと一致しないため中止しました")
	errAIStudioBatchInlineHost  = locale.T("バッチ送信先をリクエスト内で直接指定する場合は https://api.anthropic.com のみ許可されています（プロキシ等は保存済み LLM プロファイルを使用してください）")
)

type aiBatchStore struct {
	order []string
	jobs  map[string]*AIBatchJob
}

// AIBatchJob tracks summary metadata for a submitted Anthropic Message Batch.
// Credentials are never persisted in this struct.
type AIBatchJob struct {
	ID               string         `json:"id"`
	Type             string         `json:"type,omitempty"`
	ProcessingStatus string         `json:"processing_status"`
	CreatedAt        string         `json:"created_at,omitempty"`
	EndedAt          string         `json:"ended_at,omitempty"`
	ExpiresAt        string         `json:"expires_at,omitempty"`
	ResultsURL       string         `json:"results_url,omitempty"`
	RequestCounts    map[string]int `json:"request_counts,omitempty"`
	Source           string         `json:"source"`
	Model            string         `json:"model"`
	ProfileID        *int64         `json:"profile_id,omitempty"`
	BaseURL          string         `json:"base_url"`
	RequestsCount    int            `json:"requests_count"`
}

func (s *Server) batchStoreLocked() *aiBatchStore {
	if s.aiBatches == nil {
		s.aiBatches = &aiBatchStore{jobs: make(map[string]*AIBatchJob)}
	}
	return s.aiBatches
}

func (s *Server) saveAIBatchJob(job *AIBatchJob) {
	if job == nil || job.ID == "" {
		return
	}
	cp := *job
	s.aiBatchMu.Lock()
	defer s.aiBatchMu.Unlock()
	st := s.batchStoreLocked()
	if _, exists := st.jobs[cp.ID]; !exists {
		st.order = append([]string{cp.ID}, st.order...)
		if len(st.order) > 50 {
			evict := st.order[len(st.order)-1]
			st.order = st.order[:len(st.order)-1]
			delete(st.jobs, evict)
		}
	}
	st.jobs[cp.ID] = &cp
}

func (s *Server) getAIBatchJob(id string) (*AIBatchJob, bool) {
	s.aiBatchMu.Lock()
	defer s.aiBatchMu.Unlock()
	st := s.batchStoreLocked()
	j, ok := st.jobs[id]
	if !ok {
		return nil, false
	}
	cp := *j
	return &cp, true
}

func (s *Server) listAIBatchJobs() []AIBatchJob {
	s.aiBatchMu.Lock()
	defer s.aiBatchMu.Unlock()
	st := s.batchStoreLocked()
	out := make([]AIBatchJob, 0, len(st.order))
	for _, id := range st.order {
		if j, ok := st.jobs[id]; ok {
			out = append(out, *j)
		}
	}
	return out
}

type aiStudioEndpointParams struct {
	ProfileID        *int64
	Provider         string
	Model            string
	BaseURL          string
	Proxy            string
	APIKey           string
	ThinkingType     string
	ReasoningEffort  string
	Streaming        *bool
	MaxTokens        int
	SessionHeaderKey string
	RequireKey       bool
}

func (s *Server) resolveAIStudioConfig(p aiStudioEndpointParams) (agent.Config, int, error) {
	rawKey := strings.TrimSpace(p.APIKey)
	if strings.HasPrefix(rawKey, "enc:v1:") {
		return agent.Config{}, 400, errors.New(errLLMKeySealedLooking)
	}

	var stored *db.LLMProfile
	if p.ProfileID != nil {
		if s.m == nil || s.m.pg == nil {
			return agent.Config{}, 503, errors.New(errAIStudioPGUnavailable)
		}
		var err error
		stored, err = s.m.pg.ProfileByID(*p.ProfileID)
		if err != nil {
			return agent.Config{}, 500, err
		}
		if stored == nil {
			return agent.Config{}, 404, errors.New(errAIStudioProfileNotFound)
		}
		if stored.ProxyUnreadable {
			return agent.Config{}, 400, errors.New(errAIStudioProxyUnreadable)
		}
	}

	provider := strings.TrimSpace(p.Provider)
	model := strings.TrimSpace(p.Model)
	baseURL := strings.TrimSpace(p.BaseURL)
	proxy := strings.TrimSpace(p.Proxy)
	thinking := strings.TrimSpace(p.ThinkingType)
	effort := strings.TrimSpace(p.ReasoningEffort)
	sessHdr := strings.TrimSpace(p.SessionHeaderKey)
	maxTokens := p.MaxTokens

	if stored != nil {
		if provider == "" {
			provider = stored.Format
		}
		if model == "" {
			model = stored.Model
		}
		if baseURL == "" {
			baseURL = stored.BaseURL
		}
		if proxy == "" {
			proxy = stored.Proxy
		}
		if thinking == "" {
			thinking = stored.ThinkingType
		}
		if effort == "" {
			effort = stored.ReasoningEffort
		}
		if sessHdr == "" {
			sessHdr = stored.SessionHeaderKey
		}
		if maxTokens <= 0 {
			maxTokens = stored.MaxTokens
		}
	} else if provider == "" && baseURL == "" {
		s.cfgMu.Lock()
		if s.llmCfg.APIKey != "" {
			provider = s.llmCfg.Provider()
			if model == "" {
				model = s.llmCfg.Model
			}
			baseURL = s.llmCfg.BaseURL
			if proxy == "" {
				proxy = s.llmCfg.Proxy
			}
			if sessHdr == "" {
				sessHdr = s.llmCfg.SessionHeaderKey
			}
			if maxTokens <= 0 {
				maxTokens = s.llmCfg.MaxTokens
			}
		}
		s.cfgMu.Unlock()
	}

	if err := validateAIStudioBaseURL(baseURL); err != nil {
		return agent.Config{}, 400, err
	}

	cfg := agent.ConfigFrom(provider, model, baseURL, rawKey, proxy)
	cfg.ThinkingType = thinking
	cfg.ReasoningEffort = effort
	cfg.SessionHeaderKey = sessHdr
	cfg.MaxTokens = maxTokens
	if stored != nil {
		cfg.Stream = stored.Streaming
		cfg.RatePerSecond, cfg.RatePerMinute = stored.RatePerSecond, stored.RatePerMinute
		cfg.ContextWindowK = stored.ContextWindowK
		cfg.MaxTokensField = stored.MaxTokensField
		s.applyProfileRetry(&cfg, stored)
	}
	if p.Streaming != nil {
		cfg.Stream = *p.Streaming
	}

	keyBlocked := false
	if stored != nil && (cfg.APIKey == "" || strings.Contains(cfg.Proxy, notify.MaskedPrefix)) {
		if cfg.APIKey == "" {
			cfg.APIKey, keyBlocked = savedKeyFor(provider, baseURL, stored.Format, stored.BaseURL, stored.APIKey)
		}
		if strings.Contains(cfg.Proxy, notify.MaskedPrefix) {
			resolvedProxy, _, perr := prepareProfileProxySave(stored, cfg.Proxy)
			if perr != nil {
				return agent.Config{}, 400, perr
			}
			cfg.Proxy = resolvedProxy
		}
	}
	if strings.Contains(cfg.Proxy, notify.MaskedPrefix) {
		return agent.Config{}, 400, errProxyMaskedMisplaced
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		savedProv, savedBase, savedKey := s.llmCfg.Provider(), s.llmCfg.BaseURL, s.llmCfg.APIKey
		s.cfgMu.Unlock()
		var blocked bool
		cfg.APIKey, blocked = savedKeyFor(provider, baseURL, savedProv, savedBase, savedKey)
		keyBlocked = keyBlocked || blocked
	}
	if p.RequireKey && cfg.APIKey == "" {
		if keyBlocked {
			return agent.Config{}, 400, errors.New(errLLMKeyEndpointChanged)
		}
		return agent.Config{}, 400, errors.New(errAIStudioNoAPIKey)
	}
	return cfg, 200, nil
}

func validateAIStudioBaseURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return errors.New(errAIStudioInvalidBaseURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New(errAIStudioInvalidBaseURL)
	default:
		return errors.New(errAIStudioInvalidBaseURL)
	}
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func normalizeAnthropicBatchBase(raw string) string {
	base := strings.TrimSpace(raw)
	if base == "" {
		return defaultAnthropicAPIBase
	}
	base = strings.TrimRight(base, "/")
	for _, suffix := range []string{"/v1/messages/batches", "/v1/messages", "/messages", "/v1"} {
		if strings.HasSuffix(strings.ToLower(base), suffix) {
			base = strings.TrimSuffix(base, base[len(base)-len(suffix):])
			break
		}
	}
	return strings.TrimRight(base, "/")
}

// resolveTrustedBatchEndpoint resolves a Message Batches target *url.URL from trusted
// server/DB configuration or the compile-time Anthropic API constant, rejecting arbitrary
// user-supplied inline hosts so request URLs cannot be steered (CodeQL go/request-forgery).
func (s *Server) resolveTrustedBatchEndpoint(profileID *int64, reqProvider, reqBaseURL, reqProxy, reqKey string) (*url.URL, string, string, int, error) {
	rawKey := strings.TrimSpace(reqKey)
	if strings.HasPrefix(rawKey, "enc:v1:") {
		return nil, "", "", 400, errors.New(errLLMKeySealedLooking)
	}
	trimmedBase := strings.TrimSpace(reqBaseURL)
	inlineBase := ""
	if trimmedBase != "" {
		norm := normalizeAnthropicBatchBase(trimmedBase)
		if !strings.EqualFold(norm, defaultAnthropicAPIBase) {
			return nil, "", "", 400, errors.New(errAIStudioBatchInlineHost)
		}
		inlineBase = defaultAnthropicAPIBase
	}

	var stored *db.LLMProfile
	if profileID != nil {
		if s.m == nil || s.m.pg == nil {
			return nil, "", "", 503, errors.New(errAIStudioPGUnavailable)
		}
		var err error
		stored, err = s.m.pg.ProfileByID(*profileID)
		if err != nil {
			return nil, "", "", 500, err
		}
		if stored == nil {
			return nil, "", "", 404, errors.New(errAIStudioProfileNotFound)
		}
		if stored.ProxyUnreadable {
			return nil, "", "", 400, errors.New(errAIStudioProxyUnreadable)
		}
	}

	var targetBase string
	var apiKey string
	var proxy string

	switch {
	case stored != nil:
		if stored.Format != "" && !strings.EqualFold(stored.Format, "anthropic") {
			return nil, "", "", 400, errors.New(errAIStudioBatchAnthropic)
		}
		targetBase = normalizeAnthropicBatchBase(stored.BaseURL)
		if inlineBase != "" && !strings.EqualFold(inlineBase, targetBase) {
			return nil, "", "", 400, errors.New(errLLMKeyEndpointChanged)
		}
		if rawKey != "" {
			apiKey = rawKey
		} else {
			apiKey = stored.APIKey
		}
		proxy = stored.Proxy
	default:
		if prov := strings.ToLower(strings.TrimSpace(reqProvider)); prov != "" && prov != "anthropic" {
			return nil, "", "", 400, errors.New(errAIStudioBatchAnthropic)
		}
		s.cfgMu.Lock()
		savedProv := s.llmCfg.Provider()
		savedBase := normalizeAnthropicBatchBase(s.llmCfg.BaseURL)
		savedKey := s.llmCfg.APIKey
		savedProxy := s.llmCfg.Proxy
		s.cfgMu.Unlock()

		if inlineBase != "" {
			targetBase = defaultAnthropicAPIBase
			if rawKey != "" {
				apiKey = rawKey
			} else if savedKey != "" && savedProv == "anthropic" && strings.EqualFold(savedBase, defaultAnthropicAPIBase) {
				apiKey = savedKey
			}
		} else if savedProv == "anthropic" && savedKey != "" {
			targetBase = savedBase
			if rawKey != "" {
				apiKey = rawKey
			} else {
				apiKey = savedKey
			}
			proxy = savedProxy
		} else {
			targetBase = defaultAnthropicAPIBase
			apiKey = rawKey
		}
	}

	if strings.TrimSpace(reqProxy) != "" && stored != nil && strings.Contains(reqProxy, notify.MaskedPrefix) {
		resolvedProxy, _, perr := prepareProfileProxySave(stored, reqProxy)
		if perr != nil {
			return nil, "", "", 400, perr
		}
		proxy = resolvedProxy
	} else if strings.TrimSpace(reqProxy) != "" && strings.Contains(reqProxy, notify.MaskedPrefix) {
		return nil, "", "", 400, errProxyMaskedMisplaced
	}

	if apiKey == "" {
		return nil, "", "", 400, errors.New(errAIStudioNoAPIKey)
	}
	if err := validateAIStudioBaseURL(targetBase); err != nil {
		return nil, "", "", 400, err
	}
	u, err := url.Parse(targetBase)
	if err != nil {
		return nil, "", "", 400, err
	}
	return u, apiKey, proxy, 200, nil
}

func sameOriginURL(baseRaw, targetRaw string) bool {
	bu, berr := url.Parse(baseRaw)
	tu, terr := url.Parse(targetRaw)
	if berr != nil || terr != nil || bu.Scheme == "" || bu.Host == "" {
		return false
	}
	return strings.EqualFold(bu.Scheme, tu.Scheme) && strings.EqualFold(bu.Host, tu.Host)
}

type llmPlaygroundReq struct {
	ProfileID        *int64   `json:"profile_id,omitempty"`
	Provider         string   `json:"provider,omitempty"`
	Model            string   `json:"model,omitempty"`
	BaseURL          string   `json:"base_url,omitempty"`
	Proxy            string   `json:"proxy,omitempty"`
	APIKey           string   `json:"api_key,omitempty"`
	System           string   `json:"system,omitempty"`
	Prompt           string   `json:"prompt"`
	MaxTokens        int      `json:"max_tokens,omitempty"`
	Temperature      *float64 `json:"temperature,omitempty"`
	ThinkingType     string   `json:"thinking_type,omitempty"`
	ReasoningEffort  string   `json:"reasoning_effort,omitempty"`
	Streaming        *bool    `json:"streaming,omitempty"`
	SessionHeaderKey string   `json:"session_header_key,omitempty"`
}

// llmPlayground executes a safe, single-turn tool-free prompt against the
// resolved profile or request provider configuration.
func (s *Server) llmPlayground(w http.ResponseWriter, r *http.Request) {
	var req llmPlaygroundReq
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		writeErr(w, 400, errAIStudioPromptRequired)
		return
	}
	if req.Temperature != nil && (*req.Temperature < 0 || *req.Temperature > 2) {
		writeErr(w, 400, errAIStudioTempRange)
		return
	}
	cfg, status, err := s.resolveAIStudioConfig(aiStudioEndpointParams{
		ProfileID:        req.ProfileID,
		Provider:         req.Provider,
		Model:            req.Model,
		BaseURL:          req.BaseURL,
		Proxy:            req.Proxy,
		APIKey:           req.APIKey,
		ThinkingType:     req.ThinkingType,
		ReasoningEffort:  req.ReasoningEffort,
		Streaming:        req.Streaming,
		MaxTokens:        req.MaxTokens,
		SessionHeaderKey: req.SessionHeaderKey,
		RequireKey:       true,
	})
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}

	res, runErr := agent.RunPlayground(r.Context(), cfg, req.System, prompt, req.MaxTokens, req.Temperature)
	if runErr != nil {
		var lat int64
		if res != nil {
			lat = res.Latency.Milliseconds()
		}
		writeJSON(w, 200, map[string]any{
			"ok":         false,
			"provider":   cfg.Provider(),
			"model":      cfg.Model,
			"latency_ms": lat,
			"error":      runErr.Error(),
		})
		return
	}

	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"provider":    cfg.Provider(),
		"model":       cfg.Model,
		"text":        res.Text,
		"stop_reason": res.StopReason,
		"latency_ms":  res.Latency.Milliseconds(),
		"usage":       res.Usage,
	})
}

type llmBatchCustomItem struct {
	CustomID string `json:"custom_id"`
	Prompt   string `json:"prompt"`
	System   string `json:"system,omitempty"`
}

type llmBatchCreateReq struct {
	ProfileID *int64               `json:"profile_id,omitempty"`
	Provider  string               `json:"provider,omitempty"`
	Model     string               `json:"model,omitempty"`
	BaseURL   string               `json:"base_url,omitempty"`
	Proxy     string               `json:"proxy,omitempty"`
	APIKey    string               `json:"api_key,omitempty"`
	Source    string               `json:"source,omitempty"`
	System    string               `json:"system,omitempty"`
	Limit     int                  `json:"limit,omitempty"`
	MaxTokens int                  `json:"max_tokens,omitempty"`
	DryRun    bool                 `json:"dry_run,omitempty"`
	Requests  []llmBatchCustomItem `json:"requests,omitempty"`
}

type anthropicBatchRequestWire struct {
	CustomID string                   `json:"custom_id"`
	Params   anthropicBatchParamsWire `json:"params"`
}

type anthropicBatchParamsWire struct {
	Model     string                  `json:"model"`
	MaxTokens int                     `json:"max_tokens"`
	System    string                  `json:"system,omitempty"`
	Messages  []anthropicBatchMsgWire `json:"messages"`
}

type anthropicBatchMsgWire struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func clipBatchText(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars]) + "…"
}

func (s *Server) buildBatchRequests(req llmBatchCreateReq, model string, maxTokens int) (string, []anthropicBatchRequestWire, int, error) {
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		if len(req.Requests) > 0 {
			source = "custom"
		} else {
			source = "findings"
		}
	}
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	if maxTokens > 16384 {
		maxTokens = 16384
	}
	sysPrompt := strings.TrimSpace(req.System)
	out := make([]anthropicBatchRequestWire, 0, 16)

	switch source {
	case "custom":
		if len(req.Requests) == 0 {
			return source, nil, 400, errors.New(errAIStudioBatchNoRequests)
		}
		for i, item := range req.Requests {
			if len(out) >= maxBatchItems {
				break
			}
			prompt := clipBatchText(item.Prompt, maxBatchItemChars)
			if prompt == "" {
				continue
			}
			cid := strings.TrimSpace(item.CustomID)
			if !reSafeCustomBatchID.MatchString(cid) {
				cid = fmt.Sprintf("custom-%d", i+1)
			}
			itemSys := strings.TrimSpace(item.System)
			if itemSys == "" {
				itemSys = sysPrompt
			}
			out = append(out, anthropicBatchRequestWire{
				CustomID: cid,
				Params: anthropicBatchParamsWire{
					Model:     model,
					MaxTokens: maxTokens,
					System:    itemSys,
					Messages:  []anthropicBatchMsgWire{{Role: "user", Content: prompt}},
				},
			})
		}
	case "findings":
		if s.m == nil || s.m.pg == nil {
			return source, nil, 503, errors.New(errAIStudioPGUnavailable)
		}
		limit := req.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > maxBatchItems {
			limit = maxBatchItems
		}
		findings, err := s.m.pg.ListFindings(limit)
		if err != nil {
			return source, nil, 500, err
		}
		for _, f := range findings {
			title := strings.TrimSpace(f.Name)
			if title == "" {
				title = f.VulnClass
			}
			body := fmt.Sprintf("Finding #%d [%s / %s] (%s)\nTitle: %s\nSummary: %s\nEvidence:\n%s",
				f.ID, f.Severity, f.Status, f.VulnClass, title, f.Summary, clipBatchText(f.Evidence, 2500))
			out = append(out, anthropicBatchRequestWire{
				CustomID: fmt.Sprintf("finding-%d", f.ID),
				Params: anthropicBatchParamsWire{
					Model:     model,
					MaxTokens: maxTokens,
					System:    sysPrompt,
					Messages:  []anthropicBatchMsgWire{{Role: "user", Content: clipBatchText(body, maxBatchItemChars)}},
				},
			})
		}
	case "logs":
		if s.m == nil || s.m.pg == nil {
			return source, nil, 503, errors.New(errAIStudioPGUnavailable)
		}
		limit := req.Limit
		if limit <= 0 {
			limit = 50
		}
		if limit > 200 {
			limit = 200
		}
		logs, err := s.m.pg.RecentLogs(limit)
		if err != nil {
			return source, nil, 500, err
		}
		const chunkSize = 25
		for start := 0; start < len(logs) && len(out) < maxBatchItems; start += chunkSize {
			end := start + chunkSize
			if end > len(logs) {
				end = len(logs)
			}
			var sb strings.Builder
			for _, l := range logs[start:end] {
				fmt.Fprintf(&sb, "[%s] %s (%s): %s\n",
					l.CreatedAt.UTC().Format(time.RFC3339), l.Level, l.Tag, clipBatchText(l.Text, 240))
			}
			out = append(out, anthropicBatchRequestWire{
				CustomID: fmt.Sprintf("logs-chunk-%d", len(out)+1),
				Params: anthropicBatchParamsWire{
					Model:     model,
					MaxTokens: maxTokens,
					System:    sysPrompt,
					Messages:  []anthropicBatchMsgWire{{Role: "user", Content: clipBatchText(sb.String(), maxBatchItemChars)}},
				},
			})
		}
	default:
		return source, nil, 400, errors.New(errAIStudioBatchInvalidSrc)
	}

	if len(out) == 0 {
		return source, nil, 400, errors.New(errAIStudioBatchNoRequests)
	}
	return source, out, 200, nil
}

func renderBatchJSONLPreview(items []anthropicBatchRequestWire, maxLines int) string {
	var sb strings.Builder
	for i, it := range items {
		if i >= maxLines {
			break
		}
		if b, err := json.Marshal(it); err == nil {
			sb.Write(b)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func newBatchHTTPClient(proxy, sessionHeaderKey string) (*http.Client, error) {
	client, err := agent.NewHTTPClient(proxy, sessionHeaderKey)
	if err != nil {
		return nil, err
	}
	client.Timeout = 30 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client, nil
}

func (s *Server) listLLMBatches(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"batches": s.listAIBatchJobs()})
}

func (s *Server) createLLMBatch(w http.ResponseWriter, r *http.Request) {
	var req llmBatchCreateReq
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		if req.ProfileID != nil && s.m != nil && s.m.pg != nil {
			if stored, _ := s.m.pg.ProfileByID(*req.ProfileID); stored != nil {
				model = stored.Model
			}
		} else {
			s.cfgMu.Lock()
			model = s.llmCfg.Model
			s.cfgMu.Unlock()
		}
	}
	if model == "" {
		model = "claude-sonnet-4-6"
	}

	if req.DryRun {
		source, items, buildStatus, err := s.buildBatchRequests(req, model, req.MaxTokens)
		if err != nil {
			writeErr(w, buildStatus, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":             true,
			"dry_run":        true,
			"source":         source,
			"model":          model,
			"requests_count": len(items),
			"jsonl_preview":  renderBatchJSONLPreview(items, 5),
		})
		return
	}

	baseParsed, apiKey, proxy, status, err := s.resolveTrustedBatchEndpoint(
		req.ProfileID, req.Provider, req.BaseURL, req.Proxy, req.APIKey,
	)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	source, items, buildStatus, err := s.buildBatchRequests(req, model, req.MaxTokens)
	if err != nil {
		writeErr(w, buildStatus, err.Error())
		return
	}
	preview := renderBatchJSONLPreview(items, 5)

	client, err := newBatchHTTPClient(proxy, "")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	payloadBytes, err := json.Marshal(map[string]any{"requests": items})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	endpoint := *baseParsed
	endpoint.Path = "/v1/messages/batches"
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint.String(), bytes.NewReader(payloadBytes))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	httpReq.Header.Set("x-api-key", apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	httpReq.Header.Set("content-type", "application/json")

	resp, err := client.Do(httpReq)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, maxBatchResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, 502, fmt.Sprintf("anthropic batches HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp))))
		return
	}
	var job AIBatchJob
	if err := json.Unmarshal(rawResp, &job); err != nil || !reSafeBatchID.MatchString(job.ID) {
		writeErr(w, 502, "invalid batch response payload")
		return
	}
	job.Source = source
	job.Model = model
	job.ProfileID = req.ProfileID
	job.BaseURL = strings.TrimRight(endpoint.Scheme+"://"+endpoint.Host, "/")
	job.RequestsCount = len(items)
	s.saveAIBatchJob(&job)

	writeJSON(w, 200, map[string]any{
		"ok":            true,
		"dry_run":       false,
		"job":           job,
		"jsonl_preview": preview,
	})
}

func (s *Server) pollLLMBatch(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimSpace(r.PathValue("id"))
	if !reSafeBatchID.MatchString(rawID) {
		writeErr(w, 400, errAIStudioBatchInvalidID)
		return
	}
	var profileID *int64
	if rawPID := strings.TrimSpace(r.URL.Query().Get("profile_id")); rawPID != "" {
		if parsed, err := strconv.ParseInt(rawPID, 10, 64); err == nil && parsed > 0 {
			profileID = &parsed
		}
	}
	storedJob, hasStored := s.getAIBatchJob(rawID)
	batchID := rawID
	if hasStored {
		// Break request path taint when polling a previously recorded batch id.
		batchID = storedJob.ID
		if profileID == nil && storedJob.ProfileID != nil {
			profileID = storedJob.ProfileID
		}
	}
	ephemeralKey := strings.TrimSpace(r.Header.Get("X-Anthropic-Api-Key"))

	baseParsed, apiKey, proxy, status, err := s.resolveTrustedBatchEndpoint(
		profileID, "anthropic", "", "", ephemeralKey,
	)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	client, err := newBatchHTTPClient(proxy, "")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	endpoint := *baseParsed
	endpoint.Path = "/v1/messages/batches/" + url.PathEscape(batchID)
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint.String(), nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	httpReq.Header.Set("x-api-key", apiKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")

	resp, err := client.Do(httpReq)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, maxBatchResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, 502, fmt.Sprintf("anthropic batches poll HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp))))
		return
	}
	var job AIBatchJob
	if err := json.Unmarshal(rawResp, &job); err != nil || !reSafeBatchID.MatchString(job.ID) {
		writeErr(w, 502, "invalid batch status response")
		return
	}
	if hasStored {
		if job.Source == "" {
			job.Source = storedJob.Source
		}
		if job.Model == "" {
			job.Model = storedJob.Model
		}
		if job.ProfileID == nil {
			job.ProfileID = storedJob.ProfileID
		}
		if job.RequestsCount == 0 {
			job.RequestsCount = storedJob.RequestsCount
		}
	}
	targetBase := strings.TrimRight(endpoint.Scheme+"://"+endpoint.Host, "/")
	job.BaseURL = targetBase
	s.saveAIBatchJob(&job)

	var results []json.RawMessage
	includeResults := r.URL.Query().Get("include_results") == "1" || strings.EqualFold(r.URL.Query().Get("include_results"), "true")
	if includeResults && strings.TrimSpace(job.ResultsURL) != "" {
		if err := validateAIStudioBaseURL(job.ResultsURL); err != nil || !sameOriginURL(targetBase, job.ResultsURL) {
			writeErr(w, 400, errAIStudioResultsCrossHost)
			return
		}
		resParsed, perr := url.Parse(job.ResultsURL)
		if perr != nil {
			writeErr(w, 400, errAIStudioResultsCrossHost)
			return
		}
		resEndpoint := *baseParsed
		resEndpoint.Path = resParsed.Path
		resEndpoint.RawQuery = resParsed.RawQuery
		resEndpoint.Fragment = ""
		resReq, reqErr := http.NewRequestWithContext(r.Context(), http.MethodGet, resEndpoint.String(), nil)
		if reqErr == nil {
			resReq.Header.Set("x-api-key", apiKey)
			resReq.Header.Set("anthropic-version", "2023-06-01")
			if resResp, doErr := client.Do(resReq); doErr == nil {
				defer resResp.Body.Close()
				if resResp.StatusCode >= 200 && resResp.StatusCode < 300 {
					sc := bufio.NewScanner(io.LimitReader(resResp.Body, maxBatchResultsBytes))
					sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
					for sc.Scan() && len(results) < 50 {
						line := bytes.TrimSpace(sc.Bytes())
						if len(line) > 0 && json.Valid(line) {
							cp := append([]byte(nil), line...)
							results = append(results, cp)
						}
					}
				}
			}
		}
	}

	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"job":     job,
		"results": results,
	})
}

func safeRequestBaseURL(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, "/\\@?#'\"\r\n ") {
		return "http://127.0.0.1:8787"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + host
}

func (s *Server) agentSDKBundle(w http.ResponseWriter, r *http.Request) {
	recommendedModel := "claude-opus-4-8"
	if s.m != nil && s.m.pg != nil {
		if rawPID := strings.TrimSpace(r.URL.Query().Get("profile_id")); rawPID != "" {
			if pid, err := strconv.ParseInt(rawPID, 10, 64); err == nil && pid > 0 {
				if p, perr := s.m.pg.ProfileByID(pid); perr == nil && p != nil && strings.TrimSpace(p.Model) != "" {
					recommendedModel = p.Model
				}
			}
		}
	}
	baseURL := safeRequestBaseURL(r)

	pythonSnippet := fmt.Sprintf(`"""Liminwall x Claude Agent SDK / Anthropic Python bridge.
Requires: pip install anthropic httpx
Set env: LIMINWALL_TOKEN, ANTHROPIC_API_KEY
"""
import os
import httpx
from anthropic import Anthropic

LIMINWALL_BASE_URL = os.environ.get("LIMINWALL_BASE_URL", %q).rstrip("/")
LIMINWALL_TOKEN = os.environ["LIMINWALL_TOKEN"]

client = Anthropic()  # uses ANTHROPIC_API_KEY
liminwall = httpx.Client(
    base_url=LIMINWALL_BASE_URL,
    headers={"Authorization": f"Bearer {LIMINWALL_TOKEN}"},
    timeout=30.0,
)

health = liminwall.get("/api/health").json()
batch = liminwall.post("/api/llm/batches", json={"source": "findings", "limit": 10, "dry_run": True}).json()
msg = client.messages.create(
    model=%q,
    max_tokens=1024,
    messages=[{"role": "user", "content": f"Summarize status: {health.get('status')}, requests={batch.get('requests_count')}"}],
)
print(msg.content[0].text)
`, baseURL, recommendedModel)

	tsSnippet := fmt.Sprintf(`// Liminwall x Anthropic TypeScript SDK bridge
// npm install @anthropic-ai/sdk
import Anthropic from "@anthropic-ai/sdk";

const baseUrl = (process.env.LIMINWALL_BASE_URL ?? %q).replace(/\/+$/, "");
const token = process.env.LIMINWALL_TOKEN ?? "";
const anthropic = new Anthropic(); // uses ANTHROPIC_API_KEY

async function run() {
  const poolRes = await fetch(`+"`${baseUrl}/api/llm/pool`"+`, {
    headers: { Authorization: `+"`Bearer ${token}`"+` },
  });
  const pool = await poolRes.json();
  const message = await anthropic.messages.create({
    model: %q,
    max_tokens: 1024,
    messages: [{ role: "user", content: "Inspect LLM pool state: " + JSON.stringify(pool) }],
  });
  console.log(message.content);
}
run();
`, baseURL, recommendedModel)

	mcpConfig := map[string]any{
		"mcpServers": map[string]any{
			"liminwall": map[string]any{
				"command": "npx",
				"args":    []string{"-y", "@modelcontextprotocol/server-everything"},
				"env": map[string]string{
					"LIMINWALL_BASE_URL": baseURL,
					"LIMINWALL_TOKEN":    "${LIMINWALL_TOKEN}",
				},
			},
		},
	}

	tools := []map[string]any{
		{
			"name":              "liminwall_llm_playground",
			"method":            "POST",
			"path":              "/api/llm/playground",
			"defense_only_safe": true,
			"description":       "Single-turn tool-free LLM completion against an encrypted saved profile.",
		},
		{
			"name":              "liminwall_llm_batches_create",
			"method":            "POST",
			"path":              "/api/llm/batches",
			"defense_only_safe": true,
			"description":       "Build Message Batches JSONL from Findings/Logs/Custom inputs (supports dry_run).",
		},
		{
			"name":              "liminwall_llm_batches_poll",
			"method":            "GET",
			"path":              "/api/llm/batches/{id}/poll",
			"defense_only_safe": true,
			"description":       "Poll Anthropic Message Batches status and optionally inspect same-origin JSONL results.",
		},
		{
			"name":              "liminwall_defensive_cases",
			"method":            "GET",
			"path":              "/api/defensive/cases",
			"defense_only_safe": true,
			"description":       "List defensive investigation cases and AegisLoop run summaries.",
		},
		{
			"name":              "liminwall_ice_status",
			"method":            "GET",
			"path":              "/api/ice/status",
			"defense_only_safe": true,
			"description":       "Read Liminwall ICE telemetry, decoy counts, and lockdown state.",
		},
	}

	writeJSON(w, 200, map[string]any{
		"base_url":           baseURL,
		"recommended_model":  recommendedModel,
		"auth_env":           []string{"LIMINWALL_TOKEN", "ANTHROPIC_API_KEY"},
		"python_snippet":     pythonSnippet,
		"typescript_snippet": tsSnippet,
		"mcp_config":         mcpConfig,
		"tools":              tools,
	})
}
