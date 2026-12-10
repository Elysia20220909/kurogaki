package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// server.go のユーザー向け応答を日本語のまま維持する回帰防御テストである（F3b-server.go +
// F34）。日本語判定は F3a の assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を、応答本文の
// 抽出は task_categories テストの decodeErrorField を再利用する（同じ package server）。
// 範囲は ① F3b: writeErr 24 箇所 + validateTaskProfileIDs が writeErr で出す
// fmt.Errorf 2 箇所、② F34: writeErr を通らないユーザー露出 5 箇所（chatUnavailableReason
// の return 3 種 + testLLM・ウェブ検索プローブの writeJSON error 2 種）、③ F34(d): ルールモード
// チャット fallbackChat の応答 3 種（確認 2 種 + 現状要約）と日本語トリガー別名（意図/ヒント）の認識
// である。エージェントに渡すプロンプト・ツール説明・seed 意図の要約・既定タイトル（未命名任务）・ログは
// 原文保持なので、このテストの対象ではない。

// TestServerErrorConstantsLocalized は、応答定数がすべて日本語であることを断言する。書式文字列の
// 定数（%d を含む）は実際に整形した結果でも一緒に検査し、置換値が入っても日本語が壊れない
// ことを確認する。
func TestServerErrorConstantsLocalized(t *testing.T) {
	plain := map[string]string{
		"intent_control":        errTaskDeletingIntentControl,
		"intent_rerun":          errTaskDeletingIntentRerun,
		"intent_not_rerunnable": errIntentNotRerunnable,
		"source_invalid":        errCreateTaskSourceInvalid,
		"intercept_rules":       errCreateTaskInterceptRules,
		"allow_rule_required":   errCreateTaskAllowRuleNeeded,
		"category_invalid":      errCreateTaskCategoryInvalid,
		"company_invalid":       errCreateTaskCompanyInvalid,
		"llm_profile_invalid":   errLLMProfileInvalid,
		"asset_store_disabled":  errAssetStoreDisabled,
		"asset_id_required":     errAssetIDRequired,
		"python_not_detected":   errPythonNotDetected,
		"notify_base_url":       errNotifyBaseURLScheme,
		"notify_digest":         errNotifyDigestRange,
		"new_session":           errTaskDeletingNewSession,
		"new_message":           errTaskDeletingNewMessage,
		"main_agent_busy":       errMainAgentBusy,
		// F34: writeErr を通らないユーザー向け応答
		"chat_no_profile":       errChatNoLLMProfile,
		"chat_no_active":        errChatNoActiveLLMProfile,
		"chat_not_ready":        errChatLLMNotReady,
		"llm_test_no_api_key":   errLLMTestNoAPIKey,
		"web_search_no_results": errWebSearchProbeNoResults,
		// F34(d): ルールモードチャット fallbackChat の 2 つの確認応答（後ろに入力テキストを連結する）
		"fallback_intent": fallbackIntentInjected,
		"fallback_hint":   fallbackHintRecorded,
	}
	for label, msg := range plain {
		assertJapaneseError(t, label, msg)
	}

	formatted := map[string]string{
		"source_limit":     fmt.Sprintf(errCreateTaskSourceLimit, 8),
		"source_not_found": fmt.Sprintf(errCreateTaskSourceNotFound, 999),
		"company_limit":    fmt.Sprintf(errCreateTaskCompanyLimit, 32),
		"llm_profile_404":  fmt.Sprintf(errLLMProfileNotFound, 7),
		// F34(d): ルールモードの現状要約（資産・待機中の意図・確認済み脆弱性の件数を置換）
		"fallback_status": fmt.Sprintf(fallbackChatStatus, 3, 2, 1),
	}
	for label, msg := range formatted {
		assertJapaneseError(t, label, msg)
	}
}

// TestServerHandlersResponsesLocalized は、DB に触れずに終わるハンドラー経路を実際の
// HTTP 応答本文まで検査し、定数が応答に実際に載る接続を確認する（定数を中国語に
// 戻すとこのテストが壊れる = 敵対的な非空虚性）。DB・エンジン・資産ストアが必要な経路
// （分類/企業の無効・LLM 設定の不存在・Python 未検出・通知設定・メインエージェント占有）は上の
// 定数断言でピン留めする。
func TestServerHandlersResponsesLocalized(t *testing.T) {
	// 削除の壁が立ったサーバー: beginTaskOperation / IsDeleting が「削除中」と判定する。
	deletingServer := func() *Server {
		s := &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
		s.engine.deleting.Store("t1", true)
		return s
	}
	// 壁のないサーバー: 入力検証まで進む。
	liveServer := func() *Server {
		return &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
	}

	cases := []struct {
		name    string
		req     func() *http.Request
		handler func(*Server) http.HandlerFunc
		server  func() *Server
		code    int
		want    string
	}{
		{
			name: "controlIntent/task-deleting",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api/tasks/t1/intents/5/control", strings.NewReader(`{"action":"pause"}`))
				r.SetPathValue("id", "t1")
				r.SetPathValue("iid", "5")
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.controlIntent },
			server:  deletingServer,
			code:    http.StatusConflict,
			want:    errTaskDeletingIntentControl,
		},
		{
			name: "rerunIntent/task-deleting",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api/tasks/t1/intents/5/rerun", nil)
				r.SetPathValue("id", "t1")
				r.SetPathValue("iid", "5")
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.rerunIntent },
			server:  deletingServer,
			code:    http.StatusConflict,
			want:    errTaskDeletingIntentRerun,
		},
		{
			name: "rerunBlocked/task-deleting",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api/tasks/t1/intents/rerun-blocked", nil)
				r.SetPathValue("id", "t1")
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.rerunBlocked },
			server:  deletingServer,
			code:    http.StatusConflict,
			want:    errTaskDeletingIntentRerun,
		},
		{
			name: "createTask/source-limit",
			req: func() *http.Request {
				// MaxTaskSourceCount=8 → 9 件は上限超過（ループの前に返る）。
				r := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(
					`{"goal":"目標","source_task_ids":["1","2","3","4","5","6","7","8","9"]}`))
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    fmt.Sprintf(errCreateTaskSourceLimit, 8),
		},
		{
			name: "createTask/source-invalid",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(
					`{"goal":"目標","source_task_ids":["abc"]}`))
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    errCreateTaskSourceInvalid,
		},
		{
			name: "createTask/source-not-found",
			req: func() *http.Request {
				// 999 は tasks マップにない → 見つからない（DB 未アクセス、マップ参照）。
				r := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(
					`{"goal":"目標","source_task_ids":["999"]}`))
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    fmt.Sprintf(errCreateTaskSourceNotFound, 999),
		},
		{
			name: "createTask/company-limit",
			req: func() *http.Request {
				// MaxTaskCompanyCount=32 → 33 件は NormalizeTaskCompanyIDs（純関数）でエラー。
				ids := make([]string, 33)
				for i := range ids {
					ids[i] = fmt.Sprintf("%d", i+1)
				}
				body := `{"goal":"目標","company_ids":[` + strings.Join(ids, ",") + `]}`
				return httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    fmt.Sprintf(errCreateTaskCompanyLimit, 32),
		},
		{
			name: "createTask/allow-rule-required",
			req: func() *http.Request {
				// 有効な許可ルールがない → タスクを作る前に断る。無効な許可ルールとブロックだけでは足りない。
				return httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(
					`{"goal":"目標","intercept_rules":[{"action":"allow","kind":"exact_domain","pattern":"a.example","enabled":false},{"action":"block","kind":"exact_domain","pattern":"b.example","enabled":true}]}`))
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    errCreateTaskAllowRuleNeeded,
		},
		{
			name: "createTask/llm-profile-invalid",
			req: func() *http.Request {
				// llm_profile_ids:[0] → validateTaskProfileIDs が loadProfileConfig（DB）の前に返る。
				r := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(
					`{"goal":"目標","llm_profile_ids":[0]}`))
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.createTask },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    errLLMProfileInvalid,
		},
		{
			name: "taskCoverageGraph/asset-store-disabled",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/tasks/t1/coverage-graph", nil)
				r.SetPathValue("id", "t1")
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.taskCoverageGraph },
			server:  liveServer, // Manager.assets==nil → Assets()==nil → 503
			code:    http.StatusServiceUnavailable,
			want:    errAssetStoreDisabled,
		},
		{
			name: "taskAssetRefs/asset-id-required",
			req: func() *http.Request {
				// asset_id クエリなし → ParseInt("")=0 → <=0 → 400（Assets() 呼び出しの前）。
				r := httptest.NewRequest(http.MethodGet, "/api/tasks/t1/asset-refs", nil)
				r.SetPathValue("id", "t1")
				return r
			},
			handler: func(s *Server) http.HandlerFunc { return s.taskAssetRefs },
			server:  liveServer,
			code:    http.StatusBadRequest,
			want:    errAssetIDRequired,
		},
		{
			// F34(b): profile_id を空にし（=DB 未参照）、api_key も空にすると TestConnection
			// の前に writeJSON{ok:false,error} で返る（status 200）。liveServer は
			// llmCfg.APIKey も "" なので、グローバルなフォールバックキーもない。
			name: "testLLM/no-api-key",
			req: func() *http.Request {
				return httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(`{}`))
			},
			handler: func(s *Server) http.HandlerFunc { return s.testLLM },
			server:  liveServer,
			code:    http.StatusOK,
			want:    errLLMTestNoAPIKey,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.server()
			rec := httptest.NewRecorder()
			c.handler(s)(rec, c.req())
			if rec.Code != c.code {
				t.Fatalf("ステータスコード = %d, 期待 = %d (本文 %q)", rec.Code, c.code, rec.Body.String())
			}
			got := decodeErrorField(t, rec.Body.Bytes())
			if got != c.want {
				t.Fatalf("応答文言 = %q, 期待 = %q", got, c.want)
			}
			assertJapaneseError(t, c.name, got)
		})
	}
}

// TestChatUnavailableReasonLocalized は、F34(a) の chatUnavailableReason() がユーザーに
// 実際に返す理由が日本語の定数につながっていることを確認する。pg が nil なら（テストに
// DB がない）「準備ができていない」経路へすぐ落ちるので、その return が errChatLLMNotReady であることを
// 断言する（定数を中国語に戻すと壊れる = 敵対的な非空虚性）。残りの 2 つの理由（設定なし・有効な
// 設定なし）は pg（DB）が必要な分岐なので、上の定数断言でピン留めする。
func TestChatUnavailableReasonLocalized(t *testing.T) {
	s := &Server{m: &Manager{}} // m.pg == nil → 3 番目の return 経路
	got := s.chatUnavailableReason()
	if got != errChatLLMNotReady {
		t.Fatalf("chatUnavailableReason() = %q, 期待 = %q", got, errChatLLMNotReady)
	}
	assertJapaneseError(t, "chat_not_ready", got)
}

// TestFallbackCommandParsing は、ルールモードチャットのトリガーキーワード解析（fallbackCommand）が日本語の
// 接頭辞（意図/ヒント）を認識しつつ、中国語・英語のトリガーも受け、キーワードだけを剥いだ引数を返すことを
// 確認する。Store・DB に触れない純粋な入力パースなので DB なしで動く。
// 日本語の接頭辞を消すと intent-no-space / japanese-* が、中国語・英語を消すとそのケースが壊れる。
func TestFallbackCommandParsing(t *testing.T) {
	cases := []struct {
		name, in, cmd, text string
	}{
		{"intent-no-space", "意図SQLi", "intent", "SQLi"},
		{"hint-no-space", "ヒント見る", "hint", "見る"},
		{"japanese-intent", "意図 SQLi の注入点を先に確認", "intent", "SQLi の注入点を先に確認"},
		{"japanese-hint", "ヒント ログインフォームから見る", "hint", "ログインフォームから見る"},
		{"chinese-intent", "意图 扫描端口", "intent", "扫描端口"}, // 下位互換を保持
		{"chinese-hint", "提示 看登录", "hint", "看登录"},       // 下位互換を保持
		{"english-intent", "intent scan ports", "intent", "scan ports"},
		{"english-hint", "hint try admin:admin", "hint", "try admin:admin"},
		{"status-ja", "いまの状況を教えて", "", "いまの状況を教えて"},
		{"status-empty", "   ", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd, text := fallbackCommand(c.in)
			if cmd != c.cmd || text != c.text {
				t.Fatalf("fallbackCommand(%q) = (%q, %q), 期待 = (%q, %q)", c.in, cmd, text, c.cmd, c.text)
			}
		})
	}
}
