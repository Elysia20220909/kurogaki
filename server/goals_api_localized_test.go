package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// goals_api.go の目標管理 API エラー応答を日本語のまま保つ回帰防御テストである。
// 日本語の判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）、応答本文の
// 取り出しは task_categories テストの decodeErrorField を再利用する（同じ package server）。

// TestGoalErrorConstantsLocalized は、応答定数 7 種がすべて日本語であることを断言する。目標の
// 照会・保存（目标不存在・読み取り失敗）は Store・DB を通らないと届かないので、DB のないこのホストでは
// 最後まで進めず、その文言は定数そのものを断言する（intent_intervention の先例）。入力検証と
// 削除の障壁の経路は、下の HTTP テストが応答本文まで確認する。
func TestGoalErrorConstantsLocalized(t *testing.T) {
	cases := map[string]string{
		"task_deleting_add":    errGoalTaskDeletingAdd,
		"task_deleting_edit":   errGoalTaskDeletingEdit,
		"task_deleting_delete": errGoalTaskDeletingDelete,
		"text_empty":           errGoalTextEmpty,
		"not_found":            errGoalNotFound,
		"read_after_add":       errGoalReadAfterAdd,
		"read_after_edit":      errGoalReadAfterEdit,
	}
	for label, msg := range cases {
		assertJapaneseError(t, label, msg)
	}
}

// TestGoalHandlersResponsesLocalized は、DB に触れずに終わるハンドラー経路を実際の
// HTTP 応答本文まで検査し、定数が応答に実際に載るつながりを確認する。三つのハンドラーはすべて
// s.m.Task（マップ照会）→ s.engine.beginTaskOperation（sync.Map ベースの削除障壁）→ リクエスト本文
// 検証の順なので、tasks マップにタスク一つと空の Engine があれば Store・DB なしで動く。
func TestGoalHandlersResponsesLocalized(t *testing.T) {
	// deleting の障壁が立ったサーバー: beginTaskOperation が false を返し 409 を出す。
	deletingServer := func() *Server {
		s := &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
		s.engine.deleting.Store("t1", true)
		return s
	}
	// 障壁のないサーバー: beginTaskOperation が true を返し、入力検証まで進む。
	liveServer := func() *Server {
		return &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
	}

	newReq := func(body, gid string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/t1/goals", strings.NewReader(body))
		req.SetPathValue("id", "t1")
		if gid != "" {
			req.SetPathValue("gid", gid)
		}
		return req
	}

	cases := []struct {
		name    string
		handler func(*Server) http.HandlerFunc
		server  func() *Server
		body    string
		gid     string
		code    int
		want    string
	}{
		{
			name:    "add/task-deleting",
			handler: func(s *Server) http.HandlerFunc { return s.addGoal },
			server:  deletingServer,
			body:    `{"text":"SQL インジェクションの立証"}`,
			code:    http.StatusConflict,
			want:    errGoalTaskDeletingAdd,
		},
		{
			name:    "add/text-empty",
			handler: func(s *Server) http.HandlerFunc { return s.addGoal },
			server:  liveServer,
			body:    `{"text":"   "}`,
			code:    http.StatusBadRequest,
			want:    errGoalTextEmpty,
		},
		{
			name:    "edit/task-deleting",
			handler: func(s *Server) http.HandlerFunc { return s.editGoal },
			server:  deletingServer,
			body:    `{"text":"修正した目標"}`,
			gid:     "5",
			code:    http.StatusConflict,
			want:    errGoalTaskDeletingEdit,
		},
		{
			name:    "edit/text-empty",
			handler: func(s *Server) http.HandlerFunc { return s.editGoal },
			server:  liveServer,
			body:    `{"text":"  "}`,
			gid:     "5",
			code:    http.StatusBadRequest,
			want:    errGoalTextEmpty,
		},
		{
			name:    "delete/task-deleting",
			handler: func(s *Server) http.HandlerFunc { return s.deleteGoal },
			server:  deletingServer,
			body:    ``,
			gid:     "5",
			code:    http.StatusConflict,
			want:    errGoalTaskDeletingDelete,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.server()
			rec := httptest.NewRecorder()
			c.handler(s)(rec, newReq(c.body, c.gid))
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
