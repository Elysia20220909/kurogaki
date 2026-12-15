package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// 本文を JSON として直接読んでいた、認証済みの入口の上限（Issue #194）。上限の値は
// request_body_limit_test.go の wantJSONBodyLimit（#185 と同じ 8 MiB）に揃える。

// oversizedJSON は、wantJSONBodyLimit を 1 バイト超える、正しい JSON の本文を作る。fields は
// 先頭に置くメンバー（`"provider":"x",` のように末尾のカンマまで）で、詰め物は "pad" の値に入れる。
// 上限が外れたときも、入口が詰め物の値を使って先へ進まないように、詰め物は使われない名前に入れる。
func oversizedJSON(t *testing.T, fields string) string {
	t.Helper()
	size := wantJSONBodyLimit + 1
	frame := `{` + fields + `"pad":""}`
	body := `{` + fields + `"pad":"` + strings.Repeat("a", size-len(frame)) + `"}`
	if len(body) != size {
		t.Fatalf("body is %d bytes, want %d", len(body), size)
	}
	return body
}

// serveOnce は、入口を 1 回呼ぶ。上限が外れて入口が先へ進み、テスト用の空のサーバーで
// panic しても、テスト全体を止めずに、その入口の失敗として報告する。
func serveOnce(t *testing.T, label string, handler http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("%s: handler went on past the body and panicked: %v", label, p)
			}
		}()
		handler(w, r)
	}()
	return w
}

// taskServer は、タスク t1 を 1 つだけ持つ、データベースのないサーバーである。タスクを引いてから
// 本文を読む入口は、これで本文を読むところまで進む（goals_api_localized_test.go と同じ作り）。
func taskServer(t *testing.T) *Server {
	t.Helper()
	return &Server{m: &Manager{tasks: map[string]*Task{"t1": {ID: "t1"}}}, engine: &Engine{}}
}

// 規則: 本文を直接読んでいた認証済みの入口は、どれも既定の上限を超える本文を 413 で断る。
// 入口ごとに 1 件で、どれか 1 つの上限を外せば、その件が落ちる。
func TestDirectJSONEntrypointsRejectOversizedBody(t *testing.T) {
	noDB := func(t *testing.T) *Server { return newServerWithoutDatabase(t) }
	bare := func(*testing.T) *Server { return &Server{} }
	withAssets := func(t *testing.T) *Server {
		s := newServerWithoutDatabase(t)
		s.m.tasks = map[string]*Task{"t1": {ID: "t1"}}
		s.m.assets = s.m.pg.Assets()
		return s
	}
	withTraffic := func(*testing.T) *Server { return &Server{m: &Manager{traffic: &traffic.Traffic{}}} }

	cases := []struct {
		name    string
		server  func(*testing.T) *Server
		handler func(*Server) http.HandlerFunc
		method  string
		target  string
		path    map[string]string
		fields  string
	}{
		{"setActive", bare, func(s *Server) http.HandlerFunc { return s.setActive }, http.MethodPost, "/api/active", nil, ""},
		{"control", taskServer, func(s *Server) http.HandlerFunc { return s.control }, http.MethodPost, "/api/tasks/t1/control", map[string]string{"id": "t1"}, ""},
		{"controlIntent", taskServer, func(s *Server) http.HandlerFunc { return s.controlIntent }, http.MethodPost, "/api/tasks/t1/intents/1/control", map[string]string{"id": "t1", "iid": "1"}, ""},
		{"setLLM", bare, func(s *Server) http.HandlerFunc { return s.setLLM }, http.MethodPut, "/api/llm", nil, ""},
		// 上限が外れても外へつながないように、宛先はつながらないループバックにしておく。
		{"testLLM", bare, func(s *Server) http.HandlerFunc { return s.testLLM }, http.MethodPost, "/api/llm/test", nil, `"provider":"openai","base_url":"http://127.0.0.1:9",`},
		{"createTask", bare, func(s *Server) http.HandlerFunc { return s.createTask }, http.MethodPost, "/api/tasks", nil, ""},
		{"updateTaskLLMProfiles", taskServer, func(s *Server) http.HandlerFunc { return s.updateTaskLLMProfiles }, http.MethodPut, "/api/tasks/t1/llm-profiles", map[string]string{"id": "t1"}, ""},
		{"taskScopeAdd", withAssets, func(s *Server) http.HandlerFunc { return s.taskScopeAdd }, http.MethodPost, "/api/tasks/t1/scope", map[string]string{"id": "t1"}, ""},
		{"patchFinding", bare, func(s *Server) http.HandlerFunc { return s.patchFinding }, http.MethodPatch, "/api/exploration/findings/1", map[string]string{"id": "1"}, ""},
		{"deleteTrafficHosts", withTraffic, func(s *Server) http.HandlerFunc { return s.deleteTrafficHosts }, http.MethodDelete, "/api/traffic/hosts", nil, ""},
		{"putSettings", bare, func(s *Server) http.HandlerFunc { return s.putSettings }, http.MethodPut, "/api/settings", nil, ""},
		// 上限が外れても外へつながないように、検索の宛先は存在しない名前にしておく。
		{"testWebSearch", bare, func(s *Server) http.HandlerFunc { return s.testWebSearch }, http.MethodPost, "/api/settings/web-search/test", nil, `"web_search_backend":"none",`},
		{"chat", taskServer, func(s *Server) http.HandlerFunc { return s.chat }, http.MethodPost, "/api/chat?task=t1", nil, ""},
		{"addGoal", taskServer, func(s *Server) http.HandlerFunc { return s.addGoal }, http.MethodPost, "/api/tasks/t1/goals", map[string]string{"id": "t1"}, ""},
		{"editGoal", taskServer, func(s *Server) http.HandlerFunc { return s.editGoal }, http.MethodPatch, "/api/tasks/t1/goals/1", map[string]string{"id": "t1", "gid": "1"}, ""},
		{"addConstraint", taskServer, func(s *Server) http.HandlerFunc { return s.addConstraint }, http.MethodPost, "/api/tasks/t1/constraints", map[string]string{"id": "t1"}, ""},
		{"editConstraint", taskServer, func(s *Server) http.HandlerFunc { return s.editConstraint }, http.MethodPatch, "/api/tasks/t1/constraints/1", map[string]string{"id": "t1", "cid": "1"}, ""},
		{"pgTestCustomTool", noDB, func(s *Server) http.HandlerFunc { return s.pgTestCustomTool }, http.MethodPost, "/api/tools/custom/test", nil, ""},
		{"notifyCreateChannel", noDB, func(s *Server) http.HandlerFunc { return s.notifyCreateChannel }, http.MethodPost, "/api/notify/channels", nil, ""},
		{"deleteCompany", noDB, func(s *Server) http.HandlerFunc { return s.deleteCompany }, http.MethodDelete, "/api/companies/1", map[string]string{"id": "1"}, ""},
		{"deleteAssets", noDB, func(s *Server) http.HandlerFunc { return s.deleteAssets }, http.MethodDelete, "/api/assets", nil, ""},
		{"insertAssets", noDB, func(s *Server) http.HandlerFunc { return s.insertAssets }, http.MethodPost, "/api/assets", nil, ""},
		{"syncSSDatasource", noDB, func(s *Server) http.HandlerFunc { return s.syncSSDatasource }, http.MethodPost, "/api/sync/scopesentry/datasource", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.server(t)
			r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(oversizedJSON(t, tc.fields)))
			for name, value := range tc.path {
				r.SetPathValue(name, value)
			}
			w := serveOnce(t, tc.name, tc.handler(s), r)
			if t.Failed() {
				return
			}
			assertTooLarge(t, tc.name, w)
		})
	}
}

// 規則: 本文を省略できる ScopeSentry のデータソース設定は、上限を付けても、空の本文と形式の
// 正しくない本文をこれまでどおり無視して先へ進む（400 や 413 にしたら落ちる）。
func TestSyncScopeSentryDatasourceKeepsIgnoringOtherBodies(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "malformed": "{"} {
		s := newServerWithoutDatabase(t)
		r := httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/datasource", strings.NewReader(body))
		w := serveOnce(t, name, s.syncSSDatasource, r)
		// 本文の次に読むデータベースで止まる。
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s body: status = %d, want 500 from the missing database", name, w.Code)
		}
	}
}

// 規則: 会社の削除は、正しい値のあとに続く部分で上限を超えた本文も 413 で断る（Issue #213）。
// 最初の値 `{}` は上限の内で読み終わり、後ろの余分な値を確かめる 2 回目の読み取りで上限に
// 当たる。TestDirectJSONEntrypointsRejectOversizedBody の本文は 1 回目の読み取りで上限に
// 当たるので、こちらの分岐には届かない。
func TestDeleteCompanyRejectsOversizedTrailingBody(t *testing.T) {
	s := newServerWithoutDatabase(t)
	body := `{}` + strings.Repeat(" ", wantJSONBodyLimit)
	r := httptest.NewRequest(http.MethodDelete, "/api/companies/1", strings.NewReader(body))
	r.SetPathValue("id", "1")
	w := serveOnce(t, "deleteCompany", s.deleteCompany, r)
	if t.Failed() {
		return
	}
	assertTooLarge(t, "deleteCompany", w)
}

// 規則: 検索の接続テストは、空の本文を受け付け、保存済みの設定で試す（Issue #213）。
// 形式の正しくない本文は、これまでどおり 400 で断る。保存済みの検索先は、キーがないと
// 通信の前に失敗する tavily にしておくので、外へはつながない。
func TestTestWebSearchFallsBackToSavedConfigOnEmptyBody(t *testing.T) {
	send := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		s := &Server{m: &Manager{webSearchBackend: "tavily"}}
		r := httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(body))
		return serveOnce(t, "testWebSearch", s.testWebSearch, r)
	}

	w := send("")
	if t.Failed() {
		return
	}
	var got struct {
		OK      bool   `json:"ok"`
		Backend string `json:"backend"`
	}
	if w.Code != http.StatusOK {
		t.Fatalf("empty body: status = %d (%s), want 200", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("empty body: response is not JSON: %v", err)
	}
	if got.OK || got.Backend != "tavily" {
		t.Errorf("empty body: ok = %v, backend = %q, want the saved backend tavily failing without a key", got.OK, got.Backend)
	}

	if w := send("{"); w.Code != http.StatusBadRequest {
		t.Errorf("malformed body: status = %d, want 400", w.Code)
	}
}

// 規則: 本文より前にデータベースを読む入口も、既定の上限を超える本文を 413 で断る。
// 試し描画は、これまでどおり空の本文を受け付ける。本物のデータベースが要る（LIMINWALL_PG_DSN）。
func TestDatabaseFirstJSONEntrypointsRejectOversizedBody(t *testing.T) {
	dsn := os.Getenv("LIMINWALL_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	s := &Server{m: &Manager{pg: pg}}

	var channelID int64
	if err := pg.QueryRow(`INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES('t-body-limit','dingtalk',false,'{}','realtime','{}',0) RETURNING id`).Scan(&channelID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID) })

	send := func(handler http.HandlerFunc, method, target string, path map[string]string, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		for name, value := range path {
			r.SetPathValue(name, value)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	planner := map[string]string{"key": "planner"}

	assertTooLarge(t, "pgPreviewPrompt", send(s.pgPreviewPrompt, http.MethodPost, "/api/agents/planner/prompt/preview", planner, oversizedJSON(t, "")))
	assertTooLarge(t, "pgSaveAgentConfig", send(s.pgSaveAgentConfig, http.MethodPut, "/api/agents/planner/config", planner, oversizedJSON(t, "")))
	id := strconv.FormatInt(channelID, 10)
	assertTooLarge(t, "notifyUpdateChannel", send(s.notifyUpdateChannel, http.MethodPatch, "/api/notify/channels/"+id, map[string]string{"id": id}, oversizedJSON(t, "")))

	if w := send(s.pgPreviewPrompt, http.MethodPost, "/api/agents/planner/prompt/preview", planner, ""); w.Code != http.StatusOK {
		t.Fatalf("preview with an empty body: status = %d, want 200", w.Code)
	}
}

// 規則: server の入口は、*http.Request の本文を、上限を付けずに json.NewDecoder へ渡さない。
// また、decode の失敗を `_ =` や、戻り値を受けない呼び出しで捨てない（上限を超えた本文が、
// 空の本文として通ってしまう）。
// 上限は decode を使うか、同じ関数の先に `r.Body = http.MaxBytesReader(...)` を置いて付ける。
// 入口を新しく足したときの抜けも、ここで落ちる（見つけられない書き方は
// TestUncappedBodyReadsFindsEachForm の注記にある）。
func TestRequestBodiesAreNotDecodedWithoutLimit(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			for _, pos := range uncappedBodyReads(fn) {
				t.Errorf("%s: request body is read without a size limit", fset.Position(pos))
			}
		}
	}
}

// 規則: uncappedBodyReads は、上限なしに本文を JSON として読む書き方と、decode の失敗を捨てる
// 書き方を見つけ、上限を付けた読み方は見つけない（Issue #213）。検査のどれか 1 つを外せば、
// その件が落ちる。
//
// 次の書き方は、この検査では見つけられない（変更履歴にもそう書く）。本文を別の変数に移して
// から json.NewDecoder へ渡す読み方（b := r.Body）と、io.ReadAll(r.Body) で読んでから
// json.Unmarshal する読み方である。
func TestUncappedBodyReadsFindsEachForm(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		found int
	}{
		{"decoder on the body", `json.NewDecoder(r.Body).Decode(&v)`, 1},
		{"decoder discarded", `_ = json.NewDecoder(r.Body)`, 1},
		{"decode error discarded", `_ = decode(r, &v)`, 1},
		{"decode result ignored", `decode(r, &v)`, 1},
		{"decoder made before the cap", "d := json.NewDecoder(r.Body)\nr.Body = http.MaxBytesReader(w, r.Body, 1)\n_ = d", 1},
		{"decoder in a closure", `func() { _ = json.NewDecoder(r.Body).Decode(&v) }()`, 1},
		{"decoder after the cap", "r.Body = http.MaxBytesReader(w, r.Body, 1)\n_ = json.NewDecoder(r.Body).Decode(&v)", 0},
		{"decode error checked", `if err := decode(r, &v); err != nil { return }`, 0},
		{"decode error kept", "err := decode(r, &v)\n_ = err", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "package p\nfunc handler(w http.ResponseWriter, r *http.Request) {\nvar v any\n" + tc.body + "\n}\n"
			file, err := parser.ParseFile(token.NewFileSet(), "handler.go", src, 0)
			if err != nil {
				t.Fatal(err)
			}
			fn := file.Decls[0].(*ast.FuncDecl)
			if got := len(uncappedBodyReads(fn)); got != tc.found {
				t.Errorf("found %d reads without a limit, want %d", got, tc.found)
			}
		})
	}
	// 本文を読む引数の名前は r に限らない。
	src := "package p\nfunc handler(w http.ResponseWriter, req *http.Request) {\nvar v any\n_ = json.NewDecoder(req.Body).Decode(&v)\n}\n"
	file, err := parser.ParseFile(token.NewFileSet(), "handler.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(uncappedBodyReads(file.Decls[0].(*ast.FuncDecl))); got != 1 {
		t.Errorf("request named req: found %d reads without a limit, want 1", got)
	}
}

// uncappedBodyReads は、fn の中で、上限なしに本文を json.NewDecoder へ渡す箇所と、decode の
// 失敗を捨てる箇所（`_ = decode(...)` と、戻り値を受けない `decode(...)`）を返す。上限の付け替え（r.Body = http.MaxBytesReader(...)）より後の読み取りは数えない。
func uncappedBodyReads(fn *ast.FuncDecl) []token.Pos {
	requests := map[string]bool{}
	for _, field := range fn.Type.Params.List {
		if isHTTPRequestPointer(field.Type) {
			for _, name := range field.Names {
				requests[name.Name] = true
			}
		}
	}
	bodyOf := func(expr ast.Expr) (string, bool) {
		sel, ok := expr.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Body" {
			return "", false
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || !requests[ident.Name] {
			return "", false
		}
		return ident.Name, true
	}

	capped := map[string]bool{}
	var found []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if i >= len(n.Rhs) {
					break
				}
				if request, ok := bodyOf(lhs); ok && isCallTo(n.Rhs[i], "http", "MaxBytesReader") {
					capped[request] = true
				}
				if ident, ok := lhs.(*ast.Ident); ok && ident.Name == "_" && isCallTo(n.Rhs[i], "", "decode") {
					found = append(found, n.Pos())
				}
			}
		case *ast.ExprStmt:
			// 戻り値を受けない decode(r, &v) も、失敗を捨てている。
			if isCallTo(n.X, "", "decode") {
				found = append(found, n.Pos())
			}
		case *ast.CallExpr:
			if isCallTo(n, "json", "NewDecoder") && len(n.Args) == 1 {
				if request, ok := bodyOf(n.Args[0]); ok && !capped[request] {
					found = append(found, n.Pos())
				}
			}
		}
		return true
	})
	return found
}

func isHTTPRequestPointer(expr ast.Expr) bool {
	star, ok := expr.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Request" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http"
}

// isCallTo は、expr が pkg.name(...) の呼び出し（pkg が空なら name(...)）であるかを返す。
func isCallTo(expr ast.Expr, pkg, name string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return pkg == "" && fun.Name == name
	case *ast.SelectorExpr:
		ident, ok := fun.X.(*ast.Ident)
		return ok && ident.Name == pkg && fun.Sel.Name == name
	}
	return false
}
