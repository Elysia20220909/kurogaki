package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/Elysia20220909/liminwall/internal/defense/evidence"
)

func openTestTraffic(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func insertTestExchange(t *testing.T, tr *traffic.Traffic, id, host string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, ""); err != nil {
		t.Fatal(err)
	}
}

// トラフィックの本文と blob の読み出しのエラーは、エージェントの道具（traffic_get・traffic_blob）にも
// 返る。HTTP の応答（/api/traffic/exchange・/api/traffic/blob）は画面に日本語を出し、同じエラーの
// Error()（道具の結果）は原文のまま変えない。PostgreSQL は使わない。
func TestTrafficReadHTTPErrorsShowJapaneseWhileAgentTextStays(t *testing.T) {
	tr := openTestTraffic(t)
	insertTestExchange(t, tr, "1-0001", "nobody.example.com")
	s := &Server{m: &Manager{traffic: tr}}
	absent := strings.Repeat("ab", 32)

	_, _, getErr := tr.Get("1-0001")
	_, _, invalidErr := tr.Blob("not-a-hash")
	_, _, absentErr := tr.Blob(absent)
	for _, c := range []struct {
		label   string
		handler func(http.ResponseWriter, *http.Request)
		target  string
		err     error
		agent   string
	}{
		{"exchange_without_body", s.getTrafficExchange, "/api/traffic/exchange?id=1-0001", getErr, "exchange 1-0001 无正文记录"},
		{"blob_hash_invalid", s.getTrafficBlob, "/api/traffic/blob?hash=not-a-hash", invalidErr, "非法的 blob hash"},
		{"blob_absent", s.getTrafficBlob, "/api/traffic/blob?hash=" + absent, absentErr, "blob " + absent + " 不存在"},
	} {
		if c.err == nil {
			t.Fatalf("%s: エラーを期待しましたが nil でした", c.label)
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.label, got, c.agent)
		}
		rec := httptest.NewRecorder()
		c.handler(rec, httptest.NewRequest(http.MethodGet, c.target, nil))
		assertHTTPJapaneseError(t, c.label, rec, http.StatusNotFound)
	}
}

// 証跡として読み出すときのトラフィック側のエラーも、evidenceError（HTTP の応答）では日本語になる。
func TestEvidenceErrorShowsJapaneseForTrafficReadErrors(t *testing.T) {
	consume := func(traffic.EvidenceExchange) error { return nil }
	var missing *traffic.Traffic
	unavailable := missing.ReadEvidence(context.Background(), nil, consume)
	notRecorded := openTestTraffic(t).ReadEvidence(context.Background(), []string{"no-such-id"}, consume)
	for _, c := range []struct {
		label string
		err   error
		agent string
	}{
		{"store_unavailable", unavailable, "流量录制存储不可用"},
		{"traffic_not_recorded", notRecorded, "流量 no-such-id: sql: no rows in result set"},
	} {
		if c.err == nil {
			t.Fatalf("%s: エラーを期待しましたが nil でした", c.label)
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.label, got, c.agent)
		}
		rec := httptest.NewRecorder()
		evidenceError(rec, c.err)
		assertHTTPJapaneseError(t, c.label, rec, http.StatusUnprocessableEntity)
	}
}

// トラフィックの削除 API の失敗は、画面にだけ出る。日本語で返す。
func TestTrafficDeleteHTTPErrorsAreJapanese(t *testing.T) {
	tr := openTestTraffic(t)
	insertTestExchange(t, tr, "1-0001", "a.example.com")
	if _, err := tr.DB().Exec(`CREATE TRIGGER fail_index BEFORE DELETE ON exchanges
BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END`); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{traffic: tr}}
	for _, c := range []struct {
		label   string
		handler func(http.ResponseWriter, *http.Request)
		req     *http.Request
	}{
		{"delete_by_host", s.deleteTraffic, httptest.NewRequest(http.MethodDelete, "/api/traffic?host=example", nil)},
		{"delete_hosts", s.deleteTrafficHosts, httptest.NewRequest(http.MethodDelete, "/api/traffic/hosts", strings.NewReader(`{"hosts":["a.example.com"]}`))},
		{"delete_all", s.deleteAllTraffic, httptest.NewRequest(http.MethodDelete, "/api/traffic/all", nil)},
	} {
		rec := httptest.NewRecorder()
		c.handler(rec, c.req)
		msg := assertHTTPJapaneseError(t, c.label, rec, http.StatusInternalServerError)
		// SQLite の文言を除いた、こちらで付けた部分が日本語であること。
		own, _, _ := strings.Cut(msg, ": ")
		assertJapaneseError(t, c.label, own)
		if !containsKana(own) {
			t.Errorf("%s: 画面の文言にかながありません: %q", c.label, own)
		}
	}
}

// バイナリ本文のプレースホルダは、エラーではなく JSON の本文として、画面とエージェントの両方に届く。
// readEvidencePreview が返す値（get_finding_traffic の道具の結果になる）は原文のまま変えず、
// HTTP の応答に載せる前の displayEvidencePreview だけが日本語に差し替える。DB は使わない。
func TestEvidenceBinaryPlaceholderSplitsAgentAndDisplayText(t *testing.T) {
	dir := t.TempDir()
	store := &evidence.Store{Dir: dir}
	writeBody := func(body []byte) db.TrafficEvidenceSnapshot {
		sum := sha256.Sum256(body)
		hash := hex.EncodeToString(sum[:])
		path := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return db.TrafficEvidenceSnapshot{RespHash: hash, RespLen: int64(len(body))}
	}

	binary := []byte{0x89, 'P', 'N', 'G', 0x00, 0x01, 0x02}
	agent, err := readEvidencePreview(store, writeBody(binary), "response", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !agent.Binary {
		t.Fatal("NUL を含む本文は、バイナリと判定されるはずです")
	}
	if want := fmt.Sprintf("[二进制正文，%d 字节；请下载查看]", len(binary)); agent.Content != want {
		t.Fatalf("エージェントに返る Content = %q, 原文 %q から変わっています", agent.Content, want)
	}
	shown := displayEvidencePreview(agent)
	assertJapaneseError(t, "binary_placeholder", shown.Content)
	if !containsKana(shown.Content) {
		t.Errorf("画面の文言にかながありません: %q", shown.Content)
	}
	if !strings.Contains(shown.Content, fmt.Sprint(len(binary))) {
		t.Errorf("画面の文言にバイト数（%d）がありません: %q", len(binary), shown.Content)
	}
	shown.Content = agent.Content
	if shown != agent {
		t.Errorf("Content 以外が変わっています: %+v, want %+v", shown, agent)
	}

	text, err := readEvidencePreview(store, writeBody([]byte("plain 本文")), "response", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := displayEvidencePreview(text); got != text {
		t.Errorf("テキストの本文は変えません: %+v, want %+v", got, text)
	}
}

// 実際の証跡の API を通しても、バイナリ本文のプレースホルダは画面（HTTP の応答）では日本語になり、
// 同じ本文をエージェントの道具（get_finding_traffic）で読むと原文のまま返る。PostgreSQL が要る。
func TestFindingTrafficHTTPShowsJapaneseBinaryPlaceholder(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	body := bytes.Repeat([]byte{0, 255, 65, 66}, 16)
	seedServerEvidenceFlow(t, s, "binary-placeholder", body)
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"binary-placeholder"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	var list db.FindingTraffic
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != 1 {
		t.Fatalf("bindings = %d, want 1", len(list.Bindings))
	}
	binding := list.Bindings[0].ID
	agentText := fmt.Sprintf("[二进制正文，%d 字节；请下载查看]", len(body))

	for label, target := range map[string]string{
		"detail": fmt.Sprintf("%s/%d", base, binding),
		"body":   fmt.Sprintf("%s/%d/body?side=response", base, binding),
	} {
		w := req("GET", target, "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", label, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), agentText) {
			t.Errorf("%s: 画面に原文のプレースホルダが出ています: %s", label, w.Body)
		}
		if !strings.Contains(w.Body.String(), "バイナリ本文") {
			t.Errorf("%s: 画面に日本語のプレースホルダがありません: %s", label, w.Body)
		}
	}

	result, err := s.toolGetFindingTraffic().Call(context.Background(),
		json.RawMessage(fmt.Sprintf(`{"finding_id":"%d","binding_id":"%d","side":"response"}`, f.FindingID, binding)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), agentText) {
		t.Errorf("エージェントの道具の結果に、原文のプレースホルダがありません: %s", result.Flatten())
	}
	if strings.Contains(result.Flatten(), "バイナリ本文") {
		t.Errorf("エージェントの道具の結果に、画面の日本語が混ざっています: %s", result.Flatten())
	}
}

// parseServerFile は、このパッケージの Go のファイルを構文木として読む。
func parseServerFile(t *testing.T, name string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s を読めません: %v", name, err)
	}
	return file
}

// serverFuncDecl は、名前の合う関数（メソッドを含む）の宣言を返す。
func serverFuncDecl(t *testing.T, file *ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name && fn.Body != nil {
			return fn
		}
	}
	t.Fatalf("関数 %s が見つかりません。名前が変わったら、このテストも直してください", name)
	return nil
}

// 起動時のトラフィックの復旧で、コールバックが返すエラーは、RecoverHostDeleteStages の日本語の
// エラーと同じ errors.Join に入り、起動の失敗のログにだけ出る。同じ 1 つのメッセージの中で言語が
// 混ざらないよう、日本語で書く。NewManager は PostgreSQL が要るので、文言をソースから確かめる。
func TestTrafficRecoveryCallbackErrorIsJapanese(t *testing.T) {
	newManager := serverFuncDecl(t, parseServerFile(t, "manager.go"), "NewManager")
	checked := 0
	ast.Inspect(newManager.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "RecoverHostDeleteStages" {
			return true
		}
		ast.Inspect(call, func(inner ast.Node) bool {
			made, ok := inner.(*ast.CallExpr)
			if !ok || len(made.Args) == 0 {
				return true
			}
			sel, ok := made.Fun.(*ast.SelectorExpr)
			if !ok || !(sel.Sel.Name == "New" || sel.Sel.Name == "Errorf" || sel.Sel.Name == "T") {
				return true
			}
			lit, ok := made.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			assertJapaneseError(t, "recover_callback", text)
			if !containsKana(text) {
				t.Errorf("かながありません: %q", text)
			}
			return true
		})
		return false
	})
	if checked == 0 {
		t.Fatal("復旧のコールバックが作るエラーの文言が見つかりません")
	}
}

// identCount は、fn の本体（中のクロージャーを含む）に name という識別子が何回出るかを返す。
func identCount(fn *ast.FuncDecl, name string) int {
	count := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			count++
		}
		return true
	})
	return count
}

// バイナリ本文のプレースホルダの差し替え（displayEvidencePreview）は、HTTP の境界にだけ置く。
//
//   - エージェントの道具（toolGetFindingTraffic）は、差し替えを通さない。通すと、頭脳の入力に
//     日本語が混ざる。
//   - HTTP ハンドラーは、読んだプレビュー（readEvidencePreview）を、すべて差し替えてから返す。
//
// ハンドラーを実際に動かすテスト（TestFindingTrafficHTTPShowsJapaneseBinaryPlaceholder）は
// PostgreSQL が要るので、配線そのものをソースから確かめる。
func TestEvidencePlaceholderSwapStaysOnHTTPBoundary(t *testing.T) {
	file := parseServerFile(t, "finding_traffic.go")

	tool := serverFuncDecl(t, file, "toolGetFindingTraffic")
	if identCount(tool, "readEvidencePreview") == 0 {
		t.Fatal("toolGetFindingTraffic が readEvidencePreview を使っていません。読み方が変わったら、このテストも直してください")
	}
	if n := identCount(tool, "displayEvidencePreview"); n != 0 {
		t.Errorf("toolGetFindingTraffic が displayEvidencePreview を %d 回使っています。"+
			"エージェントの道具の結果には、原文のプレースホルダをそのまま返してください", n)
	}

	for _, name := range []string{"getFindingTrafficDetail", "getFindingTrafficBody"} {
		handler := serverFuncDecl(t, file, name)
		read, shown := identCount(handler, "readEvidencePreview"), identCount(handler, "displayEvidencePreview")
		if read == 0 {
			t.Fatalf("%s が readEvidencePreview を使っていません。読み方が変わったら、このテストも直してください", name)
		}
		if shown != read {
			t.Errorf("%s は readEvidencePreview を %d 回、displayEvidencePreview を %d 回使っています。"+
				"HTTP の応答に載せるプレビューは、すべて displayEvidencePreview を通してください", name, read, shown)
		}
	}
}
