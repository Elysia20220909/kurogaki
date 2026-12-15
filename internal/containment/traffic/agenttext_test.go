package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// assertAgentAndDisplaySplit は、Error()（エージェントが読む原文）が 1 バイトも変わらず、
// locale.Display（画面）が日本語になっていることを確かめる。
func assertAgentAndDisplaySplit(t *testing.T, name string, err error, agent string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: エラーを期待しましたが nil でした", name)
		return
	}
	if got := err.Error(); got != agent {
		t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", name, got, agent)
	}
	assertDisplayJapanese(t, name, locale.Display(err))
}

func assertDisplayJapanese(t *testing.T, name, shown string) {
	t.Helper()
	localetest.Assert(t, name, shown)
	if !proxyHasKana(shown) {
		t.Errorf("%s: 画面の文言にかながありません: %q", name, shown)
	}
}

// ownText は、エラーの文言のうち、包んだ原因（OS や SQLite の文言）より前の部分を返す。
// 日本語の Windows では OS の文言にかなが入るので、原因ごと見ると判定が甘くなる。
func ownText(message string) string {
	head, _, _ := strings.Cut(message, ": ")
	return head
}

func insertBareExchange(t *testing.T, tr *Traffic, id, host, legacyPath string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, legacyPath); err != nil {
		t.Fatal(err)
	}
}

// 証跡として読み出すときのエラーは、HTTP の応答（server の evidenceError）とエージェントの道具の結果
// （report_finding・bind_finding_traffic）の両方に返る。Error() は原文のまま、画面だけを日本語にする。
func TestEvidenceReadErrorsSplitAgentAndDisplayText(t *testing.T) {
	ctx := context.Background()
	consume := func(EvidenceExchange) error { return nil }

	var missing *Traffic
	assertAgentAndDisplaySplit(t, "store_unavailable", missing.ReadEvidence(ctx, nil, consume), "流量录制存储不可用")

	tr, _ := openTraffic(t)
	insertBareExchange(t, tr, "1-0001", "old.example.com", "../outside")
	assertAgentAndDisplaySplit(t, "legacy_path_invalid",
		tr.ReadEvidence(ctx, []string{"1-0001"}, consume), "流量 1-0001: 旧流量路径无效")

	_, _, headErr := splitLegacyEvidence(strings.NewReader(strings.Repeat("a", 1<<20+1)))
	assertAgentAndDisplaySplit(t, "legacy_head_too_large", headErr, "旧流量报文头过大")
}

// 「流量 %s: %w」で包んでも、包まれたエラーは errors.Is でたどれ、Error() は fmt.Errorf と同じになる。
// 画面では、包んだ部分だけが日本語になる。
func TestEvidenceReadWrapKeepsErrorChain(t *testing.T) {
	tr, _ := openTraffic(t)
	err := tr.ReadEvidence(context.Background(), []string{"no-such-id"}, func(EvidenceExchange) error { return nil })
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("errors.Is(err, sql.ErrNoRows) が false です: %v", err)
	}
	if got, want := err.Error(), fmt.Sprintf("流量 %s: %v", "no-such-id", sql.ErrNoRows); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if got, want := locale.Display(err), fmt.Sprintf("トラフィック %s: %v", "no-such-id", sql.ErrNoRows); got != want {
		t.Fatalf("Display = %q, want %q", got, want)
	}
}

// blob と本文の読み出しのエラーは、HTTP の応答（/api/traffic/exchange・/api/traffic/blob）と
// エージェントの道具の結果（traffic_get・traffic_blob）の両方に返る。
func TestBlobAndGetErrorsSplitAgentAndDisplayText(t *testing.T) {
	tr, _ := openTraffic(t)
	absent := strings.Repeat("ab", 32)
	insertBareExchange(t, tr, "1-0002", "nobody.example.com", "")

	_, _, invalidErr := tr.Blob("not-a-hash")
	_, _, absentErr := tr.Blob(absent)
	_, _, noBodyErr := tr.Get("1-0002")
	assertAgentAndDisplaySplit(t, "blob_hash_invalid", invalidErr, "非法的 blob hash")
	assertAgentAndDisplaySplit(t, "blob_absent", absentErr, "blob "+absent+" 不存在")
	assertAgentAndDisplaySplit(t, "exchange_without_body", noBodyErr, "exchange 1-0002 无正文记录")
}

// エージェントの道具（traffic_get・traffic_blob）の結果は、原文と 1 バイトも違わない。
// 道具の結果は頭脳の入力なので、画面の日本語が混ざってはいけない。
func TestTrafficToolErrorsKeepAgentBytes(t *testing.T) {
	tr, _ := openTraffic(t)
	absent := strings.Repeat("cd", 32)
	insertBareExchange(t, tr, "1-0003", "nobody.example.com", "")

	tools := map[string]func(json.RawMessage) (string, bool){}
	for _, tool := range tr.Tools() {
		tools[tool.Name()] = func(in json.RawMessage) (string, bool) {
			res, err := tool.Call(context.Background(), in, nil)
			if err != nil {
				t.Fatalf("%s: %v", tool.Name(), err)
			}
			return res.Flatten(), res.IsError
		}
	}
	for _, c := range []struct {
		name, tool, input, agent string
	}{
		{"get_without_body", "traffic_get", `{"id":"1-0003"}`, "exchange 1-0003 无正文记录"},
		{"blob_hash_invalid", "traffic_blob", `{"hash":"not-a-hash"}`, "非法的 blob hash"},
		{"blob_absent", "traffic_blob", `{"hash":"` + absent + `"}`, "blob " + absent + " 不存在"},
	} {
		call, ok := tools[c.tool]
		if !ok {
			t.Fatalf("%s: 道具 %s がありません", c.name, c.tool)
		}
		text, isErr := call(json.RawMessage(c.input))
		if !isErr {
			t.Errorf("%s: エラーの結果を期待しました: %q", c.name, text)
		}
		if text != c.agent {
			t.Errorf("%s: 道具の結果 = %q, エージェント向けの原文 %q から変わっています", c.name, text, c.agent)
		}
	}
}

// 削除・退避のエラーは、HTTP の削除 API の応答・アーカイブの失敗の記録・ログにだけ出る
// （エージェントの道具からは呼ばれない）。日本語で書く。実際に失敗させて文言を確かめる。
func TestTrafficDeleteErrorsAreJapanese(t *testing.T) {
	t.Run("インデックスの行の削除", func(t *testing.T) {
		tr, _ := openTraffic(t)
		insertBareExchange(t, tr, "1-0001", "a.example.com", "")
		if _, err := tr.DB().Exec(`CREATE TRIGGER fail_index BEFORE DELETE ON exchanges
BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END`); err != nil {
			t.Fatal(err)
		}
		_, hostErr := tr.DeleteHost("example")
		_, _, allErr := tr.DeleteAll()
		_, exactErr := tr.DeleteHostsExact([]string{"a.example.com"})
		for name, err := range map[string]error{"DeleteHost": hostErr, "DeleteAll": allErr, "DeleteHostsExact": exactErr} {
			if err == nil {
				t.Fatalf("%s: 失敗するはずです", name)
			}
			assertDisplayJapanese(t, name, ownText(err.Error()))
		}
	})

	t.Run("本文の削除", func(t *testing.T) {
		tr, _ := openTraffic(t)
		tr.record(newFlow("b.example.com", "GET", "/", nil, []byte("hello body")))
		if _, err := tr.DB().Exec(`CREATE TRIGGER fail_bodies BEFORE DELETE ON exchange_bodies
BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END`); err != nil {
			t.Fatal(err)
		}
		_, err := tr.DeleteHost("b.example.com")
		if err == nil {
			t.Fatal("失敗するはずです")
		}
		assertDisplayJapanese(t, "DeleteHost", ownText(err.Error()))
	})

	t.Run("退避用ディレクトリー", func(t *testing.T) {
		tr, dir := openTraffic(t)
		const host = "c.example.com"
		insertBareExchange(t, tr, "1-0001", host, host+"/GET/1-0001")
		notDir := filepath.Join(dir, "not-a-directory")
		if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		tr.dir = notDir
		_, err := tr.DeleteHostsExact([]string{host})
		if err == nil {
			t.Fatal("失敗するはずです")
		}
		assertDisplayJapanese(t, "DeleteHostsExact", ownText(err.Error()))
	})
}

// 起動時の復旧（RecoverHostDeleteStages）のエラーは、起動の失敗としてログにだけ出る。日本語で書く。
func TestRecoverHostDeleteStageErrorsAreJapanese(t *testing.T) {
	tr, dir := openTraffic(t)
	staging := filepath.Join(dir, "_delete_staging")
	outside := filepath.Join(filepath.Dir(dir), "outside")
	journals := map[string]string{
		"hosts-broken":   `{not json`,
		"hosts-version":  `{"version":2,"moves":[]}`,
		"hosts-escape":   `{"version":1,"moves":[{"source":` + strconv.Quote(outside) + `,"staged":` + strconv.Quote(outside) + `}]}`,
		"hosts-resolver": `{"version":1,"archive_id":9,"task_id":3,"moves":[]}`,
	}
	for name, body := range journals {
		stageDir := filepath.Join(staging, name)
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stageDir, hostDeleteStageJournalName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	err := tr.RecoverHostDeleteStages(nil)
	if err == nil {
		t.Fatal("壊れたジャーナルがあるので、失敗するはずです")
	}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != len(journals) {
		t.Fatalf("エラーは %d 件のはずが %d 件です: %q", len(journals), len(lines), lines)
	}
	for i, line := range lines {
		assertDisplayJapanese(t, fmt.Sprintf("recover[%d]", i), ownText(line))
	}
}

// 全文検索インデックスの統合のエラーは、ログにだけ出る（DeleteAll のあとの圧縮と、削除のあとの回収）。
func TestIndexMaintenanceErrorsAreJapanese(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("このビルドの SQLite には FTS5 がありません")
	}
	if _, err := tr.DB().Exec(`DROP TABLE ex_fts`); err != nil {
		t.Fatal(err)
	}
	tr.wmu.Lock()
	defer tr.wmu.Unlock()

	compactErr := tr.compactIndex()
	if compactErr == nil {
		t.Fatal("compactIndex は失敗するはずです")
	}
	assertDisplayJapanese(t, "compactIndex", ownText(compactErr.Error()))

	ctx := context.Background()
	conn, err := tr.DB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	merges := 1
	_, reclaimErr := tr.reclaimChunk(ctx, conn, &merges)
	if reclaimErr == nil {
		t.Fatal("reclaimChunk は失敗するはずです")
	}
	assertDisplayJapanese(t, "reclaimChunk", ownText(reclaimErr.Error()))
}

// lockedLog は、バックグラウンドの回収と同時に書かれても壊れない、ログの受け皿である。
type lockedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// 圧縮（compactIndex）と回収（reclaimChunk）のエラーは、log.Printf で包まれてログにだけ出る。
// 包む側の文言も日本語にして、1 行の中で日本語と中国語が混ざらないようにする。
func TestIndexMaintenanceLogLinesAreJapanese(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.fts {
		t.Skip("このビルドの SQLite には FTS5 がありません")
	}
	// 全文検索インデックスを、ex_fts 列のない普通の表に置き換える。行の削除（rowid の DELETE）は通り、
	// 統合（INSERT INTO ex_fts(ex_fts, …)）だけが失敗する。
	if _, err := tr.DB().Exec(`DROP TABLE ex_fts`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`CREATE TABLE ex_fts(content)`); err != nil {
		t.Fatal(err)
	}

	var captured lockedLog
	previous := log.Writer()
	log.SetOutput(&captured)
	t.Cleanup(func() { log.SetOutput(previous) })

	// 圧縮の失敗は、削除の失敗にはしない（ログに出すだけ）。
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	tr.reclaim()
	tr.reaping.Wait()

	var lines []string
	for _, line := range strings.Split(captured.String(), "\n") {
		if _, text, ok := strings.Cut(line, "[traffic] "); ok {
			lines = append(lines, text)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("ログは 2 行（圧縮と回収）のはずが %d 行です: %q", len(lines), lines)
	}
	for i, text := range lines {
		assertDisplayJapanese(t, fmt.Sprintf("log[%d]", i), ownText(text))
		localetest.Assert(t, fmt.Sprintf("log[%d] の全体", i), strings.TrimSuffix(text, "\r"))
	}
}

// trafficDisplayOnlyFuncs は、エラーが画面（HTTP の削除 API の応答・アーカイブの失敗の記録）か
// ログにだけ出る関数である。どれもエージェントの道具（Traffic.Tools）からは呼ばれない
// （agentreach_test.go が見張る）。
var trafficDisplayOnlyFuncs = []string{
	"DeleteHost", "DeleteAll", "compactIndex", "deleteWhere", "stageTreesForArchive",
	"stageDeleteHostsExact", "RecoverHostDeleteStages", "rollbackLocked", "Commit", "reclaimChunk",
}

// 実際に失敗させにくい経路（コミットの失敗、VACUUM の失敗など）も含めて、削除・退避・復旧・圧縮の
// 関数が作るエラーの文言が、すべて日本語であることをソースから確かめる。
func TestTrafficDisplayOnlyErrorLiteralsAreJapanese(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "traffic.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]int{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		wanted := false
		for _, w := range trafficDisplayOnlyFuncs {
			wanted = wanted || w == name
		}
		if !wanted {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || !(pkg.Name == "fmt" && sel.Sel.Name == "Errorf" || pkg.Name == "errors" && sel.Sel.Name == "New") {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("%s: 文字列リテラルを読めません: %v", name, err)
			}
			checked[name]++
			assertDisplayJapanese(t, name, text)
			return true
		})
	}
	for _, name := range trafficDisplayOnlyFuncs {
		if checked[name] == 0 {
			t.Errorf("%s: 確かめたエラーの文言がありません。関数名が変わったら、この一覧も直してください", name)
		}
	}
}
