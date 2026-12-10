package traffic

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 削除・退避・復旧・圧縮のエラー（trafficDisplayOnlyFuncs）は、エージェントに届かないことを前提に、
// 原文を残さず直接日本語にしてある。この前提が崩れると、エージェントの道具の結果（頭脳の入力）に
// 日本語が混ざる。ここでは、その前提をソースの構文木から見張る。
//
// 見張れないもの（名前で追うだけで、型は見ていない）
//   - reflect（MethodByName など）や go:linkname を通した呼び出し
//   - Commit・Rollback・Close の、自分のレシーバー以外への呼び出し。sql.Tx・os.File と同名なので
//     追わない。HostDeleteStage は stageDeleteHostsExact からしか作られないので、そちらで見張る
//   - web・testdata・vendor と、名前が . で始まるディレクトリー、テストのファイル

// trafficAgentRoots は、結果がエージェントに届く入口である。道具（Tools の traffic_search・
// traffic_get・traffic_blob）と、その中身（query・Get・Blob・BlobRange）、証跡の読み出し
// （ReadEvidence。report_finding・bind_finding_traffic の結果になる）、記録（record）。
var trafficAgentRoots = []string{"Tools", "Get", "Blob", "BlobRange", "query", "ReadEvidence", "record"}

// namesSharedWithForeignTypes は、標準ライブラリーの型（sql.Tx・os.File など）のメソッドと同名の
// メソッドである。自分のレシーバー以外への呼び出しは、このパッケージのメソッドとは限らないので追わない。
var namesSharedWithForeignTypes = map[string]bool{"Commit": true, "Rollback": true, "Close": true}

func parseNonTestGoFile(t *testing.T, path string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	return file
}

// receiverName は、メソッドのレシーバーの変数名を返す（関数や、名前のないレシーバーなら空）。
func receiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 || len(fn.Recv.List[0].Names) == 0 {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

// referencedFuncNames は、fn の本体（中のクロージャーを含む）が参照する関数・メソッドの名前を返す。
// 呼び出し f(...) と、セレクター x.f（呼び出しでも、メソッドを値として取り出す形でも）を数える。
func referencedFuncNames(fn *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	recv := receiverName(fn)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok {
				out[id.Name] = true
			}
		case *ast.SelectorExpr:
			own := false
			if id, ok := node.X.(*ast.Ident); ok {
				own = recv != "" && id.Name == recv
			}
			if own || !namesSharedWithForeignTypes[node.Sel.Name] {
				out[node.Sel.Name] = true
			}
		}
		return true
	})
	return out
}

// trafficCallGraph は、このパッケージのテスト以外のファイルから、関数名 → 参照する関数名の表を作る。
// 同じ名前のメソッドは、レシーバーの型を区別せずに 1 つにまとめる（広めに追う）。
func trafficCallGraph(t *testing.T) map[string]map[string]bool {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	graph := map[string]map[string]bool{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		for _, decl := range parseNonTestGoFile(t, path).Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if graph[fn.Name.Name] == nil {
				graph[fn.Name.Name] = map[string]bool{}
			}
			for name := range referencedFuncNames(fn) {
				graph[fn.Name.Name][name] = true
			}
		}
	}
	return graph
}

// エージェントに届く入口から、画面・ログだけの関数へはたどり着かない。
// たとえば traffic_get の中で DeleteHost を呼んでそのエラーを返すと、失敗する。
func TestAgentRootsDoNotReachDisplayOnlyFuncs(t *testing.T) {
	graph := trafficCallGraph(t)
	displayOnly := map[string]bool{}
	for _, name := range trafficDisplayOnlyFuncs {
		if graph[name] == nil {
			t.Fatalf("関数 %s が見つかりません。名前が変わったら、trafficDisplayOnlyFuncs も直してください", name)
		}
		displayOnly[name] = true
	}
	for _, root := range trafficAgentRoots {
		if graph[root] == nil {
			t.Fatalf("入口 %s が見つかりません。名前が変わったら、trafficAgentRoots も直してください", root)
		}
		parent := map[string]string{root: ""}
		queue := []string{root}
		for len(queue) > 0 {
			current := queue[0]
			queue = queue[1:]
			if displayOnly[current] {
				path := []string{current}
				for at := parent[current]; at != ""; at = parent[at] {
					path = append([]string{at}, path...)
				}
				t.Errorf("エージェントに届く入口 %s から、画面・ログだけの関数 %s にたどり着きます（%s）。"+
					"%s のエラーは日本語なので、エージェントに届くなら locale.AgentError / AgentErrorf に切り替えて"+
					"原文を保ってください", root, current, strings.Join(path, " → "), current)
				continue
			}
			next := make([]string, 0, len(graph[current]))
			for name := range graph[current] {
				next = append(next, name)
			}
			sort.Strings(next)
			for _, name := range next {
				if _, seen := parent[name]; seen || graph[name] == nil {
					continue
				}
				parent[name] = current
				queue = append(queue, name)
			}
		}
	}
}

// displayOnlyEntryCallers は、画面・ログだけのエラーを返す入口と、それを参照してよい場所
// （ファイル:関数）である。どの場所も、エラーを HTTP の応答・アーカイブの失敗の記録・ログにだけ出す。
//
//   - トラフィックの削除 API：deleteTraffic・deleteTrafficHosts・deleteAllTraffic（Handler が登録）
//   - タスクの削除：pgDeleteTask（Handler が登録）→ Manager.DeleteTask → StageDeleteHostsExact
//   - アーカイブ：startTaskArchiveWorker → runOneTaskArchiveJob → archiveTask
//     → StageDeleteHostsExactForArchive
//   - 起動時の復旧：NewManager → RecoverHostDeleteStages
var displayOnlyEntryCallers = map[string][]string{
	"DeleteHost":                      {"internal/core/server/server.go:deleteTraffic"},
	"DeleteHostsExact":                {"internal/core/server/server.go:deleteTrafficHosts"},
	"DeleteAll":                       {"internal/core/server/server.go:deleteAllTraffic"},
	"StageDeleteHostsExact":           {"internal/core/server/manager.go:DeleteTask", "internal/containment/traffic/traffic.go:DeleteHostsExact"},
	"StageDeleteHostsExactForArchive": {"internal/core/server/task_archives.go:archiveTask"},
	"RecoverHostDeleteStages":         {"internal/core/server/manager.go:NewManager"},
	"DeleteTask":                      {"internal/core/server/server_mgmt.go:pgDeleteTask"},
	"archiveTask":                     {"internal/core/server/task_archives.go:runOneTaskArchiveJob"},
	"deleteTraffic":                   {"internal/core/server/server.go:Handler"},
	"deleteTrafficHosts":              {"internal/core/server/server.go:Handler"},
	"deleteAllTraffic":                {"internal/core/server/server.go:Handler"},
	"pgDeleteTask":                    {"internal/core/server/server.go:Handler"},
	"runOneTaskArchiveJob":            {"internal/core/server/task_archives.go:startTaskArchiveWorker"},
}

// entryReferences は、リポジトリーのテスト以外の Go のファイルから、displayOnlyEntryCallers の名前への
// セレクター参照（x.DeleteHost(...) や、値として取り出す x.DeleteHost）を集め、
// 名前 → 「ファイル:関数」の一覧を返す。
func entryReferences(t *testing.T, root string) map[string]map[string]bool {
	t.Helper()
	skip := map[string]bool{"web": true, "node_modules": true, "testdata": true, "vendor": true}
	found := map[string]map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (skip[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		record := func(scope string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || displayOnlyEntryCallers[sel.Sel.Name] == nil {
					return true
				}
				if found[sel.Sel.Name] == nil {
					found[sel.Sel.Name] = map[string]bool{}
				}
				found[sel.Sel.Name][rel+":"+scope] = true
				return true
			})
		}
		for _, decl := range parseNonTestGoFile(t, path).Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok {
				if fn.Body != nil {
					record(fn.Name.Name, fn.Body)
				}
				continue
			}
			record("(package)", decl)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// 画面・ログだけのエラーを返す入口を呼んでよいのは、一覧にある場所だけである。
// エージェントの道具などから新しく呼ぶと、失敗する。
func TestDisplayOnlyEntriesAreCalledOnlyFromKnownPlaces(t *testing.T) {
	found := entryReferences(t, filepath.Join("..", "..", ".."))
	for name, allowed := range displayOnlyEntryCallers {
		permitted := map[string]bool{}
		for _, place := range allowed {
			permitted[place] = true
			if !found[name][place] {
				t.Errorf("%s は %s を参照していません。呼び出し元が変わったら、displayOnlyEntryCallers を直してください", place, name)
			}
		}
		for place := range found[name] {
			if permitted[place] {
				continue
			}
			t.Errorf("%s が %s を参照しています。このエラーがエージェント（道具の結果・MCP の応答・頭脳の入力）に届くかを"+
				"判断してください。届くなら、トラフィック側の文言を locale.AgentError / AgentErrorf に切り替えて原文を保ちます。"+
				"届かないなら、displayOnlyEntryCallers にこの場所を足してください", place, name)
		}
	}
}
