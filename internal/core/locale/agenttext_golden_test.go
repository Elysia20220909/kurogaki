package locale

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// agentTextGolden は、エージェントに返る文言の目録（testdata/agent_text.golden）である。
const agentTextGolden = "testdata/agent_text.golden"

type goldenEntry struct {
	file, class, text string
	line              int // 目録の中の行番号（失敗の表示用）
}

func readAgentTextGolden(t *testing.T) []goldenEntry {
	t.Helper()
	f, err := os.Open(agentTextGolden)
	if err != nil {
		t.Fatalf("目録を開けません: %v", err)
	}
	defer f.Close()
	var out []goldenEntry
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		// Windows で core.autocrlf=true のまま取得すると、行末が CRLF になる。
		line := strings.TrimSuffix(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.SplitN(line, "\t", 3)
		if len(cols) != 3 {
			t.Fatalf("%s:%d: 「ファイル<TAB>届く先<TAB>リテラル」の形ではありません: %q", agentTextGolden, n, line)
		}
		if cols[1] != "agent" && cols[1] != "both" {
			t.Fatalf("%s:%d: 届く先は agent か both です: %q", agentTextGolden, n, cols[1])
		}
		text, err := strconv.Unquote(cols[2])
		if err != nil {
			t.Fatalf("%s:%d: Go の文字列リテラルとして読めません: %v", agentTextGolden, n, err)
		}
		out = append(out, goldenEntry{file: cols[0], class: cols[1], text: text, line: n})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func parseGoFile(t *testing.T, path string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	return f
}

// isAgentTextCall は、call が locale.AgentError / locale.AgentErrorf（locale パッケージの中では
// AgentError / AgentErrorf）の呼び出しかを返す。第 1 引数がエージェント側、第 2 引数が画面側である。
func isAgentTextCall(call *ast.CallExpr) bool {
	var name string
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		pkg, ok := fun.X.(*ast.Ident)
		if !ok || pkg.Name != "locale" {
			return false
		}
		name = fun.Sel.Name
	case *ast.Ident:
		name = fun.Name
	default:
		return false
	}
	return name == "AgentError" || name == "AgentErrorf"
}

// stringLiteral は、e が文字列リテラルならその値を返す。
func stringLiteral(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	return v, err == nil
}

// stringLiterals は、Go のファイルにある文字列リテラルの値ごとの出現数を返す。
//
// AgentError / AgentErrorf の第 2 引数（画面側）は数えない。原文を画面側へ入れ替えても、
// エージェントに原文が届いたことにはならないからである。
func stringLiterals(t *testing.T, path string) map[string]int {
	t.Helper()
	f := parseGoFile(t, path)
	display := map[*ast.BasicLit]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isAgentTextCall(call) && len(call.Args) >= 2 {
			if lit, ok := call.Args[1].(*ast.BasicLit); ok {
				display[lit] = true
			}
		}
		return true
	})
	counts := map[string]int{}
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && !display[lit] {
			if v, ok := stringLiteral(lit); ok {
				counts[v]++
			}
		}
		return true
	})
	return counts
}

// エージェントに返る文言（頭脳の入力）は、1 バイトも変えない。
//
// 目録にある原文が、少なくとも目録の数だけ、そのファイルに文字列リテラルとして残っていることを
// 確かめる。AgentError / AgentErrorf の第 2 引数（画面側）にある原文は数えない。
// 原文を訳す・言い回しを直す・別のファイルへ移すと失敗する。画面の文言を日本語にするときは、
// 原文を locale.AgentError の第 1 引数にそのまま残せば、このテストは通る。
func TestAgentFacingTextIsByteIdentical(t *testing.T) {
	entries := readAgentTextGolden(t)
	if len(entries) == 0 {
		t.Fatal("目録が空です")
	}
	want := map[string]map[string]int{}
	first := map[string]map[string]goldenEntry{}
	for _, e := range entries {
		if want[e.file] == nil {
			want[e.file], first[e.file] = map[string]int{}, map[string]goldenEntry{}
		}
		want[e.file][e.text]++
		if _, ok := first[e.file][e.text]; !ok {
			first[e.file][e.text] = e
		}
	}
	for file, texts := range want {
		got := stringLiterals(t, filepath.Join("..", "..", "..", filepath.FromSlash(file)))
		for text, n := range texts {
			if got[text] < n {
				e := first[file][text]
				t.Errorf("%s:%d: %s の原文（%s）が少なくとも %d 個あるはずが %d 個です。エージェントに返る文言は変えず、"+
					"表示を変えるなら locale.AgentError を使ってください: %q", agentTextGolden, e.line, file, e.class, n, got[text], text)
			}
		}
	}
}

// agentArgumentsWithKana は、locale.AgentError / locale.AgentErrorf の第 1 引数（エージェント側）に
// かなを含む文字列リテラルを返す。
func agentArgumentsWithKana(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	ast.Inspect(parseGoFile(t, path), func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isAgentTextCall(call) && len(call.Args) >= 1 {
			if v, ok := stringLiteral(call.Args[0]); ok && hasKana(v) {
				out = append(out, v)
			}
		}
		return true
	})
	return out
}

// エージェント側の原文は日本語にしない。AgentError / AgentErrorf の引数を取り違えると、
// エージェントに日本語が届く。目録にない呼び出しも含めて、テスト以外の Go のファイルをすべて見る。
func TestAgentErrorAgentArgumentHasNoKana(t *testing.T) {
	skip := map[string]bool{".git": true, "web": true, "node_modules": true, "testdata": true, "vendor": true}
	err := filepath.WalkDir(filepath.Join("..", "..", ".."), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != filepath.Join("..", "..", "..") && (skip[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		for _, v := range agentArgumentsWithKana(t, path) {
			t.Errorf("%s: AgentError / AgentErrorf の第 1 引数（エージェント側）にかながあります。"+
				"原文は第 1 引数、画面の日本語は第 2 引数です: %q", filepath.ToSlash(path), v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 目録の照合は、引数の位置を見る。AgentError の第 2 引数（画面側）に原文があっても、
// エージェントに原文が届いたことにはならない。引数を入れ替えると、原文は数えられず、
// 第 1 引数のかなも見つかる。
func TestAgentTextScannerSeesArgumentPositions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "swapped.go")
	src := `package p

import (
	"fmt"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

var (
	errSwapped  = locale.AgentError("DSL 構文エラー：式が不完整です", "DSL 语法错误：表达式不完整")
	errSwappedf = locale.AgentErrorf("フィールド %s には整数を指定してください", "字段 %s 需要整数值", "port")
	errKept     = locale.AgentError("流量证据不存在", "トラフィック証跡が見つかりません")
	errPlain    = fmt.Errorf("summary 不能为空")
)
`
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	got := stringLiterals(t, path)
	for _, display := range []string{"DSL 语法错误：表达式不完整", "字段 %s 需要整数值", "トラフィック証跡が見つかりません"} {
		if got[display] != 0 {
			t.Errorf("画面側（第 2 引数）の %q を原文として %d 回数えました", display, got[display])
		}
	}
	for _, agent := range []string{"流量证据不存在", "summary 不能为空"} {
		if got[agent] != 1 {
			t.Errorf("エージェント側の %q を %d 回数えました。1 回のはずです", agent, got[agent])
		}
	}

	kana := agentArgumentsWithKana(t, path)
	if len(kana) != 2 {
		t.Errorf("第 1 引数にかながある呼び出しは 2 つのはずが %d です: %q", len(kana), kana)
	}
}
