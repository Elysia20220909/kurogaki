package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// ファイルの道具（Read・Write・Edit・MultiEdit・LS・Glob・Grep）は、範囲の根で開く liminwall の写し
// （filetools）を使う（#201、#230）。norma の道具は名前で開き直すので、判定のあとにリンクへ差し替え
// られると、範囲の外に届く。norma の Grep は、根の中のリンクもたどる。ここでは、norma の版が道具の
// 組み立てに紛れ込まないことを、ソースの構文木から見張る。
//
//   - norma の tool パッケージの DefaultTools・NewRead・NewWrite・NewEdit・NewMultiEdit・NewLS・
//     NewGlob・NewGrep を参照しない（呼び出しでも、関数を値として取り出す形でも）
//   - agentcore.Options を書くときは Tools を必ず渡し、nil と書かない。渡さないと（nil でも）、
//     agentcore が norma の DefaultTools を足す
//   - norma の tool・agentcore パッケージを . で取り込まない（上の二つを見張れなくなる）
//
// 見張れないもの: reflect や go:linkname を通した参照、Options を値で受け取って Tools を空のまま
// 渡す形、中身が nil の変数を Tools に渡す形、web・testdata・vendor と名前が . で始まる
// ディレクトリー、テストのファイル、filetools（写しそのもの）。
var normaFileToolFuncs = map[string]bool{
	"DefaultTools": true, "NewRead": true, "NewWrite": true, "NewEdit": true, "NewMultiEdit": true, "NewLS": true,
	"NewGlob": true, "NewGrep": true,
}

const (
	normaToolPath      = "github.com/Autumn-27/norma/tool"
	normaAgentcorePath = "github.com/Autumn-27/norma/agentcore"
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// importName は、file がパッケージ path を取り込むときの名前を返す（取り込んでいなければ空）。
func importName(file *ast.File, path, defaultName string) string {
	for _, imp := range file.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return defaultName
	}
	return ""
}

func TestFileToolsComeFromFiletools(t *testing.T) {
	root := moduleRoot(t)
	var checked int
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if p != root && (strings.HasPrefix(name, ".") || name == "web" || name == "testdata" || name == "vendor") ||
				p == filepath.Join(root, "filetools") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		checked++
		toolName := importName(file, normaToolPath, "tool")
		coreName := importName(file, normaAgentcorePath, "agentcore")
		if toolName == "." || coreName == "." {
			t.Errorf("%s: norma's tool or agentcore is dot-imported, which hides the uses this test watches (#201)", fset.Position(file.Package))
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := node.X.(*ast.Ident); ok && toolName != "" && x.Name == toolName && normaFileToolFuncs[node.Sel.Name] {
					t.Errorf("%s: norma's %s opens files by name; build the file tools from filetools (#201)", fset.Position(node.Pos()), node.Sel.Name)
				}
			case *ast.CompositeLit:
				sel, ok := node.Type.(*ast.SelectorExpr)
				if !ok || coreName == "" || sel.Sel.Name != "Options" {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); !ok || x.Name != coreName {
					return true
				}
				if v, ok := field(node, "Tools"); !ok || isNil(v) {
					t.Errorf("%s: agentcore.Options without Tools (or with Tools: nil) gets norma's DefaultTools; pass defaultTools() or the tools it needs (#201)", fset.Position(node.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d files checked under %s; the walk is not seeing the module", checked, root)
	}
}

// field は、複合リテラル lit のキー key の値を返す。
func field(lit *ast.CompositeLit, key string) (ast.Expr, bool) {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return kv.Value, true
			}
		}
	}
	return nil, false
}

func isNil(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// defaultTools は、norma の DefaultTools と同じ名前の道具を、同じ順に、同じ説明と引数で並べる。
// norma を上げて道具が増えたり変わったりしたら、ここで落ちる。
func TestDefaultToolsMatchNormasList(t *testing.T) {
	ours, theirs := defaultTools(), actool.DefaultTools()
	if len(ours) != len(theirs) {
		t.Fatalf("defaultTools has %d tools, norma's DefaultTools has %d", len(ours), len(theirs))
	}
	for i := range theirs {
		o, n := ours[i], theirs[i]
		if o.Name() != n.Name() || o.Description() != n.Description() || o.Prompt() != n.Prompt() ||
			!reflect.DeepEqual(o.InputSchema(), n.InputSchema()) {
			t.Errorf("tool %d: %s differs from norma's %s", i, o.Name(), n.Name())
		}
	}
}
