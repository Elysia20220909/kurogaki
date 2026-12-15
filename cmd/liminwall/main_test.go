package main

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// Before the admin password is set, init needs only the setup token printed in the log; the
// default listen address keeps other hosts from reaching that window at all.
func TestDefaultListenAddrIsLoopback(t *testing.T) {
	if defaultAddr != "127.0.0.1:8787" {
		t.Errorf("defaultAddr = %q, want 127.0.0.1:8787", defaultAddr)
	}
}

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// TestPrintBannerLocalized verifies that the startup banner printed to stdout is
// Japanese and carries no leftover CJK Han characters. This is the first thing a
// user sees when running Liminwall, so it must not stay in Chinese (backlog F11).
// The "[config] ..." log lines in run() are intentionally out of scope — they
// are logs, which the localization brief ranks lowest (backlog Z2).
func TestPrintBannerLocalized(t *testing.T) {
	out := captureStdout(t, func() { printBanner(":8787") })
	t.Logf("バナーのサンプル:\n%s", out)

	if ok := strings.TrimSpace(out) != ""; !ok {
		t.Fatal("バナーが空です")
	}
	// ASCII アートの行は除き、文言のある行だけを現在のロケール基準で検査する。
	for _, line := range strings.Split(out, "\n") {
		if strings.ContainsFunc(line, func(r rune) bool { return r > 0x2FF }) {
			localetest.Assert(t, "バナー", line)
		}
	}

	for _, want := range []string{
		locale.T("自律型ペネトレーションテストシステム"),
		locale.T("バージョン"),
		locale.T("待ち受け"),
		":8787",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("バナーに %q がありません: %q", want, out)
		}
	}
}

// captureStdout redirects os.Stdout for the duration of fn and returns whatever
// fn wrote. printBanner uses fmt.Print*, which resolves os.Stdout at call time,
// so swapping it here captures the banner.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	os.Stdout = orig
	return <-done
}

// RFC 0004: a runner setup that would leave the runner's traffic unjudged does not start.
func TestSandboxConfigFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name, runner, cidr, proxy string
		wantNet, wantErr          bool
	}{
		{"no runner", "", "", ":8788", false, false},
		{"runner with its network", "runner:8790", "172.31.255.0/24", ":8788", true, false},
		{"runner without its network", "runner:8790", "", ":8788", false, true},
		{"a network that cannot be read", "runner:8790", "172.31.255.0", ":8788", false, true},
		{"runner without the recording proxy", "runner:8790", "172.31.255.0/24", "", false, true},
		{"the network alone still applies the rules", "", "172.31.255.0/24", ":8788", true, false},
	} {
		n, err := sandboxConfig(c.runner, c.cidr, c.proxy)
		if (n != nil) != c.wantNet || (err != nil) != c.wantErr {
			t.Errorf("%s: net=%v err=%v, want net=%v err=%v", c.name, n, err, c.wantNet, c.wantErr)
		}
	}
}

// #251: server.NewManager は内部で server.DefenseOnly を参照するため、
// run() は server.NewManager を呼ぶ前に server.DefenseOnly を確定させなければならない。
func TestDefenseOnlySetBeforeNewManager(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var runBody *ast.BlockStmt
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Name.Name == "run" {
			runBody = fn.Body
			break
		}
	}
	if runBody == nil {
		t.Fatal("run() not found in main.go")
	}

	var defenseOnlyPos, newManagerPos token.Pos
	ast.Inspect(runBody, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				pkg, ok := sel.X.(*ast.Ident)
				if ok && pkg.Name == "server" && sel.Sel.Name == "DefenseOnly" && !defenseOnlyPos.IsValid() {
					defenseOnlyPos = node.Pos()
				}
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if ok && pkg.Name == "server" && sel.Sel.Name == "NewManager" && !newManagerPos.IsValid() {
				newManagerPos = node.Pos()
			}
		}
		return true
	})

	if !defenseOnlyPos.IsValid() {
		t.Fatal("server.DefenseOnly assignment not found in run()")
	}
	if !newManagerPos.IsValid() {
		t.Fatal("server.NewManager call not found in run()")
	}
	if defenseOnlyPos >= newManagerPos {
		t.Errorf("server.DefenseOnly (%s) must be set before server.NewManager (%s)",
			fset.Position(defenseOnlyPos), fset.Position(newManagerPos))
	}
}
