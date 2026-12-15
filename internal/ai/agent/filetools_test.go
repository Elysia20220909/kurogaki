package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Elysia20220909/liminwall/internal/containment/guard"
)

// エージェントが実際に使うファイルの道具（defaultTools）は、guard の判定と同じ根の中でだけ開く
// （#201）。filetools のテストは写しそのものを確かめるので、組み立てで範囲を渡し忘れても
// （filetools.NewRead(nil) など）見逃す。ここでは、組み立てたものを確かめる。
func TestDefaultFileToolsOpenOnlyInsideTheScope(t *testing.T) {
	if reflect.ValueOf(fileScope).Pointer() != reflect.ValueOf(guard.FileScope).Pointer() {
		t.Fatal("the file tools must take their roots from guard.FileScope, the roots the check uses")
	}

	base := t.TempDir()
	rw := filepath.Join(base, "rw")
	if err := os.MkdirAll(rw, 0o755); err != nil {
		t.Fatal(err)
	}
	const secret = "outside-body"
	key := filepath.Join(base, "jwt.key")
	if err := os.WriteFile(key, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rw, "in.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := fileScope
	fileScope = func() (bool, []string, []string) { return true, []string{rw}, nil }
	t.Cleanup(func() { fileScope = prev })

	tools := map[string]actool.CoreTool{}
	for _, tool := range defaultTools() {
		tools[tool.Name()] = tool
	}
	tc := &actool.ToolContext{WorkingDir: rw}
	run := func(name string, input map[string]any) string {
		raw, _ := json.Marshal(input)
		res, err := tools[name].Call(context.Background(), raw, tc)
		if err != nil {
			return "error: " + err.Error()
		}
		return res.Flatten()
	}

	if out := run("Read", map[string]any{"file_path": "in.txt"}); !strings.Contains(out, "inside") {
		t.Fatalf("Read must still open a file inside the scope: %s", out)
	}
	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": key}},
		{"Write", map[string]any{"file_path": filepath.Join(base, "planted.txt"), "content": "planted"}},
		{"Edit", map[string]any{"file_path": key, "old_string": secret, "new_string": "planted"}},
		{"MultiEdit", map[string]any{"file_path": key, "edits": []any{
			map[string]any{"old_string": secret, "new_string": "planted"},
		}}},
		{"LS", map[string]any{"path": base}},
	} {
		if out := run(c.tool, c.input); strings.Contains(out, secret) || strings.Contains(out, "jwt.key\t") {
			t.Errorf("%s reached outside the scope: %s", c.tool, out)
		}
	}
	if b, _ := os.ReadFile(key); string(b) != secret {
		t.Errorf("jwt.key outside the scope was changed: %q", b)
	}
	if _, err := os.Stat(filepath.Join(base, "planted.txt")); err == nil {
		t.Error("Write created a file outside the scope")
	}
}
