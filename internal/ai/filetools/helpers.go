package filetools

// norma v0.4.4 の tool/helpers.go と tool/tool.go から、道具が使う補助の関数を写したもの（Copyright
// 2026 Autumn-27、Apache License 2.0。全文は LICENSE-APACHE-2.0）。liminwall で変えたのは、パッケージの
// 名前と、使う関数だけを残したこと。

import (
	"context"
	"encoding/json"
	"path/filepath"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const defaultMaxOutput = 30000

func maxOut(tc *actool.ToolContext) int {
	if tc != nil && tc.MaxOutputChars > 0 {
		return tc.MaxOutputChars
	}
	return defaultMaxOutput
}

func resolvePath(tc *actool.ToolContext, p string) string {
	if filepath.IsAbs(p) || tc == nil || tc.WorkingDir == "" {
		return p
	}
	return filepath.Join(tc.WorkingDir, p)
}

// readOnlyTrue / concurrentTrue are shared helpers for read tools.
func always(json.RawMessage) bool { return true }

// allowReadOnly is a permission self-check that auto-allows (used by read tools;
// the pipeline also auto-allows read-only, this makes intent explicit).
func allowReadOnly(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
