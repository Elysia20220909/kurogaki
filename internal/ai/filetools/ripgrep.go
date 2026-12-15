package filetools

// norma v0.4.4 の tool/ripgrep.go から写したもの（Copyright 2026 Autumn-27、Apache License 2.0。全文は
// LICENSE-APACHE-2.0）。liminwall で変えたのは、次の所だけ（#230）。
//
//   - パッケージの名前と、norma の Text・Result・Capture を actool から呼ぶこと。
//   - rg の場所を決めること（PATH から探し、なければ npm で入れる）は写さず、norma の RipgrepPath を
//     呼ぶこと（ripgrepPath）。norma の道具と同じ rg を、同じ環境変数で使う。
//   - rg を使うのは、範囲が設定されていないとき（名前で開くとき）だけにすること（ripgrepFor）。

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// ripgrepPath は、rg の場所を返す（"" なら Go の実装を使う）。テストだけが差し替える。
var ripgrepPath = actool.RipgrepPath

// ripgrepFor は、t で Grep を動かすときに使う rg の場所を返す。rg は、渡したパスを名前で開き、
// 木の中でも名前で開き直す。範囲が設定されていれば（根の中でだけ開く tree なら）、判定のあとに
// パスの途中をリンクへ差し替えられたとき根の外に届くので、rg を使わず、いつも Go の実装を使う。
func ripgrepFor(t tree) string {
	if _, byName := t.(namedDisk); !byName {
		return ""
	}
	return ripgrepPath()
}

// ripgrepReq carries the parsed Grep parameters for the ripgrep backend.
type ripgrepReq struct {
	pattern, glob, typ, mode         string
	ignoreCase, multiline, showLines bool
	before, after                    int
	root                             string
	headLimit                        *int
	offset                           int
}

// runWithRipgrep runs the query through the rg binary and formats the result.
// Returns ok=false when rg failed for a real reason (not "no matches"), so the
// caller falls back to the Go implementation.
func runWithRipgrep(rg string, r ripgrepReq, tc *actool.ToolContext) (actool.Result, bool) {
	args := []string{"--color", "never"}
	if r.ignoreCase {
		args = append(args, "-i")
	}
	if r.multiline {
		args = append(args, "-U", "--multiline-dotall")
	}
	switch r.mode {
	case "files_with_matches":
		args = append(args, "-l")
	case "count":
		args = append(args, "-c")
	default: // content
		args = append(args, "--no-heading")
		if r.showLines {
			args = append(args, "-n")
		}
		if r.before > 0 {
			args = append(args, "-B", strconv.Itoa(r.before))
		}
		if r.after > 0 {
			args = append(args, "-A", strconv.Itoa(r.after))
		}
	}
	if r.glob != "" {
		args = append(args, "--glob", r.glob)
	}
	if r.typ != "" {
		if _, known := rgFileTypes[strings.ToLower(r.typ)]; known {
			args = append(args, "--type", r.typ)
		} else {
			args = append(args, "--glob", "*."+r.typ) // unknown type → extension glob
		}
	}
	// Run inside root so printed paths are root-relative (matching the Go impl).
	dir, target := r.root, "."
	if st, err := os.Stat(r.root); err == nil && !st.IsDir() {
		dir, target = filepath.Dir(r.root), filepath.Base(r.root)
	}
	// `-e pattern --` keeps a pattern/path starting with '-' from being read as a flag.
	args = append(args, "-e", r.pattern, "--", target)

	cmd := exec.Command(rg, args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 {
			return actool.Text("No matches found"), true // rg exit 1 = no matches
		}
		return actool.Result{}, false // real failure → Go fallback
	}
	trimmed := strings.TrimRight(string(out), "\n")
	if trimmed == "" {
		return actool.Text("No matches found"), true
	}
	lines := strings.Split(trimmed, "\n")
	headLimit := 250
	if r.headLimit != nil {
		headLimit = *r.headLimit
	}
	kept, more := applyHeadOffset(lines, headLimit, r.offset)
	res := strings.Join(kept, "\n")
	if len(kept) > 0 {
		res += "\n"
	}
	if more > 0 {
		res += fmt.Sprintf("... [%d more result(s) — page with offset=%d, or head_limit=0 for all] ...\n", more, r.offset+len(kept))
	}
	return actool.Text(actool.Capture(tc, res)), true
}
