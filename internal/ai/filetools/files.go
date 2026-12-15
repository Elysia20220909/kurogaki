// Package filetools は、エージェントのファイルの道具（Read・Write・Edit・MultiEdit・LS）です。
//
// github.com/Autumn-27/norma v0.4.4 の tool/files.go・tool/multiedit.go・tool/ls.go と、
// tool/helpers.go・tool/tool.go の補助の関数を写したものです（Copyright 2026 Autumn-27、
// Apache License 2.0。全文は、このフォルダーの LICENSE-APACHE-2.0）。liminwall で変えたのは 2 点です。
//
// norma の道具は、渡されたパスを名前で開きます。liminwall では、ファイルの道具の範囲（guard の
// SetFileScope）を判定してから道具を呼ぶので、判定と開くまでのあいだに、パスの途中をリンクに
// 差し替えられると、範囲の外（jwt.key やサーバーの設定）に届きます（RFC 0004 の「#175 の残る案の
// 採否」の F。#201）。ここでは、範囲が設定されていれば、ファイルを範囲の根で開いた os.Root の
// 中でだけ開きます（disk.go）。範囲が設定されていなければ、norma と同じく名前で開きます。
//
// もう 1 点は、読むファイルの大きさの上限です（limits.go。#231）。norma の Read・Edit・MultiEdit は、
// ファイルの見かけの大きさのぶんを一度に確保して読むので、疎なファイルでサーバーが落ちえます。
// 上限を超えるファイルは読まずに断り、Read は offset・limit の範囲の行までしか読みません。
//
// 道具の名前、説明、引数、出力は、norma のものと同じに保ちます（エージェントが読むため。上限を
// 超えるファイルを断る文だけは、norma に同じ場面の文がないので足しました）。
// equivalence_test.go が、norma の道具と突き合わせて確かめます。norma を上げたときにこのテストが
// 落ちたら、差分をこのフォルダーに取り込みます。
package filetools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewRead builds the Read tool: reads a file with cat -n style line numbers and
// optional offset/limit.
func NewRead(scope Scope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Read",
		Description: "Reads a file from the local filesystem and returns its contents with line numbers. Use offset/limit for large files. Always read a file before editing it.",
		Prompt:      "file_path may be absolute or relative to the working directory. Output lines are prefixed with their 1-based line number.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "Path to the file to read."},
				"offset":    map[string]any{"type": "integer", "description": "1-based line to start from."},
				"limit":     map[string]any{"type": "integer", "description": "Max lines to read (default 2000)."},
			},
			"required": []any{"file_path"},
		},
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: allowReadOnly,
		Run:         scope.run(runRead),
	})
}

const maxLineLen = 2000

func runRead(d disk, _ context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	path := resolvePath(tc, in.FilePath)
	info, err := d.Stat(path)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if info.IsDir() {
		return actool.Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", in.FilePath)), nil
	}
	f, _, err := openWithin(d, path, maxFileBytes)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, readBufferSize)
	// norma は、全体を読んでから先頭の binarySniffLen バイトで見分ける。ここでは先頭だけを見る。
	head, err := r.Peek(binarySniffLen)
	if err != nil && err != io.EOF {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if isBinary(head) {
		n, err := io.Copy(io.Discard, r) // 大きさは、norma と同じく読んだバイト数にする
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
		}
		return actool.Text(fmt.Sprintf("[binary file %s not shown — %d bytes]", in.FilePath, n)), nil
	}
	start := 0
	if in.Offset > 0 {
		start = in.Offset - 1
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 2000
	}
	// norma は、行に分けてから start を行の数で抑え、end = start + limit とする。行が start 以上
	// あるときだけ行を書くので、抑える前の start で足しても、書く行は変わらない（あふれも同じ）。
	end := start + limit
	var b strings.Builder
	line := make([]byte, 0, maxLineLen+1)
	// i 番目の行は、norma の strings.Split(data, "\n") の i 番目である。end より先は読まない。
	for i := 0; i < end; i++ {
		var last bool
		line, last, err = nextLine(r, line)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
		}
		if i >= start {
			if len(line) > maxLineLen {
				fmt.Fprintf(&b, "%6d\t%s… [line truncated]\n", i+1, line[:maxLineLen])
			} else {
				fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
			}
		}
		if last {
			break
		}
	}
	if b.Len() == 0 {
		if len(head) == 0 {
			return actool.Text("(file is empty)"), nil
		}
		return actool.Text("(no lines in the requested range)"), nil
	}
	return actool.Text(readCapture(tc, b.String(), start)), nil
}

// binarySniffLen は、isBinary が見る先頭のバイト数である。readBufferSize は、それを一度に
// 見られる大きさにする。
const (
	binarySniffLen = 8000
	readBufferSize = 64 << 10
)

// nextLine は、r から次の 1 行（"\n" の手前まで）を読み、先頭の maxLineLen+1 バイトまでを buf に
// 入れて返す（それより後ろは読み捨てる。長い行かどうかは、長さが maxLineLen を超えるかでわかる）。
// last は、終わりまで読んだ（"\n" で終わらない最後の行だった）ことを表す。
func nextLine(r *bufio.Reader, buf []byte) (line []byte, last bool, err error) {
	buf = buf[:0]
	for {
		frag, err := r.ReadSlice('\n')
		ended := err == nil
		if ended {
			frag = frag[:len(frag)-1]
		}
		if room := maxLineLen + 1 - len(buf); room > 0 {
			buf = append(buf, frag[:min(room, len(frag))]...)
		}
		switch {
		case ended:
			return buf, false, nil
		case err == bufio.ErrBufferFull:
		case err == io.EOF:
			return buf, true, nil
		default:
			return nil, false, err
		}
	}
}

// readOutputBonus lifts the Read tool's output budget above the shared default
// (ToolContext.MaxOutputChars): Read gets a little more room before truncating.
const readOutputBonus = 1000

// readCapture bounds Read's line-numbered output. When it exceeds the Read budget
// (MaxToolOutputChars + readOutputBonus) it cuts at a line boundary and tells the
// model the exact offset to continue from — the source file is already on disk, so
// there is no need to spill a copy: the model just pages on with Read(offset=…).
// start is the 0-based line the output began at.
func readCapture(tc *actool.ToolContext, s string, start int) string {
	max := maxOut(tc) + readOutputBonus
	if len(s) <= max {
		return s
	}
	head, headLines := headWithinBudget(s, max)
	nextOffset := start + headLines + 1 // 1-based file line to continue from
	return head + fmt.Sprintf(
		"\n... [Read truncated to fit the output limit. Continue reading the file with Read offset=%d (and an optional limit), or narrow with Grep/`sed -n`.] ...",
		nextOffset)
}

// headWithinBudget returns the largest whole-line prefix of s within max bytes and
// the number of lines it contains. Falls back to a hard cut if a single line
// already exceeds the budget (no newline within reach).
func headWithinBudget(s string, max int) (string, int) {
	if len(s) <= max {
		return s, strings.Count(s, "\n")
	}
	cut := strings.LastIndexByte(s[:max], '\n')
	if cut < 0 {
		return s[:max], 0
	}
	head := s[:cut+1]
	return head, strings.Count(head, "\n")
}

// isBinary reports whether data looks like a binary (non-text) file, using the
// common heuristic of a NUL byte in the first chunk.
func isBinary(data []byte) bool {
	n := len(data)
	if n > binarySniffLen {
		n = binarySniffLen
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

// NewWrite builds the Write tool: creates or overwrites a file.
func NewWrite(scope Scope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Write",
		Description: "Writes a file to the local filesystem, creating parent directories and overwriting any existing file. Prefer Edit for modifying existing files.",
		Prompt:      "Provide the complete file contents — Write replaces the whole file.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "Path of the file to write."},
				"content":   map[string]any{"type": "string", "description": "Full contents to write."},
			},
			"required": []any{"file_path", "content"},
		},
		Run: scope.run(runWrite),
	})
}

func runWrite(d disk, _ context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	path := resolvePath(tc, in.FilePath)
	existed := false
	if info, err := d.Stat(path); err == nil {
		if info.IsDir() {
			return actool.Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", in.FilePath)), nil
		}
		existed = true
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := d.MkdirAll(dir, 0o755); err != nil {
			return actool.Errorf(fmt.Sprintf("Error creating directory: %v", err)), nil
		}
	}
	if err := d.WriteFile(path, []byte(in.Content), 0o644); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return actool.Text(fmt.Sprintf("%s %s (%d bytes)", verb, in.FilePath, len(in.Content))), nil
}

// NewEdit builds the Edit tool: exact string replacement with uniqueness check.
func NewEdit(scope Scope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Edit",
		Description: "Performs an exact string replacement in a file. old_string must match exactly once unless replace_all is set. Read the file first so old_string matches precisely.",
		Prompt:      "old_string must match the file exactly (whitespace included) and be unique unless replace_all is true. new_string must differ from old_string.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path":   map[string]any{"type": "string", "description": "Path of the file to edit."},
				"old_string":  map[string]any{"type": "string", "description": "Exact text to replace."},
				"new_string":  map[string]any{"type": "string", "description": "Replacement text."},
				"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences."},
			},
			"required": []any{"file_path", "old_string", "new_string"},
		},
		Run: scope.run(runEdit),
	})
}

func runEdit(d disk, _ context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	if in.OldString == in.NewString {
		return actool.Errorf("Error: old_string and new_string are identical"), nil
	}
	path := resolvePath(tc, in.FilePath)
	data, err := readFile(d, path)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	count := strings.Count(content, in.OldString)
	if count == 0 {
		return actool.Errorf(fmt.Sprintf("Error: old_string not found in %s", in.FilePath)), nil
	}
	if count > 1 && !in.ReplaceAll {
		return actool.Errorf(fmt.Sprintf("Error: old_string is not unique in %s (%d matches); add context or set replace_all", in.FilePath, count)), nil
	}
	var updated string
	if in.ReplaceAll {
		updated = strings.ReplaceAll(content, in.OldString, in.NewString)
	} else {
		updated = strings.Replace(content, in.OldString, in.NewString, 1)
	}
	if err := d.WriteFile(path, []byte(updated), 0o644); err != nil {
		return actool.Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	return actool.Text(fmt.Sprintf("Edited %s (%d replacement(s))", in.FilePath, count)), nil
}
