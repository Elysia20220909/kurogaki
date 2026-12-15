package filetools

// norma v0.4.4 の tool/search.go から写したもの（Copyright 2026 Autumn-27、Apache License 2.0。全文は
// LICENSE-APACHE-2.0）。liminwall で変えたのは、次の所だけ（#230）。
//
//   - パッケージの名前と、norma の Build・Spec・Text・Errorf・Capture などを actool から呼ぶこと。
//   - 木を歩くことと、ファイルを読むことを、tree（walk.go）に任せること。範囲が設定されていれば、
//     範囲の根で開いた os.Root の中でだけ歩いて開き、根の中のリンクで根の外へ出ない。
//   - Grep が rg を使うのは、範囲が設定されていないとき（名前で開くとき）だけにすること。rg は
//     名前で開き直すので、判定のあとにパスの途中をリンクへ差し替えられると、根の外に届く。
//   - Grep が読むファイルの大きさに上限（maxFileBytes）を置き、超えたファイルは読まないこと。
//     通常のファイルでないもの（名前付きパイプなど）も読まない。開くところで止まりうるため。
//   - Grep の Go の経路で、ファイルを 1 行ずつの文字列に分けず、表示の窓に入る行だけを持つこと。
//     multiline では、一致から行を前から一度だけ歩いて引くこと（#293 への Codex の指摘）。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// NewGlob builds the Glob tool: find files by pattern, newest first.
func NewGlob(scope Scope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Glob",
		Description: "Finds files whose path matches a glob pattern (supports ** for any depth, e.g. \"**/*.go\"). Returns paths sorted by modification time, newest first.",
		Prompt:      "Use this instead of `find`. The pattern matches paths relative to the search directory.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pattern": map[string]any{"type": "string", "description": "Glob pattern, e.g. src/**/*.go"},
				"path":    map[string]any{"type": "string", "description": "Directory to search (default working dir)."},
			},
			"required": []any{"pattern"},
		},
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: allowReadOnly,
		Run:         scope.runTree(runGlob),
	})
}

func runGlob(t tree, _ context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Pattern string `json:"pattern"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	root := tc.WorkingDir
	if in.Path != "" {
		root = resolvePath(tc, in.Path)
	}
	if root == "" {
		root = "."
	}
	type match struct {
		path string
		mod  int64
	}
	var matches []match
	_ = t.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			rel = p
		}
		if matchGlob(in.Pattern, rel) {
			var mod int64
			if info, e := d.Info(); e == nil {
				mod = info.ModTime().UnixNano()
			}
			matches = append(matches, match{p, mod})
		}
		return nil
	})
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod > matches[j].mod })
	if len(matches) == 0 {
		return actool.Text("No files found"), nil
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(m.path)
		b.WriteByte('\n')
	}
	return actool.Text(actool.Capture(tc, b.String())), nil
}

func matchGlob(pattern, path string) bool {
	pattern = filepath.ToSlash(pattern)
	path = filepath.ToSlash(path)
	if !strings.Contains(pattern, "/") {
		if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
			return true
		}
	}
	return globSegments(strings.Split(pattern, "/"), strings.Split(path, "/"))
}

func globSegments(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if globSegments(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	if ok, _ := filepath.Match(pat[0], name[0]); !ok {
		return false
	}
	return globSegments(pat[1:], name[1:])
}

// NewGrep builds the Grep tool: regex content search (RE2).
const grepDescription = "A powerful search tool built on ripgrep\n" +
	"\n" +
	"Usage:\n" +
	"- ALWAYS use Grep for search tasks. NEVER invoke `grep` or `rg` as a Bash command. The Grep tool has been optimized for correct permissions and access.\n" +
	"- Supports full regex syntax (e.g., \"log.*Error\", \"function\\s+\\w+\")\n" +
	"- Filter files with glob parameter (e.g., \"*.js\", \"**/*.tsx\") or type parameter (e.g., \"js\", \"py\", \"rust\")\n" +
	"- Output modes: \"content\" shows matching lines, \"files_with_matches\" shows only file paths (default), \"count\" shows match counts\n" +
	"- Use Agent tool for open-ended searches requiring multiple rounds\n" +
	"- Pattern syntax: Uses ripgrep (not grep) - literal braces need escaping (use `interface\\{\\}` to find `interface{}` in Go code)\n" +
	"- Prefer `head_limit` to avoid large result sets.\n" +
	"- Multiline matching: By default patterns match within single lines only. For cross-line patterns like `struct \\{[\\s\\S]*?field`, use `multiline: true`\n" +
	"- Prefer Grep over terminal rg/grep for codebase search unless you specifically need shell features."

func NewGrep(scope Scope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Grep",
		Description: grepDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pattern":     map[string]any{"type": "string", "description": "RE2 regular expression to search for."},
				"path":        map[string]any{"type": "string", "description": "File or directory to search. Defaults to the working directory."},
				"glob":        map[string]any{"type": "string", "description": "Only search files matching this glob, e.g. *.go or *.{ts,tsx}"},
				"type":        map[string]any{"type": "string", "description": "Only search a file type, e.g. go, py, js, ts, rust, java. Unknown types are treated as an extension (type:foo → *.foo)."},
				"output_mode": map[string]any{"type": "string", "description": "files_with_matches (default) | content | count"},
				"-i":          map[string]any{"type": "boolean", "description": "Case-insensitive."},
				"-n":          map[string]any{"type": "boolean", "description": "Show line numbers (content mode). Default true."},
				"-A":          map[string]any{"type": "integer", "description": "Lines of context to show after each match (content mode)."},
				"-B":          map[string]any{"type": "integer", "description": "Lines of context to show before each match (content mode)."},
				"-C":          map[string]any{"type": "integer", "description": "Lines of context before and after each match (content mode)."},
				"multiline":   map[string]any{"type": "boolean", "description": "Multiline mode: . matches newlines and patterns may span lines. Default false."},
				"head_limit":  map[string]any{"type": "integer", "description": "Limit output to the first N results (lines/files/counts). Default 250; pass 0 for unlimited."},
				"offset":      map[string]any{"type": "integer", "description": "Skip the first N results before applying head_limit (paging). Default 0."},
			},
			"required": []any{"pattern"},
		},
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: allowReadOnly,
		Run:         scope.runTree(runGrep),
	})
}

func runGrep(t tree, _ context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Pattern    string `json:"pattern"`
		Path       string `json:"path"`
		Glob       string `json:"glob"`
		Type       string `json:"type"`
		OutputMode string `json:"output_mode"`
		IgnoreCase bool   `json:"-i"`
		LineNums   *bool  `json:"-n"`
		After      int    `json:"-A"`
		Before     int    `json:"-B"`
		Context    int    `json:"-C"`
		Multiline  bool   `json:"multiline"`
		HeadLimit  *int   `json:"head_limit"`
		Offset     int    `json:"offset"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Result{}, err
	}
	before, after := in.Before, in.After
	if in.Context > 0 {
		before, after = in.Context, in.Context
	}
	// RE2 inline flags: (?i) case-insensitive, (?s) dotall for multiline.
	flags := ""
	if in.IgnoreCase {
		flags += "i"
	}
	if in.Multiline {
		flags += "s"
	}
	pat := in.Pattern
	if flags != "" {
		pat = "(?" + flags + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid regex: %v", err)), nil
	}
	root := tc.WorkingDir
	if in.Path != "" {
		root = resolvePath(tc, in.Path)
	}
	if root == "" {
		root = "."
	}
	mode := in.OutputMode
	if mode == "" {
		mode = "files_with_matches"
	}
	showLines := true
	if in.LineNums != nil {
		showLines = *in.LineNums
	}

	// Prefer the ripgrep binary when available; fall back to the Go walk below.
	// liminwall: rg は名前で開くので、名前で開く構成（範囲なし）でだけ使う。
	if rg := ripgrepFor(t); rg != "" {
		if res, ok := runWithRipgrep(rg, ripgrepReq{
			pattern: in.Pattern, glob: in.Glob, typ: in.Type, mode: mode,
			ignoreCase: in.IgnoreCase, multiline: in.Multiline, showLines: showLines,
			before: before, after: after, root: root, headLimit: in.HeadLimit, offset: in.Offset,
		}, tc); ok {
			return res, nil
		}
	}

	headLimit := 250
	if in.HeadLimit != nil {
		headLimit = *in.HeadLimit
	}
	// liminwall: 1 つのファイルから持つのは、窓（offset から head_limit 件）に入りうる項目までにする（#293）。
	keep := 0
	if headLimit > 0 {
		keep = max(in.Offset, 0) + headLimit
	}
	typeGlobs := rgTypeGlobs(in.Type)
	var results []grepHit
	scan := func(p, base string) {
		fh := scanFile(t, p, base, re, mode, showLines, in.Multiline, before, after, keep)
		if fh != nil {
			results = append(results, *fh)
		}
	}
	info, statErr := t.Stat(root)
	if statErr != nil {
		return actool.Errorf(fmt.Sprintf("Error: %v", statErr)), nil
	}
	if info.IsDir() {
		_ = t.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			base := filepath.Base(p)
			if in.Glob != "" {
				if ok, _ := filepath.Match(in.Glob, base); !ok {
					return nil
				}
			}
			if len(typeGlobs) > 0 && !matchAnyGlob(typeGlobs, base) {
				return nil
			}
			// liminwall: 通常のファイルでないもの（名前付きパイプなど）は読まない。リンクは、先を確かめる。
			if !searchable(t, p, d.Type()) {
				return nil
			}
			scan(p, root)
			return nil
		})
	} else if info.Mode().IsRegular() { // liminwall: 通常のファイルだけを読む
		scan(root, filepath.Dir(root))
	}
	if len(results) == 0 {
		return actool.Text("No matches found"), nil
	}
	sort.Slice(results, func(i, j int) bool { return results[i].path < results[j].path })

	// Page with offset + head_limit over the entries each file contributes.
	kept, more := pageHits(results, mode, headLimit, in.Offset)
	out := strings.Join(kept, "\n")
	if len(kept) > 0 {
		out += "\n"
	}
	if more > 0 {
		out += fmt.Sprintf("... [%d more result(s) — page with offset=%d, or head_limit=0 for all] ...\n", more, in.Offset+len(kept))
	}
	for _, r := range results {
		if r.truncated {
			out += fmt.Sprintf("... [%s: multiline search stopped after %d matches] ...\n", r.path, maxMultilineMatches)
		}
	}
	return actool.Text(actool.Capture(tc, out)), nil
}

// rgFileTypes maps a ripgrep-style file type to its globs (common subset).
var rgFileTypes = map[string][]string{
	"go":       {"*.go"},
	"py":       {"*.py", "*.pyi"},
	"python":   {"*.py", "*.pyi"},
	"js":       {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"},
	"ts":       {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"rust":     {"*.rs"},
	"java":     {"*.java"},
	"kotlin":   {"*.kt", "*.kts"},
	"c":        {"*.c", "*.h"},
	"cpp":      {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":       {"*.cs"},
	"rb":       {"*.rb"},
	"ruby":     {"*.rb"},
	"php":      {"*.php"},
	"swift":    {"*.swift"},
	"sh":       {"*.sh", "*.bash", "*.zsh"},
	"html":     {"*.html", "*.htm"},
	"css":      {"*.css", "*.scss", "*.sass", "*.less"},
	"json":     {"*.json"},
	"yaml":     {"*.yaml", "*.yml"},
	"toml":     {"*.toml"},
	"xml":      {"*.xml"},
	"md":       {"*.md", "*.markdown"},
	"markdown": {"*.md", "*.markdown"},
	"sql":      {"*.sql"},
	"proto":    {"*.proto"},
}

// rgTypeGlobs resolves a type name to its globs; an unknown type falls back to
// treating it as a bare extension (type:foo → *.foo). Empty type → nil.
func rgTypeGlobs(t string) []string {
	if t == "" {
		return nil
	}
	if g, ok := rgFileTypes[strings.ToLower(t)]; ok {
		return g
	}
	return []string{"*." + t}
}

func matchAnyGlob(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

// applyHeadOffset skips the first offset entries then keeps at most limit (0 =
// unlimited). more is the number of entries beyond the kept window.
func applyHeadOffset(lines []string, limit, offset int) (kept []string, more int) {
	if offset > 0 {
		if offset >= len(lines) {
			return nil, 0
		}
		lines = lines[offset:]
	}
	if limit > 0 && len(lines) > limit {
		return lines[:limit], len(lines) - limit
	}
	return lines, 0
}

// grepHit holds one file's grep results.
//
// liminwall: entries is the number of output entries the file contributes (content: matching
// and context lines plus "--" separators; count and files_with_matches: 1). lines holds
// only the first of them: scanFile keeps no more than the page can show, so a file of
// many short matching lines is not expanded into one string per line (#293).
type grepHit struct {
	path      string
	lines     []string
	count     int
	entries   int
	truncated bool // multiline: stopped after maxMultilineMatches regex matches
}

// maxMultilineMatches bounds the regex matches one multiline scan maps to lines. Each
// match costs about 40 bytes (TARGET: at most ~40 MiB per file); a file with more
// matches is reported up to that point and flagged.
const maxMultilineMatches = 1 << 20

// lineCursor walks data line by line, as strings.Split(data, "\n") with a trailing
// empty element dropped would, without storing the lines.
type lineCursor struct {
	data       []byte
	idx        int // index of the current line
	start, end int // byte range of the current line, end excludes the newline
}

func newLineCursor(data []byte) lineCursor {
	c := lineCursor{data: data, idx: 0}
	c.end = lineEnd(data, 0)
	return c
}

func lineEnd(data []byte, start int) int {
	if i := bytes.IndexByte(data[start:], '\n'); i >= 0 {
		return start + i
	}
	return len(data)
}

// next moves to the following line; it reports false past the last line.
func (c *lineCursor) next() bool {
	if c.end >= len(c.data) {
		return false
	}
	c.idx++
	c.start = c.end + 1
	if c.start >= len(c.data) {
		return false // a trailing newline ends the file without another line
	}
	c.end = lineEnd(c.data, c.start)
	return true
}

func (c *lineCursor) line() []byte { return c.data[c.start:c.end] }

// countLines is len(strings.Split(data, "\n")) with a trailing empty element dropped.
func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// hitAccumulator takes matching line indices in increasing order. It counts them, counts
// the output entries they produce with their context, and keeps the first keep of them
// (0: all), which are enough to produce the first keep entries.
type hitAccumulator struct {
	lines, before, after, keep int
	hasContext                 bool
	count, entries, printedHi  int
	last                       int // the last line added; -1 before any
	kept                       []int
}

func (a *hitAccumulator) add(m int) {
	if m == a.last {
		return // the same line again (a multiline match ending where the next starts)
	}
	a.last = m
	a.count++
	lo, hi := max(m-a.before, 0), min(m+a.after, a.lines-1)
	from := max(lo, a.printedHi+1)
	if from <= hi {
		if a.hasContext && a.printedHi >= 0 && from != a.printedHi+1 {
			a.entries++ // "--" between non-contiguous groups
		}
		a.entries += hi - from + 1
		a.printedHi = hi
	}
	if a.keep == 0 || len(a.kept) < a.keep {
		a.kept = append(a.kept, m)
	}
}

func scanFile(t tree, path, base string, re *regexp.Regexp, mode string, showLines, multiline bool, before, after, keep int) *grepHit {
	data, err := t.ReadFileLimit(path, maxFileBytes) // liminwall: 上限を超えるファイルは読まない
	if err != nil || isBinary(data) {
		return nil
	}
	rel := path
	if r, e := filepath.Rel(base, path); e == nil {
		rel = r
	}
	n := countLines(data)
	if n == 0 {
		return nil
	}
	acc := &hitAccumulator{lines: n, before: before, after: after, keep: keep,
		hasContext: before > 0 || after > 0, printedHi: -1, last: -1}
	if mode != "content" {
		acc.before, acc.after, acc.hasContext = 0, 0, false
		if mode != "count" {
			acc.keep = 1
		}
	}
	res := &grepHit{path: rel}
	// liminwall: 一致からは、行を前から一度だけ歩いて引く（一致ごとに全行を見直さない、#293）。
	if multiline {
		// Match against the whole file; a line "matches" if it overlaps any match span:
		// start <= line end and match end > line start.
		locs := re.FindAllIndex(data, maxMultilineMatches+1)
		if len(locs) > maxMultilineMatches {
			locs, res.truncated = locs[:maxMultilineMatches], true
		}
		cur := newLineCursor(data)
		ok := true
		for _, loc := range locs {
			s, e := loc[0], loc[1]
			for ok && cur.end < s {
				ok = cur.next()
			}
			if !ok {
				break
			}
			span := cur
			for spanOK := true; spanOK && span.start < e; spanOK = span.next() {
				acc.add(span.idx)
			}
			if mode == "files_with_matches" && acc.count > 0 {
				break
			}
		}
	} else {
		cur := newLineCursor(data)
		for ok := true; ok; ok = cur.next() {
			if re.Match(cur.line()) {
				acc.add(cur.idx)
				if mode != "content" && mode != "count" {
					break // files_with_matches: one match is enough
				}
			}
		}
	}
	if acc.count == 0 {
		return nil
	}
	res.count, res.entries = acc.count, 1
	if mode != "content" {
		return res
	}
	res.entries = acc.entries

	isMatch := make(map[int]bool, len(acc.kept))
	for _, m := range acc.kept {
		isMatch[m] = true
	}
	// Collect the set of line indices to print (matches plus context), in order.
	var order []int
	seen := map[int]bool{}
	for _, m := range acc.kept {
		lo, hi := max(m-before, 0), min(m+after, n-1)
		for j := lo; j <= hi; j++ {
			if !seen[j] {
				seen[j] = true
				order = append(order, j)
			}
		}
	}
	sort.Ints(order)

	hasContext := before > 0 || after > 0
	prev := -2
	cur := newLineCursor(data)
	for _, j := range order {
		if keep > 0 && len(res.lines) >= keep {
			break
		}
		for cur.idx < j && cur.next() {
		}
		if hasContext && prev >= 0 && j != prev+1 {
			res.lines = append(res.lines, "--") // separate non-contiguous groups
			if keep > 0 && len(res.lines) >= keep {
				break
			}
		}
		sep := "-" // context line
		if isMatch[j] {
			sep = ":" // matching line
		}
		if showLines {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%d%s%s", rel, sep, j+1, sep, cur.line()))
		} else {
			res.lines = append(res.lines, fmt.Sprintf("%s%s%s", rel, sep, cur.line()))
		}
		prev = j
	}
	return res
}

// pageHits returns the entries of results in [offset, offset+limit) (limit 0: all) and
// the number of entries after that window, as applyHeadOffset does on the flattened
// list. Each hit holds at least its first offset+limit entries (scanFile's keep), so
// every entry in the window is held even though later ones are only counted.
func pageHits(results []grepHit, mode string, limit, offset int) (kept []string, more int) {
	offset = max(offset, 0)
	total := 0
	for _, r := range results {
		total += r.entries
	}
	end := total
	if limit > 0 {
		end = min(offset+limit, total)
	}
	pos := 0
	for _, r := range results {
		if pos >= end {
			break
		}
		lo, hi := max(offset-pos, 0), min(end-pos, r.entries)
		for i := lo; i < hi; i++ {
			switch mode {
			case "content":
				kept = append(kept, r.lines[i])
			case "count":
				kept = append(kept, fmt.Sprintf("%s: %d", r.path, r.count))
			default: // files_with_matches
				kept = append(kept, r.path)
			}
		}
		pos += r.entries
	}
	if limit > 0 && total > offset+limit {
		more = total - (offset + limit)
	}
	return kept, more
}
