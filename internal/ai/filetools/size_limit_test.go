package filetools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/quick"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// sparseSize は、疎なファイルの見かけの大きさである。#231 で、Read が見かけの大きさのぶんを
// 一度に確保することを実測した大きさと同じにする（実測：256 MiB のファイルで TotalAlloc の増分
// 256 MiB）。
const sparseSize = 256 << 20

// allocBudget は、断るか、範囲だけを読む道具の確保の増分の上限である（目標）。ファイルの大きさに
// 比例しないことを見るので、見かけの大きさより十分に小さくする。
const allocBudget = 16 << 20

// allocDuring は、fn のあいだに確保したバイト数（runtime.MemStats の TotalAlloc の増分）を返す。
func allocDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// sparseFile は、dir/name に head を書き、中身を書かずに size まで伸ばす（Linux では疎なファイル
// になる。ランナーの truncate -s と同じ）。
func sparseFile(t *testing.T, dir, name, head string, size int64) string {
	t.Helper()
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(head); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	return p
}

// scopes は、範囲を設定しないとき（名前で開く）と、範囲の根で開くときの両方を返す。
func scopes(dir string) map[string]Scope {
	return map[string]Scope{"by name": nil, "rooted": rootedAt(dir)}
}

// 上限より大きい疎なファイルを Read・Edit・MultiEdit に読ませても、道具は見かけの大きさのぶんを
// 確保せず、読まずに断る（#231）。これまでは、見かけの大きさのぶんを一度に確保していた。
// 16 TiB の疎なファイルでは、確保に失敗してサーバーのプロセスごと落ちる（Go の確保の失敗は
// recover できない）。
func TestSparseFileOverLimitIsRefusedWithoutAllocating(t *testing.T) {
	cases := []struct{ tool, input string }{
		{"Read", `{"file_path":"huge.md"}`},
		{"Read", `{"file_path":"huge.md","offset":1,"limit":1}`},
		{"Edit", `{"file_path":"huge.md","old_string":"a","new_string":"b"}`},
		{"MultiEdit", `{"file_path":"huge.md","edits":[{"old_string":"a","new_string":"b"}]}`},
	}
	dir := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: dir}
	for mode, scope := range scopes(dir) {
		tools := ourTools(scope)
		for _, c := range cases {
			p := sparseFile(t, dir, "huge.md", "", sparseSize)
			var out string
			grew := allocDuring(func() { out = call(tools[c.tool], c.input, tc) })
			if grew > allocBudget {
				t.Errorf("%s %s %s: allocated %d MiB for a %d MiB sparse file (budget %d MiB)",
					mode, c.tool, c.input, grew>>20, sparseSize>>20, allocBudget>>20)
			}
			// 断るときは、norma の読めなかったときと同じ形（Error reading <path>: ...）にする。
			if !strings.Contains(out, "Error reading huge.md: ") {
				t.Errorf("%s %s %s: must refuse the oversized file, got: %.300s", mode, c.tool, c.input, out)
			}
			if info, err := os.Stat(p); err != nil || info.Size() != sparseSize {
				t.Errorf("%s %s %s: the refused file must be left as it was (%v, %v)", mode, c.tool, c.input, info, err)
			}
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// 上限より小さくても大きなファイルの Read は、offset・limit の範囲だけを読み、全体を確保しない
// （#231）。これまでは、limit を指定しても全体を一度に確保していた。
func TestReadOfLargeFileReadsOnlyTheRange(t *testing.T) {
	const size = 64 << 20 // #231 で実測した、もう 1 つの大きさ（上限より小さい）
	dir := t.TempDir()
	// 先頭の 8000 バイトに NUL がないので、テキストとして扱われる。その先は中身のない領域。
	head := "first\nsecond\n" + strings.Repeat("x", 9000) + "\n"
	sparseFile(t, dir, "large.md", head, size)
	tc := &actool.ToolContext{WorkingDir: dir}
	for mode, scope := range scopes(dir) {
		read := ourTools(scope)["Read"]
		var res actool.Result
		var err error
		grew := allocDuring(func() {
			res, err = read.Call(t.Context(), json.RawMessage(`{"file_path":"large.md","offset":2,"limit":1}`), tc)
		})
		if got := render(res, err); got != "     2\tsecond\n" {
			t.Errorf("%s: Read offset=2 limit=1 = %q", mode, got)
		}
		if grew > allocBudget {
			t.Errorf("%s: Read of one line allocated %d MiB for a %d MiB file (budget %d MiB)",
				mode, grew>>20, size>>20, allocBudget>>20)
		}
	}
}

// Read の出力は、どのファイルとどの offset・limit・出力の上限でも、norma の Read と 1 バイトも
// 変わらない（範囲だけを読むようにしても、行の数え方、長い行の切り詰め、空のファイル、範囲の外、
// バイナリの判定、出力の上限での切り詰めを変えない）。
func TestReadMatchesNormasOnRandomFiles(t *testing.T) {
	dir := t.TempDir()
	theirs := normaTools()["Read"]
	ours := map[string]actool.CoreTool{}
	for mode, scope := range scopes(dir) {
		ours[mode] = ourTools(scope)["Read"]
	}
	lineLens := []int{0, 1, 5, maxLineLen - 1, maxLineLen, maxLineLen + 1, 2500}
	alphabet := []string{"a", "b", " ", "\t", "\r", "é", "語"}
	check := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		var body strings.Builder
		lines := r.Intn(40)
		for i := 0; i < lines; i++ {
			n := lineLens[r.Intn(len(lineLens))]
			for ; n > 0; n-- {
				body.WriteString(alphabet[r.Intn(len(alphabet))])
			}
			if i < lines-1 || r.Intn(2) == 0 {
				body.WriteByte('\n')
			}
		}
		content := []byte(body.String())
		if len(content) > 0 && r.Intn(5) == 0 { // NUL が先頭の 8000 バイトの中にも外にも入る
			content[r.Intn(len(content))] = 0
		}
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), content, 0o644); err != nil {
			t.Fatal(err)
		}
		pick := func(xs ...int) int { return xs[r.Intn(len(xs))] }
		offset := pick(-1, 0, 1, 2, 3, lines-1, lines, lines+1, lines+2, math.MaxInt)
		limit := pick(-5, 0, 1, 2, 3, lines, 2000, math.MaxInt-1, math.MaxInt)
		input := fmt.Sprintf(`{"file_path":"f.txt","offset":%d,"limit":%d}`, offset, limit)
		tc := &actool.ToolContext{WorkingDir: dir, MaxOutputChars: pick(0, 50, 3000)}
		want := call(theirs, input, tc)
		for mode, tool := range ours {
			if got := call(tool, input, tc); got != want {
				t.Logf("seed %d, %s %s:\n ours: %.400q\nnorma: %.400q", seed, mode, input, got, want)
				return false
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 300}); err != nil {
		t.Error(err)
	}
}

// 上限ちょうどのファイルは読め、1 バイトでも超えれば読まずに断る。断るときのエラーは、上限による
// 断り（errFileTooLarge）で、パスは渡した名前にする（道具の出力に、そのまま入るため）。
func TestReadFileWithinLimitBoundary(t *testing.T) {
	const limit = 4096
	dir := t.TempDir()
	disks := map[string]disk{"by name": namedDisk{}, "rooted": rootedDisk{readWrite: []string{dir}}}
	for mode, d := range disks {
		for _, size := range []int{0, 1, limit - 1, limit} {
			p := filepath.Join(dir, "f.txt")
			body := strings.Repeat("a", size)
			writeFile(t, p, body)
			got, err := readFileWithin(d, p, limit)
			if err != nil || string(got) != body {
				t.Errorf("%s: a %d-byte file under the %d-byte limit: %d bytes, %v", mode, size, limit, len(got), err)
			}
		}
		p := filepath.Join(dir, "f.txt")
		writeFile(t, p, strings.Repeat("a", limit+1))
		got, err := readFileWithin(d, p, limit)
		wantTooLarge(t, mode, p, got, err)
	}
}

func wantTooLarge(t *testing.T, mode, name string, got []byte, err error) {
	t.Helper()
	var pe *os.PathError
	var tl errFileTooLarge
	if got != nil || !errors.As(err, &pe) || pe.Path != name || !errors.As(err, &tl) {
		t.Errorf("%s: must refuse with errFileTooLarge on %s, got %d bytes, %v", mode, name, len(got), err)
	}
}

// growingDisk は、開いたときの大きさ（fstat）は 0 なのに、読むと size バイトの中身が返るファイルを
// 開く。開いたあとに伸ばされたファイルや、大きさを 0 と答える特別なファイルの代わりである。size は
// 上限より十分に大きくする（上限で止めなければ、断らずに読み終えてテストが落ちる）。
type growingDisk struct {
	disk
	size int64
}

func (growingDisk) Stat(string) (fs.FileInfo, error) { return zeroInfo{}, nil }
func (d growingDisk) OpenRegular(string) (fs.File, error) {
	return &growingFile{left: d.size}, nil
}

type growingFile struct{ left int64 }

func (*growingFile) Stat() (fs.FileInfo, error) { return zeroInfo{}, nil }
func (*growingFile) Close() error               { return nil }
func (f *growingFile) Read(p []byte) (int, error) {
	if f.left == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), f.left))
	for i := range n {
		p[i] = 'a'
	}
	f.left -= int64(n)
	return n, nil
}

type zeroInfo struct{}

func (zeroInfo) Name() string       { return "grows.md" }
func (zeroInfo) Size() int64        { return 0 }
func (zeroInfo) Mode() fs.FileMode  { return 0 }
func (zeroInfo) ModTime() time.Time { return time.Time{} }
func (zeroInfo) IsDir() bool        { return false }
func (zeroInfo) Sys() any           { return nil }

// 開いたときの大きさを確かめたあとに伸ばされても、上限より多くは読まない（Edit・MultiEdit が
// 使う readFile と、範囲だけを読む Read の両方）。
func TestReadingStopsAtLimitWhenFileGrows(t *testing.T) {
	const limit = 1 << 20
	var got []byte
	var err error
	grew := allocDuring(func() { got, err = readFileWithin(growingDisk{size: 64 * limit}, "grows.md", limit) })
	wantTooLarge(t, "readFileWithin", "grows.md", got, err)
	// 伸ばしながら読むので、上限の数倍は確保する（os.ReadFile と同じ伸ばし方）。見るのは、
	// ファイルの大きさ（上限の 64 倍）ではなく、上限に比例することである。
	if grew > 8*limit {
		t.Errorf("readFileWithin allocated %d bytes for a %d-byte limit", grew, limit)
	}

	// Read は、本番の上限（maxFileBytes）まで流し読みしてから断る。1 行が終わらないので、範囲の
	// 1 行目を書くまでに、上限まで読む。
	dir := t.TempDir()
	read := NewRead(func() (bool, []string, []string) { return false, nil, nil })
	read = actool.Build(actool.Spec{Name: read.Name(), Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		return runRead(growingDisk{size: 2 * maxFileBytes}, ctx, in, tc)
	}})
	var out string
	grew = allocDuring(func() { out = call(read, `{"file_path":"grows.md","limit":1}`, &actool.ToolContext{WorkingDir: dir}) })
	if !strings.Contains(out, "Error reading grows.md: ") || !strings.Contains(out, "size limit") {
		t.Errorf("Read of a file that grows past the limit must be refused, got: %.300s", out)
	}
	if grew > allocBudget {
		t.Errorf("Read of a growing file allocated %d MiB (budget %d MiB)", grew>>20, allocBudget>>20)
	}
}
