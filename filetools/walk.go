package filetools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	actool "github.com/Autumn-27/norma/tool"
)

// tree は、Glob と Grep が木を歩いて読む入口である（#230）。disk に、歩くことと、大きさの上限つきで
// 読むことを足す。範囲が設定されていれば（rootedDisk）、歩くのも読むのも根の中だけで、根の中の
// リンクで根の外へは出ない。
type tree interface {
	disk
	// WalkDir は、filepath.WalkDir と同じ順と約束で、root の下を歩く（リンクはたどらない）。
	WalkDir(root string, fn fs.WalkDirFunc) error
	// ReadFileLimit は、ReadFile と同じく終わりまで読む。ただし、通常のファイルでないものと、
	// limit バイトより大きいファイルは読まずに断る。
	ReadFileLimit(name string, limit int64) ([]byte, error)
}

func (s Scope) tree() tree {
	if s != nil {
		if on, rw, ro := s(); on {
			return rootedDisk{readWrite: rw, readOnly: ro}
		}
	}
	return namedDisk{}
}

// runTree は、道具を呼ぶたびに、そのときの範囲で歩く tree を渡す（disk の run と同じ）。
func (s Scope) runTree(fn func(tree, context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		return fn(s.tree(), ctx, input, tc)
	}
}

// errNotRegularFile と errWalkFileTooLarge は、ReadFileLimit が読まずに断るときの理由である。Grep は
// 読めないファイルを黙って飛ばすので、エージェントには届かない。
var (
	errNotRegularFile   = errors.New("not a regular file")
	errWalkFileTooLarge = errors.New("file is larger than the size limit")
)

// searchable は、Grep が歩いて見つけたもの（種類 typ）を読むかを返す。通常のファイルは読み、
// リンクは先（根の中に限る）が通常のファイルなら読む。名前付きパイプなどは、開くところで止まり
// うるので読まない。リンクの先を確かめてから開くまでのあいだに差し替えられると、止まる隙間は
// 残る（#212。名前付きパイプへの差し替えは、範囲の外には届かない）。
func searchable(t tree, p string, typ fs.FileMode) bool {
	if typ.IsRegular() {
		return true
	}
	if typ&fs.ModeSymlink == 0 {
		return false
	}
	info, err := t.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func (namedDisk) WalkDir(root string, fn fs.WalkDirFunc) error { return filepath.WalkDir(root, fn) }

func (namedDisk) ReadFileLimit(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimit(f, name, limit)
}

func (d rootedDisk) ReadFileLimit(name string, limit int64) (data []byte, err error) {
	err = d.within("open", name, false, func(r *os.Root, rel string) error {
		f, err := r.Open(rel)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err = readLimit(f, name, limit)
		return err
	})
	return data, err
}

// readLimit は、開いた f を、os.ReadFile と同じく終わりまで読む。開いたものが通常のファイルで
// なければ、または大きさ（fstat）が limit を超えていれば、読まずに断る。読んでいるあいだに
// 伸ばされても、limit より多くは読まない（疎なファイルで、見かけの大きさのぶんを確保しない）。
func readLimit(f *os.File, name string, limit int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &os.PathError{Op: "read", Path: name, Err: errNotRegularFile}
	}
	size := info.Size()
	if size > limit {
		return nil, &os.PathError{Op: "read", Path: name, Err: errWalkFileTooLarge}
	}
	// os.ReadFile と同じく、大きさより 1 バイト多く用意する（終わりを 1 回で読めるように）。
	data := make([]byte, 0, max(size, 511)+1)
	for {
		n, err := f.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if int64(len(data)) > limit {
			return nil, &os.PathError{Op: "read", Path: name, Err: errWalkFileTooLarge}
		}
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return data, err
		}
		if len(data) >= cap(data) {
			data = append(data, 0)[:len(data)]
		}
	}
}

// WalkDir は、filepath.WalkDir と同じく、root そのものはリンクでもたどらず（Lstat）、木の中の
// フォルダーを名前の順に歩く。どのフォルダーも、根の中で開く（os.Root）。フォルダーを一覧した
// あとに、木の中のフォルダーをリンクへ差し替えられても、根の外は開かない。
//
// fn に渡すパスは、filepath.WalkDir と同じく root に名前を filepath.Join でつないだものにする
// （道具の出力に出るため）。エントリーの Info も、根の中で調べる。os.File.ReadDir の Info は、
// フォルダーの名前をつないだパスで調べ直すので、途中を差し替えられると、根の外のファイルの
// 大きさや時刻を返しうる。
func (d rootedDisk) WalkDir(root string, fn fs.WalkDirFunc) error {
	called := false
	err := d.within("lstat", root, false, func(r *os.Root, rel string) error {
		called = true
		info, err := r.Lstat(rel)
		if err != nil {
			err = fn(root, nil, asNamed("", root, err))
		} else {
			err = walkRooted(r, root, rel, fs.FileInfoToDirEntry(info), fn)
		}
		return err
	})
	if !called {
		err = fn(root, nil, err)
	}
	if err == filepath.SkipDir || err == filepath.SkipAll {
		return nil
	}
	return err
}

// walkRooted は、標準ライブラリの filepath の walkDir と同じ手順で歩く。path は fn に渡すパス、
// rel は根からの相対パスである。
func walkRooted(r *os.Root, path, rel string, d fs.DirEntry, fn fs.WalkDirFunc) error {
	if err := fn(path, d, nil); err != nil || !d.IsDir() {
		if err == filepath.SkipDir && d.IsDir() {
			err = nil
		}
		return err
	}
	entries, err := readDirRooted(r, rel)
	if err != nil {
		err = fn(path, d, asNamed("", path, err))
		if err != nil {
			if err == filepath.SkipDir && d.IsDir() {
				err = nil
			}
			return err
		}
	}
	for _, e := range entries {
		rel1 := filepath.Join(rel, e.Name())
		if err := walkRooted(r, filepath.Join(path, e.Name()), rel1, rootedEntry{e, r, rel1}, fn); err != nil {
			if err == filepath.SkipDir {
				break
			}
			return err
		}
	}
	return nil
}

// readDirRooted は、根の中のフォルダー rel を、os.ReadDir と同じく名前の順に並べて返す。
func readDirRooted(r *os.Root, rel string) ([]fs.DirEntry, error) {
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	return entries, err
}

// rootedEntry は、Info を根の中で調べるエントリーである（WalkDir の説明）。
type rootedEntry struct {
	fs.DirEntry
	r   *os.Root
	rel string
}

func (e rootedEntry) Info() (fs.FileInfo, error) { return e.r.Lstat(e.rel) }
