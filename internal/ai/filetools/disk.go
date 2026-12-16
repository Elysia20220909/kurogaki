package filetools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	actool "github.com/Autumn-27/norma/tool"
)

// Scope は、ファイルの道具が開ける場所を返す。readWrite は読み書きでき、readOnly は読むだけ
// できる。on が false なら、norma と同じく名前で開く。guard.FileScope を渡すと、判定と同じ根に
// なる（リンクは、範囲を設定したときにたどった先）。道具を呼ぶたびに聞く。
type Scope func() (on bool, readWrite, readOnly []string)

// disk は、道具がファイルに触れる入口である。
type disk interface {
	Stat(name string) (fs.FileInfo, error)
	// OpenRegular は、読むために開く。読むときのエラーも、名前で開いたときと同じ形にする。
	OpenRegular(name string) (fs.File, error)
	WriteFile(name string, data []byte, perm fs.FileMode) error
	MkdirAll(name string, perm fs.FileMode) error
	ReadDir(name string) ([]fs.DirEntry, error)
}

func (s Scope) disk() disk {
	if s != nil {
		if on, rw, ro := s(); on {
			return rootedDisk{readWrite: rw, readOnly: ro}
		}
	}
	return namedDisk{}
}

// run は、道具を呼ぶたびに、そのときの範囲で開く disk を渡す。
func (s Scope) run(fn func(disk, context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	return func(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		return fn(s.disk(), ctx, input, tc)
	}
}

// namedDisk は、norma と同じく名前で開く。範囲を設定していない構成で使う。
type namedDisk struct{}

func (namedDisk) Stat(name string) (fs.FileInfo, error)    { return os.Stat(name) }
func (namedDisk) OpenRegular(name string) (fs.File, error) { return os.Open(name) }
func (namedDisk) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return os.WriteFile(name, data, perm)
}
func (namedDisk) MkdirAll(name string, perm fs.FileMode) error { return os.MkdirAll(name, perm) }
func (namedDisk) ReadDir(name string) ([]fs.DirEntry, error)   { return os.ReadDir(name) }

// rootedDisk は、パスを含む範囲の根を os.Root で開き、その中でだけ開く。パスの途中や先が
// リンクでも、根の外へ出るものはたどらない。判定（guard）のあとにリンクへ差し替えられても、
// 範囲の外には届かない。書き込みは、読み書きの根の中だけ。
//
// 根そのものは、呼ぶたびに名前で開く（まだない根も範囲に入れられるため）。根より上の
// フォルダーの差し替えは、ここでは防がない。
type rootedDisk struct {
	readWrite, readOnly []string
}

// errOutsideRoots は、どの根にも入らないパスを断るときのエラーである。os.Root が、根の外へ
// 出るリンクを断るときと同じ文にする。
var errOutsideRoots = errors.New("path escapes from parent")

// errNotRegular は、通常のファイルでもフォルダーでもないもの（名前付きパイプ、デバイスなど）を
// 断るときのエラーである。判定（guard の checkFileScope）が同じものを断るときの理由
// （fileScopeReason）と同じ文にする。判定のあとに差し替えられたときも、エージェントには同じ理由が
// 届く。同じであることは fifo_linux_test.go が確かめる（#212）。
var errNotRegular = errors.New("文件工具只能访问任务工作目录、会话工作目录，以及只读的技能目录等位置；" +
	"为保护平台自身的密钥，其他位置的文件不可读写")

// within は、name を含む根を開き、根からの相対パスで fn を呼ぶ。エラーは、名前で開いたときと
// 同じ形（"open /abs/name: ..."）にする。エラーの文はエージェントに届くので、norma と同じに保つ。
func (d rootedDisk) within(op, name string, write bool, fn func(r *os.Root, rel string) error) error {
	roots := d.readWrite
	if !write {
		roots = append(slices.Clone(d.readWrite), d.readOnly...)
	}
	dir, rel, ok := locate(name, roots)
	if !ok {
		return &os.PathError{Op: op, Path: name, Err: errOutsideRoots}
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return asNamed(op, name, err)
	}
	defer r.Close()
	return asNamed("", name, fn(r, rel))
}

// locate は、絶対パス name を含む根と、そこからの相対パスを返す。相対パスは、起点の作業用
// フォルダーがわからなかったものなので、どの根にも入れない。
func locate(name string, roots []string) (root, rel string, ok bool) {
	if !filepath.IsAbs(name) {
		return "", "", false
	}
	for _, r := range roots {
		if rel, err := filepath.Rel(r, name); err == nil && filepath.IsLocal(rel) {
			return r, rel, true
		}
	}
	return "", "", false
}

// rootOps は、os.Root のエラーの操作の名前を、名前で開いたときの名前に直す。
var rootOps = map[string]string{"openat": "open", "statat": statOp(), "mkdirat": "mkdir"}

// statOp は、os.Stat のエラーの操作の名前である（Windows では、ないファイルなどで
// GetFileAttributesEx になる）。
func statOp() string {
	if runtime.GOOS == "windows" {
		return "GetFileAttributesEx"
	}
	return "stat"
}

// asNamed は、err が *os.PathError なら、パスを name に、操作の名前を名前で開いたときのものに
// 直す。op が空でなければ、操作の名前を op にする。
func asNamed(op, name string, err error) error {
	var pe *os.PathError
	if !errors.As(err, &pe) {
		return err
	}
	if op == "" {
		op = cmp.Or(rootOps[pe.Op], pe.Op)
	}
	return &os.PathError{Op: op, Path: name, Err: pe.Err}
}

func (d rootedDisk) Stat(name string) (info fs.FileInfo, err error) {
	err = d.within(statOp(), name, false, func(r *os.Root, rel string) (err error) {
		info, err = r.Stat(rel)
		return err
	})
	return info, err
}

// openFile は、rel を止まらずに開き、通常のファイルかフォルダーでなければ断る（#212）。
//
// 名前付きパイプは、相手（読み手や書き手）がいないと、開くところで待ち続ける。判定（guard）は
// 判定のときに名前付きパイプを断るが、そのあとに差し替えられると、サーバーの側の道具が止まる。
// そこで、Unix では O_NONBLOCK で開き、開いたもの（fstat）で種類を確かめる。読み手のいない
// 名前付きパイプを書き込みで開くと ENXIO になるので、それも同じ理由で断る。
//
// 通常のファイルとフォルダーでは O_NONBLOCK は効かないので、開いたあとに外さない。フォルダーは
// これまでどおり通し、読み書きするときのエラー（is a directory など）を返す（norma と同じ文）。
func openFile(r *os.Root, rel string, flag int, perm fs.FileMode) (*os.File, error) {
	f, err := r.OpenFile(rel, flag|openNoBlock, perm)
	if err != nil {
		if isNoPeer(err) {
			return nil, &os.PathError{Op: "open", Path: rel, Err: errNotRegular}
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() && !fi.IsDir() {
		err = &os.PathError{Op: "open", Path: rel, Err: errNotRegular}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// OpenRegular は、根の中で止まらずに開く（#212）。開いたあとは根を閉じても読める。
func (d rootedDisk) OpenRegular(name string) (fs.File, error) {
	var f *os.File
	err := d.within("open", name, false, func(r *os.Root, rel string) (err error) {
		f, err = openFile(r, rel, os.O_RDONLY, 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	return rootedFile{File: f, name: name}, nil
}

// rootedFile は、読むときのエラーのパスを、根からの相対パスではなく name にする（os.Root の
// ReadFile を asNamed で直していたときと同じ文）。
type rootedFile struct {
	*os.File
	name string
}

func (f rootedFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	return n, asNamed("", f.name, err)
}

// WriteFile は、os.WriteFile と同じく、作るか切り詰めてから書き、閉じるときのエラーも返す。
func (d rootedDisk) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return d.within("open", name, true, func(r *os.Root, rel string) error {
		f, err := openFile(r, rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
		return err
	})
}

func (d rootedDisk) MkdirAll(name string, perm fs.FileMode) error {
	return d.within("mkdir", name, true, func(r *os.Root, rel string) error {
		return r.MkdirAll(rel, perm)
	})
}

// ReadDir は、os.ReadDir と同じく、名前の順に並べて返す。名前付きパイプに差し替えられても
// 止まらないように開く（フォルダーでなければ、一覧するところでエラーになる）。
func (d rootedDisk) ReadDir(name string) (entries []fs.DirEntry, err error) {
	err = d.within("open", name, false, func(r *os.Root, rel string) error {
		f, err := r.OpenFile(rel, os.O_RDONLY|openNoBlock, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		entries, err = f.ReadDir(-1)
		slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
		return err
	})
	return entries, err
}
