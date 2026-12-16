package filetools

import (
	"fmt"
	"io"
	"io/fs"
	"os"
)

// maxFileBytes は、ファイルの道具（Grep は #230、Read・Edit・MultiEdit は #231）が読む
// ファイルの大きさの上限である。これより大きいファイルは、読まずに断る。
//
// norma の道具は、ファイルの大きさを確かめずに、見かけの大きさのぶんを一度に確保して読む
// （os.ReadFile）。ランナーは、作業用フォルダーに、ディスクを使わない疎なファイル（truncate -s 16T）
// を置けるので、それを読ませると確保に失敗し、サーバーのプロセスごと落ちる（Go の確保の失敗は
// recover できない）。アーカイブで同じ手口を断った #98 と同じく、読む量に上限を置く。
//
// 値は 128 MiB にする。サーバーがエージェントに読ませるために作業用フォルダーへ置くファイルで
// いちばん大きいのは、チャットの添付（server の maxChatUpload、1 回の送信で 128 MiB まで）である。
// norma の道具が書くファイル（バックグラウンドのタスクの出力は 50 MiB まで、WebFetch は 2 MiB まで）
// も、これより小さい。Edit・MultiEdit は、上限ちょうどのファイルで、読んだ中身・文字列・置き換えた
// 結果・書き戻す中身で、およそ 4 倍（512 MiB）を確保する（推測）。Read は、範囲の行だけを持つので、
// ファイルの大きさに比例して確保しない。Grep は、1 度に 1 つのファイルだけを持つ。
const maxFileBytes = 128 << 20

// errFileTooLarge は、maxFileBytes を超えるファイルを断るときの理由である。エージェントが読むので、
// 道具の出力（"Error reading <path>: read <abs path>: <理由>"）の形で、上限と、代わりの読み方を
// 伝える。norma には同じ場面の文がないので、新しく足した。
type errFileTooLarge struct{ limit int64 }

func (e errFileTooLarge) Error() string {
	return fmt.Sprintf("file is larger than the file tools' size limit (%d bytes); inspect it in parts with a shell command such as head, tail or sed -n", e.limit)
}

// openWithin は、name を読むために開き、開いたファイルの大きさ（fstat）が limit を超えていれば、
// 読まずに断る。返すものは、limit を超えて読もうとすると断る（開いたあとに伸ばされても、limit
// より多くは読まない）。size は、開いたときの大きさである（わからなければ 0）。
//
// 疎なファイルも、見かけの大きさで比べる。ディスクを使っていなくても、読めばその大きさの中身
// （0 のバイト）が返るためである。
func openWithin(d disk, name string, limit int64) (r io.ReadCloser, size int64, err error) {
	f, err := d.OpenRegular(name)
	if err != nil {
		return nil, 0, err
	}
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
		size = info.Size()
	}
	if size > limit {
		f.Close()
		return nil, 0, tooLarge(name, limit)
	}
	return &limitedFile{File: f, name: name, limit: limit, left: limit}, size, nil
}

func tooLarge(name string, limit int64) error {
	return &os.PathError{Op: "read", Path: name, Err: errFileTooLarge{limit}}
}

// limitedFile は、limit バイトまで読み、それより多く読もうとすると errFileTooLarge で断る。
type limitedFile struct {
	fs.File
	name        string
	limit, left int64
}

func (l *limitedFile) Read(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		p = p[:l.left+1] // 1 バイト多く読めたら、limit を超えている
	}
	n, err := l.File.Read(p)
	if int64(n) > l.left {
		return 0, tooLarge(l.name, l.limit)
	}
	l.left -= int64(n)
	return n, err
}

// readFile は、os.ReadFile と同じく、終わりまで読んで返す。ただし、maxFileBytes を超える
// ファイルは、読まずに断る。
func readFile(d disk, name string) ([]byte, error) {
	return readFileWithin(d, name, maxFileBytes)
}

// readFileWithin は、上限を limit にした readFile である。テストが小さな上限で確かめるために分ける。
// 本番は、いつも maxFileBytes を渡す。
func readFileWithin(d disk, name string, limit int64) ([]byte, error) {
	r, size, err := openWithin(d, name, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	// os.ReadFile と同じく、開いたときの大きさより 1 バイト多く用意する（終わりを 1 回で読めるように）。
	data := make([]byte, 0, max(size, 511)+1)
	for {
		n, err := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			return nil, err
		}
		if len(data) >= cap(data) {
			data = append(data, 0)[:len(data)]
		}
	}
}
