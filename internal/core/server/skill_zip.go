package server

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Go の archive/zip は Store(0) と Deflate(8) の 2 つの展開器しか内蔵していないので、ほかの
// 方式に出会うと "zip: unsupported compression algorithm" を返す。圧縮プログラムは
// 既定でない設定で別の方式をよく使うので（7-Zip の bzip2、WinZip の zstd）、ここで
// 純粋な Go で展開できる 2 つを補う。本当に展開できない場合（Deflate64 / LZMA /
// XZ / PPMd / 暗号化ファイル）は、展開する前に日本語の案内を出し、下位のエラーをそのまま
// ユーザーに渡さない。
const (
	zipMethodStore     = 0
	zipMethodDeflate   = 8
	zipMethodDeflate64 = 9
	zipMethodBzip2     = 12
	zipMethodLZMA      = 14
	zipMethodZstdPKW   = 20 // PKWARE が初期に zstd へ割り当てた番号
	zipMethodZstd      = 93
	zipMethodXZ        = 95
	zipMethodJPEG      = 96
	zipMethodWavPack   = 97
	zipMethodPPMd      = 98
	zipMethodAES       = 99
)

var zipMethodNames = map[uint16]string{
	zipMethodStore:     "Store",
	zipMethodDeflate:   "Deflate",
	zipMethodDeflate64: "Deflate64",
	zipMethodBzip2:     "bzip2",
	zipMethodLZMA:      "LZMA",
	zipMethodZstdPKW:   "Zstandard",
	zipMethodZstd:      "Zstandard",
	zipMethodXZ:        "XZ",
	zipMethodJPEG:      "JPEG",
	zipMethodWavPack:   "WavPack",
	zipMethodPPMd:      "PPMd",
	zipMethodAES:       locale.T("AES 暗号化"),
}

// ユーザーに見えるスキルアップロードのエラー応答文言。fsUploadSkill が
// writeErr(400, err.Error()) でそのまま出す（server_mgmt.go）。
var (
	errSkillZipParse       = locale.T("圧縮ファイルを解釈できませんでした(zip 形式にしてください): %w")
	errSkillZipEncrypted   = locale.T("圧縮ファイルが暗号化されています(%s)。暗号化していない zip ファイルをアップロードしてください。")
	errSkillZipUnsupported = locale.T("対応していない圧縮方式です: %s(method %d)、ファイル %s。") +
		locale.T("「保存(Store)」または「Deflate」方式で、圧縮し直してください") +
		locale.T("(7-Zip・WinRAR では圧縮方式を Deflate に選ぶか、OS 標準の圧縮機能またはコマンドラインの zip -r を使ってください)。")
)

func zipMethodName(m uint16) string {
	if n, ok := zipMethodNames[m]; ok {
		return n
	}
	return locale.T("不明")
}

// newSkillZipReader parses an uploaded archive and registers the extra decompressors
// we can support beyond the stdlib's Store/Deflate.
func newSkillZipReader(buf []byte) (*zip.Reader, error) {
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		return nil, fmt.Errorf(errSkillZipParse, err)
	}
	zr.RegisterDecompressor(zipMethodBzip2, func(r io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(r))
	})
	zdec := zstd.ZipDecompressor(zstd.WithDecoderConcurrency(1))
	zr.RegisterDecompressor(zipMethodZstd, zdec)
	zr.RegisterDecompressor(zipMethodZstdPKW, zdec)
	return zr, nil
}

// skillZipEntry pairs a zip entry with its decoded (UTF-8) name — f.Name may hold
// raw GBK bytes, see zipEntryName.
type skillZipEntry struct {
	f    *zip.File
	name string
}

// skillZipEntries lists the archive's real files (no directory entries, no archiver
// junk) with their names decoded to UTF-8.
func skillZipEntries(zr *zip.Reader) ([]skillZipEntry, error) {
	out := make([]skillZipEntry, 0, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := zipEntryName(f)
		if strings.HasPrefix(name, "__MACOSX/") || strings.Contains(name, "/__MACOSX/") ||
			path.Base(name) == ".DS_Store" {
			continue // macOS が圧縮するときに残した残余項目
		}
		clean := name
		for strings.HasPrefix(clean, "./") {
			clean = strings.TrimPrefix(clean, "./")
		}
		if clean == "" || strings.ContainsRune(clean, '\\') || strings.ContainsRune(clean, '\x00') ||
			(len(clean) >= 2 && clean[1] == ':') || !fs.ValidPath(clean) {
			return nil, fmt.Errorf("%s%s", errMgmtSkillZipBadPath, name)
		}
		out = append(out, skillZipEntry{f: f, name: clean})
	}
	return out, nil
}

// zipEntryName returns the entry path as UTF-8. Windows の 7-Zip / WinRAR / ファイルエクスプローラーは
// UTF-8 フラグビットを立てないと、ハングル・中国語のファイル名を GBK で zip に記録し、Go はその
// バイトをそのまま保持する。すると名前は正しい UTF-8 でもなく、パス検証も通らない
// ので、ここで GBK として代替デコードする。
func zipEntryName(f *zip.File) string {
	if utf8.ValidString(f.Name) {
		return f.Name
	}
	if dec, err := simplifiedchinese.GBK.NewDecoder().String(f.Name); err == nil && utf8.ValidString(dec) {
		return dec
	}
	return f.Name
}

// checkSkillZipMethods rejects archives we cannot extract, naming the offending
// entry and method instead of letting f.Open() fail with an opaque English error.
func checkSkillZipMethods(entries []skillZipEntry) error {
	for _, e := range entries {
		if e.f.Flags&0x1 != 0 || e.f.Method == zipMethodAES {
			return fmt.Errorf(errSkillZipEncrypted, e.name)
		}
		switch e.f.Method {
		case zipMethodStore, zipMethodDeflate, zipMethodBzip2, zipMethodZstd, zipMethodZstdPKW:
		default:
			return fmt.Errorf(errSkillZipUnsupported,
				zipMethodName(e.f.Method), e.f.Method, e.name)
		}
	}
	return nil
}
