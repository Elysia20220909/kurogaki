package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// keyDirEnv は、jwt.key を置くフォルダーを決める環境変数である（RFC 0006）。
//
// 既定の置き場所は、実行ファイルの隣である。コンテナでは、そこはコンテナと一緒に消える。
// jwt.key は保存した秘密の暗号化にも使うので、消えると、保存した API キーが開けなくなる。
// コンテナでは、永続するボリュームをマウントしたフォルダーを、この変数で指す。
const keyDirEnv = "LIMINWALL_KEY_DIR"

const keyFileName = "jwt.key"

// keyDir は、jwt.key を置くフォルダーを返す。変数がなければ baseDir（これまでどおり）。
//
// 変数があるときは、そのフォルダーを作る。そこに jwt.key がまだなく、baseDir にあるときは、
// 写して引き継ぐ（今の鍵を使い続けるので、ログインも保存した秘密もそのまま）。元のファイルは残す。
// data フォルダーの中は断る。data は画面から見え、一部はコマンドを実行する場所にも見える。
func keyDir(getenv func(string) string, baseDir, dataDir string) (string, error) {
	dir := strings.TrimSpace(getenv(keyDirEnv))
	if dir == "" {
		return baseDir, nil
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf(locale.T("%s は絶対パスで指定してください: %s"), keyDirEnv, dir)
	}
	dir = filepath.Clean(dir)
	if absData, err := filepath.Abs(dataDir); err == nil {
		if rel, err := filepath.Rel(absData, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf(locale.T("%s に、data フォルダー（%s）の中は指定できません。data は画面から見えるので、鍵を置きません: %s"), keyDirEnv, absData, dir)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf(locale.T("%s のフォルダーを作れません: %w"), keyDirEnv, err)
	}
	target := filepath.Join(dir, keyFileName)
	if _, err := os.Lstat(target); err == nil {
		return dir, nil // すでに鍵がある。読めるかどうかは、サーバーが確かめる
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf(locale.T("%s を確かめられません: %w"), target, err)
	}
	source := filepath.Join(baseDir, keyFileName)
	if filepath.Clean(baseDir) == dir {
		return dir, nil
	}
	data, err := os.ReadFile(source)
	if errors.Is(err, fs.ErrNotExist) {
		return dir, nil // 引き継ぐ鍵がない。サーバーが新しく作る
	}
	if err != nil {
		return "", fmt.Errorf(locale.T("今の鍵（%s）を読めないので、%s へ引き継げません: %w"), source, dir, err)
	}
	// 一時ファイルに書いてから名前を変える。途中で止まっても、半端な jwt.key は残らない。
	tmp, err := os.CreateTemp(dir, keyFileName+".*.tmp")
	if err != nil {
		return "", fmt.Errorf(locale.T("鍵を %s へ引き継げません: %w"), dir, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		tmp.Close()
		return "", fmt.Errorf(locale.T("鍵を %s へ引き継げません: %w"), dir, err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", fmt.Errorf(locale.T("鍵を %s へ引き継げません: %w"), dir, err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf(locale.T("鍵を %s へ引き継げません: %w"), dir, err)
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return "", fmt.Errorf(locale.T("鍵を %s へ引き継げません: %w"), dir, err)
	}
	log.Printf(locale.T("[config] 今の jwt.key を %s から %s へ引き継ぎました（元のファイルは残しています）"), source, target)
	return dir, nil
}
