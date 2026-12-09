//go:build windows

package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// evalSymlinks は Windows でリンク・ディレクトリジャンクション・マウントポイントと大文字小文字を
// カーネル経由（GetFinalPathNameByHandle）で解決する。
//
// 標準の filepath.EvalSymlinks は、正規化のために途中の親フォルダーへ FindFirstFile を呼ぶため、
// C:\Windows\Temp のように一覧取得（FILE_LIST_DIRECTORY）が拒否されている親の下では
// Access is denied で失敗する。また、Go はディレクトリジャンクションを ModeIrregular とみなすため、
// filepath.EvalSymlinks がジャンクションをたどらず範囲の外への抜け道になる。
// desiredAccess=0 と FILE_FLAG_BACKUP_SEMANTICS で開くと、親の一覧権限なしでリパースポイントを
// たどった最終パスを得られる。デバイス名前空間を事前に断り、FILE_TYPE_DISK のみ許すことで
// パイプや DOS デバイスを弾く。
func evalSymlinks(p string) (string, error) {
	if p == "" {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: syscall.EINVAL}
	}
	clean := filepath.FromSlash(p)
	if strings.HasPrefix(clean, `\\.\`) || strings.HasPrefix(clean, `\\?\`) || clean == `\\.` || clean == `\\?` {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: syscall.EINVAL}
	}
	p16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: err}
	}
	h, err := windows.CreateFile(
		p16,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: err}
	}
	defer windows.CloseHandle(h)

	ft, err := windows.GetFileType(h)
	if err != nil {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: err}
	}
	if ft != windows.FILE_TYPE_DISK {
		return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: syscall.EINVAL}
	}

	buf := make([]uint16, 260)
	for attempt := 0; attempt < 4; attempt++ {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: err}
		}
		if n == 0 {
			return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: syscall.EINVAL}
		}
		if int(n) < len(buf) {
			return stripWinFinalPrefix(p, windows.UTF16ToString(buf[:n]))
		}
		buf = make([]uint16, n)
	}
	return "", &os.PathError{Op: "evalsymlinks", Path: p, Err: fmt.Errorf("final path kept growing")}
}

func stripWinFinalPrefix(orig, final string) (string, error) {
	switch {
	case strings.HasPrefix(final, `\\?\UNC\`):
		return `\\` + final[len(`\\?\UNC\`):], nil
	case strings.HasPrefix(final, `\\?\`) && len(final) >= 6 && final[5] == ':':
		return final[len(`\\?\`):], nil
	default:
		return "", &os.PathError{Op: "evalsymlinks", Path: orig, Err: fmt.Errorf("unexpected final path %q", final)}
	}
}
