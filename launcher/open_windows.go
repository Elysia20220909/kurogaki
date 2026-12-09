//go:build windows

package launcher

import (
	"fmt"
	"os"
)

// openDirNoFollow verifies path via os.Lstat on Windows and eagerly forces Go's
// lazy volume/file-index lookup via os.SameFile(fi, fi) at pin time, without
// keeping an open NTFS handle across container creation.
func openDirNoFollow(path string) (*os.File, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, ErrSymlinkPath
	}
	if !fi.IsDir() {
		return nil, nil, fmt.Errorf("launcher: %s is not a directory", path)
	}
	if !os.SameFile(fi, fi) {
		return nil, nil, fmt.Errorf("launcher: failed to resolve directory identity for %s", path)
	}
	return nil, fi, nil
}
