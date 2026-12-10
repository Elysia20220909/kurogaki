//go:build !windows

package launcher

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openDirNoFollow opens a directory without following a symlink at the final
// path component, pinning its inode for the duration of container creation and
// start so post-start os.SameFile checks can detect bind-window directory swaps.
func openDirNoFollow(path string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, ErrSymlinkPath
		}
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.IsDir() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("launcher: %s is not a directory", path)
	}
	return f, fi, nil
}
