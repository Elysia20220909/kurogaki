//go:build !windows

package guard

import "path/filepath"

func evalSymlinks(p string) (string, error) {
	return filepath.EvalSymlinks(p)
}
