//go:build !unix

package server

import (
	"io/fs"
	"os"
)

// packArchiveTree packs payloadDir inside an os.Root, which does not follow links out of it. The
// runner (RFC 0004), whose processes can swap entries during the walk, runs on Linux only; see
// task_archive_walk_unix.go for the walk that holds against that.
func packArchiveTree(p *archivePacker, payloadDir string) error {
	root, err := os.OpenRoot(payloadDir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		if err := p.list(); err != nil {
			return err
		}
		if entry.IsDir() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			return p.addDir(name, info)
		}
		if !entry.Type().IsRegular() {
			p.skip(name)
			return nil
		}
		input, err := root.Open(name)
		if err != nil {
			return err
		}
		defer input.Close()
		info, err := input.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			p.skip(name)
			return nil
		}
		return p.addFile(name, input, info)
	})
}
