//go:build unix

package server

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"

	"golang.org/x/sys/unix"
)

// archiveReadBatch is how many entries of a folder the walk reads at a time, so that a folder
// with a huge listing is never held whole (archivePacker.list bounds the total).
const archiveReadBatch = 256

// packArchiveTree packs payloadDir without following a link or reopening a path. Each entry is
// opened relative to its parent's descriptor, with O_NOFOLLOW (a link fails to open, wherever it
// points) and O_NONBLOCK (a named pipe opens at once), and is taken for what fstat says the opened
// file is. The payload folder itself is the server's own (data/archives), so it is opened by path.
func packArchiveTree(p *archivePacker, payloadDir string) error {
	dir, err := os.Open(payloadDir)
	if err != nil {
		return err
	}
	return packArchiveDir(p, dir, "")
}

// packArchiveDir packs the entries of dir under prefix, in the folder's own order, and closes dir.
func packArchiveDir(p *archivePacker, dir *os.File, prefix string) error {
	defer dir.Close()
	// Some filesystems list a name twice when it is recreated during the listing; restore would
	// refuse the second entry.
	seen := map[string]struct{}{}
	for {
		entries, readErr := dir.ReadDir(archiveReadBatch)
		for _, entry := range entries {
			if err := p.list(); err != nil {
				return err
			}
			if _, dup := seen[entry.Name()]; dup {
				continue
			}
			seen[entry.Name()] = struct{}{}
			if err := packArchiveEntry(p, dir, prefix, entry); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

func packArchiveEntry(p *archivePacker, dir *os.File, prefix string, entry fs.DirEntry) error {
	name := path.Join(prefix, entry.Name())
	if entry.Type()&^fs.ModeDir != 0 { // listed as a link, a pipe, a socket or a device
		p.skip(name)
		return nil
	}
	file, info, err := openArchiveEntry(dir, entry.Name())
	switch {
	case err != nil:
		return err
	case file == nil:
		p.skip(name)
		return nil
	case info.IsDir():
		if err := p.addDir(name, info); err != nil {
			file.Close()
			return err
		}
		return packArchiveDir(p, file, name)
	default:
		err := p.addFile(name, file, info)
		file.Close()
		return err
	}
}

// openArchiveEntry opens name in dir, without following a link or blocking on a pipe, and returns
// it with its fstat. It returns a nil file for what the package cannot hold: a link, a pipe, a
// socket or a device, whatever the listing said.
func openArchiveEntry(dir *os.File, name string) (*os.File, fs.FileInfo, error) {
	var fd int
	var err error
	for {
		fd, err = unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	switch err {
	case nil:
	case unix.ELOOP, unix.EMLINK, unix.ENXIO: // a link (EMLINK on FreeBSD), a socket
		return nil, nil, nil
	default:
		return nil, nil, &os.PathError{Op: "openat", Path: path.Join(dir.Name(), name), Err: err}
	}
	file := os.NewFile(uintptr(fd), path.Join(dir.Name(), name))
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		file.Close()
		return nil, nil, nil
	}
	return file, info, nil
}
