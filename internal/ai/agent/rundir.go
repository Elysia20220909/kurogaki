package agent

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// RunnerWritableDirs are the folders of the data dir that the runner container mounts read-write
// (docker-compose.runner.yml, RFC 0004). Its processes can plant links there.
var RunnerWritableDirs = []string{"tasks", "sessions", ".tools"}

// OpenRunnerDir creates dir, a folder in one of dataDir's RunnerWritableDirs, and returns a root
// opened at that runner folder with dir's path inside it. The caller closes the root.
//
// The runner can replace any folder below the one it mounts with a link, but not the mounted
// folder itself. os.Root refuses to follow a link out of it, so what the server creates through
// the root lands only where the runner could have put it anyway (RFC 0004).
func OpenRunnerDir(dataDir, dir string) (*os.Root, string, error) {
	rel, err := filepath.Rel(dataDir, dir)
	if err != nil {
		return nil, "", err
	}
	first, rest, _ := strings.Cut(rel, string(filepath.Separator))
	if !filepath.IsLocal(rel) || !slices.Contains(RunnerWritableDirs, first) {
		return nil, "", fmt.Errorf("%s is not in a runner folder of %s", dir, dataDir)
	}
	if rest == "" {
		rest = "."
	}
	// The data dir is not the runner's, so nothing can be planted on the way to its folder.
	folder := filepath.Join(dataDir, first)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, "", err
	}
	if err := root.MkdirAll(rest, 0o755); err != nil {
		root.Close()
		return nil, "", err
	}
	return root, rest, nil
}

// CreateTempIn creates a new file in dir inside root, as os.CreateTemp does: the last "*" in
// pattern becomes a random string, the file is new (O_EXCL) with mode 0600. It returns the file,
// whose Name is its full path, and its path inside root.
func CreateTempIn(root *os.Root, dir, pattern string) (*os.File, string, error) {
	for i := 0; i < len(pattern); i++ {
		if os.IsPathSeparator(pattern[i]) {
			return nil, "", &os.PathError{Op: "createtemp", Path: pattern, Err: os.ErrInvalid}
		}
	}
	prefix, suffix := pattern, ""
	if i := strings.LastIndex(pattern, "*"); i >= 0 {
		prefix, suffix = pattern[:i], pattern[i+1:]
	}
	for try := 0; try < 10000; try++ {
		name := filepath.Join(dir, prefix+strconv.FormatUint(uint64(rand.Uint32()), 10)+suffix)
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return f, name, nil
	}
	return nil, "", &os.PathError{Op: "createtemp", Path: filepath.Join(dir, pattern), Err: os.ErrExist}
}

// mkdirRunnerDir creates dir through OpenRunnerDir, best effort: on failure, the agent's writes
// fail the same way an unwritable working directory would.
func mkdirRunnerDir(dataDir, dir string) {
	if root, _, err := OpenRunnerDir(dataDir, dir); err == nil {
		root.Close()
	}
}
