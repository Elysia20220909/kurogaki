package runner

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// HomeDirName is the folder, inside a run's work folder, that the run's commands get as HOME
// (their TMPDIR is its "tmp"). A run is a task (data/tasks/<id>, shared by the task's agents) or
// a chat session (data/sessions/<id>).
//
// The image's HOME (/home/liminwall) and /tmp are shared by every run, so a file one command leaves
// there (~/.gitconfig, ~/.npmrc, Python's user site, ...) is picked up by the commands of other
// tasks. A HOME inside the run's own folder keeps that to the run, and goes away with the run's
// files (RFC 0004, #175).
const HomeDirName = ".liminwall-home"

// runFolders are the folders of the data dir whose children are one run each.
var runFolders = []string{"tasks", "sessions"}

// homeRedirects are variables that point a tool's per-user files, or a file it runs at every
// start, somewhere other than HOME. A command with a run's HOME does not inherit them from the
// runner, so that those files follow HOME.
var homeRedirects = map[string]bool{
	"XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true, "XDG_DATA_HOME": true, "XDG_STATE_HOME": true,
	"PYTHONUSERBASE": true, "PYTHONSTARTUP": true, "PIP_CONFIG_FILE": true,
	"GIT_CONFIG_GLOBAL": true, "NPM_CONFIG_USERCONFIG": true, "CURL_HOME": true, "GNUPGHOME": true,
	"BASH_ENV": true, "ENV": true,
}

// CheckDataDir reports an error unless dataDir holds the run folders. The runner checks it once,
// when it starts: with a data dir that is not the server's, no command would be in a run's folder
// and every command would silently get the HOME all runs share.
func CheckDataDir(dataDir string) error {
	for _, name := range runFolders {
		folder := filepath.Join(dataDir, name)
		info, err := os.Stat(folder)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a folder", folder)
		}
	}
	return nil
}

// runHome returns the HOME for a command whose working directory is dir, creating it: the
// HomeDirName folder of the run that dir belongs to. It returns "" when dir is in no run's folder
// (what the server starts from its own directory, such as a stdio MCP server): such a command
// keeps the runner's own HOME.
//
// Commands of every run can write in the runner's folders, so the path is not trusted: the run's
// folder, the HOME and its tmp must be real folders, looked at inside an os.Root opened at the
// mounted folder (data/tasks or data/sessions), which a command cannot replace. A link in their
// place is an error, wherever it points — another run's HOME is as wrong as the shared one.
func runHome(dataDir, dir string) (string, error) {
	if dataDir == "" {
		return "", nil
	}
	rel, err := filepath.Rel(dataDir, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return "", nil
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) < 2 || !slices.Contains(runFolders, parts[0]) {
		return "", nil
	}
	root, err := os.OpenRoot(filepath.Join(dataDir, parts[0]))
	if err != nil {
		return "", err
	}
	defer root.Close()

	run := parts[1]
	if err := realDir(root, run); err != nil {
		return "", err
	}
	home := filepath.Join(run, HomeDirName)
	for _, name := range []string{home, filepath.Join(home, "tmp")} {
		if err := root.Mkdir(name, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		if err := realDir(root, name); err != nil {
			return "", err
		}
	}
	return filepath.Join(dataDir, parts[0], home), nil
}

// realDir reports an error unless name, in root, is a folder itself (not a link to one).
func realDir(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder (%s)", filepath.Join(root.Name(), name), info.Mode().Type())
	}
	return nil
}

// commandEnv is the environment of a command in the runner: the runner's own (base), what the
// relay forwarded and, when the command belongs to a run (home is not ""), the run's HOME and
// TMPDIR in place of any other.
func commandEnv(base, forwarded []string, home string) []string {
	if home == "" {
		return append(slices.Clone(base), forwarded...)
	}
	env := make([]string, 0, len(base)+len(forwarded)+2)
	for _, kv := range slices.Concat(base, forwarded) {
		if k, _, _ := strings.Cut(kv, "="); k == "HOME" || k == "TMPDIR" || homeRedirects[k] {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "HOME="+home, "TMPDIR="+filepath.Join(home, "tmp"))
}
