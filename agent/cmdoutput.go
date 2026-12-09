package agent

import "path/filepath"

// Large tool output spills to a file (norma's tool.Capture), written by this process, following
// links. Once commands run in the runner (RFC 0004), the runner can write in the run folders under
// data/tasks and data/sessions, and so could plant a link there that makes this process overwrite
// its own files (jwt.key, the config). SetCmdOutputRoot moves the spill to data/cmd-output, which
// the runner sees read-only, at the run folder's place relative to the data dir.
var cmdOutputData, cmdOutputRoot string

// CmdOutputRoot is where large tool output goes once commands run in the runner.
func CmdOutputRoot(dataDir string) string { return filepath.Join(dataDir, "cmd-output") }

// SetCmdOutputRoot moves the spill of every run folder under dataDir to CmdOutputRoot. Call it
// before any agent runs.
func SetCmdOutputRoot(dataDir string) error {
	data, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	cmdOutputData, cmdOutputRoot = data, CmdOutputRoot(data)
	return nil
}

// CmdOutDir is the spill dir for a run folder; "" turns the spill off (norma then keeps the head
// and the tail of the output).
func CmdOutDir(dir string) string {
	if cmdOutputRoot == "" {
		return filepath.Join(dir, "cmd-output")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	rel, err := filepath.Rel(cmdOutputData, abs)
	if err != nil || !filepath.IsLocal(rel) {
		return "" // not a folder the runner can be kept out of
	}
	return filepath.Join(cmdOutputRoot, rel)
}
