//go:build linux

package runner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockExecFlag is an internal argv[1] marker used by Serve when exec'ing a
// run-scoped command under Linux Landlock (#202 Option C). Passing it via argv
// rather than an LIMINWALL_* environment variable preserves the zero-Liminwall-env
// invariant inside the runner container.
const landlockExecFlag = "__liminwall_landlock_exec__"

// LandlockExecSupported reports whether os.Executable() dispatches
// MaybeExecLandlock (true in cmd/liminwall and in runner's Linux tests).
var LandlockExecSupported bool

// Linux Landlock ABI constants (linux/landlock.h).
const (
	landlockCreateRulesetVersion uint32 = 1 << 0
	landlockRulePathBeneath      uint32 = 1

	landlockFSExecute    uint64 = 1 << 0
	landlockFSWriteFile  uint64 = 1 << 1
	landlockFSReadFile   uint64 = 1 << 2
	landlockFSReadDir    uint64 = 1 << 3
	landlockFSRemoveDir  uint64 = 1 << 4
	landlockFSRemoveFile uint64 = 1 << 5
	landlockFSMakeChar   uint64 = 1 << 6
	landlockFSMakeDir    uint64 = 1 << 7
	landlockFSMakeReg    uint64 = 1 << 8
	landlockFSMakeSock   uint64 = 1 << 9
	landlockFSMakeFifo   uint64 = 1 << 10
	landlockFSMakeBlock  uint64 = 1 << 11
	landlockFSMakeSym    uint64 = 1 << 12
	landlockFSRefer      uint64 = 1 << 13 // ABI >= 2
	landlockFSTruncate   uint64 = 1 << 14 // ABI >= 3
)

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

// landlockPathBeneathAttr matches the kernel's packed struct
// landlock_path_beneath_attr (__u64 allowed_access; __s32 parent_fd;).
type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
}

// LandlockABI returns the kernel's supported Landlock ABI version, or 0 if
// Landlock is unavailable or blocked by seccomp.
func LandlockABI() int {
	r1, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		uintptr(landlockCreateRulesetVersion),
	)
	if errno != 0 || int(r1) < 1 {
		return 0
	}
	return int(r1)
}

func landlockHandledFS(abi int) uint64 {
	if abi < 1 {
		return 0
	}
	handled := landlockFSExecute |
		landlockFSWriteFile |
		landlockFSReadFile |
		landlockFSReadDir |
		landlockFSRemoveDir |
		landlockFSRemoveFile |
		landlockFSMakeChar |
		landlockFSMakeDir |
		landlockFSMakeReg |
		landlockFSMakeSock |
		landlockFSMakeFifo |
		landlockFSMakeBlock |
		landlockFSMakeSym
	if abi >= 2 {
		handled |= landlockFSRefer
	}
	if abi >= 3 {
		handled |= landlockFSTruncate
	}
	return handled
}

func pathOverlaps(parent, child string) bool {
	if parent == "" || child == "" {
		return false
	}
	pClean := filepath.Clean(parent)
	cClean := filepath.Clean(child)
	if pReal, err := filepath.EvalSymlinks(pClean); err == nil {
		pClean = pReal
	}
	if cReal, err := filepath.EvalSymlinks(cClean); err == nil {
		cClean = cReal
	}
	rel, err := filepath.Rel(pClean, cClean)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func addLandlockPathRule(rulesetFD int, path string, dirMask, fileMask uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	mask := fileMask
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		mask = dirMask
	}
	if mask == 0 {
		return nil
	}
	// Struct landlock_path_beneath_attr is packed (12 bytes: uint64 + int32).
	var buf [12]byte
	*(*uint64)(unsafe.Pointer(&buf[0])) = mask
	*(*int32)(unsafe.Pointer(&buf[8])) = int32(fd)
	_, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFD),
		uintptr(landlockRulePathBeneath),
		uintptr(unsafe.Pointer(&buf[0])),
		0, 0, 0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_add_rule(%s): %w", path, errno)
	}
	return nil
}

// ApplyTaskLandlock restricts the calling OS thread (and any process it execs)
// so that within dataDir only runRoot (plus read-only runner-ca and cmd-output)
// is accessible, while other tasks/sessions and shared write locations (/home/liminwall,
// /tmp) cannot be written or traversed across task boundaries (#202 Option C).
//
// Callers must invoke runtime.LockOSThread() before ApplyTaskLandlock and
// immediately unix.Exec() the target binary on the same thread.
func ApplyTaskLandlock(dataDir, runRoot, binDir string) error {
	abi := LandlockABI()
	if abi < 1 {
		return nil
	}
	handled := landlockHandledFS(abi)
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	r1, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFD := int(r1)
	defer unix.Close(rulesetFD)

	roDirMask := (landlockFSExecute | landlockFSReadFile | landlockFSReadDir) & handled
	roFileMask := (landlockFSExecute | landlockFSReadFile) & handled
	rwDirMask := handled
	rwFileMask := (landlockFSWriteFile | landlockFSReadFile | landlockFSTruncate) & handled

	// 1. This task/session's own work folder (read-write-exec).
	if err := addLandlockPathRule(rulesetFD, runRoot, rwDirMask, rwFileMask); err != nil {
		return err
	}

	// 2. Specific device nodes and PTY/SHM paths (#202: never grant write to whole /dev).
	for _, rwPath := range []string{
		"/dev/null",
		"/dev/zero",
		"/dev/full",
		"/dev/random",
		"/dev/urandom",
		"/dev/tty",
		"/dev/ptmx",
		"/dev/pts",
		"/dev/shm",
	} {
		if err := addLandlockPathRule(rulesetFD, rwPath, rwDirMask, rwFileMask); err != nil {
			return err
		}
	}

	// 3. System paths and read-only shared runner folders.
	roPaths := []string{
		"/usr",
		"/bin",
		"/sbin",
		"/lib",
		"/lib64",
		"/lib32",
		"/etc",
		"/opt",
		"/proc",
		"/sys",
		"/var",
		"/dev", // READ_DIR|READ_FILE only; writes remain restricted to explicit devices above.
		"/app/skills",
		"/app/liminwall",
		"/home/liminwall",
	}
	if dataDir != "" {
		roPaths = append(roPaths,
			filepath.Join(dataDir, "runner-ca"),
			filepath.Join(dataDir, "cmd-output"),
		)
	}
	// Allow read-only access to /tmp only when dataDir itself does not live under /tmp
	// (container dataDir is /app/data; unit tests put temp dataDirs inside /tmp).
	if !pathOverlaps("/tmp", dataDir) && !pathOverlaps("/tmp", runRoot) {
		roPaths = append(roPaths, "/tmp")
	}
	// Follow /etc/resolv.conf when it symlinks into /run (e.g. systemd-resolved).
	if resolved, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && resolved != "/etc/resolv.conf" {
		roPaths = append(roPaths, resolved)
	}
	// Ensure the resolved target executable's directory is readable/executable if outside dataDir.
	if binDir != "" && !pathOverlaps(dataDir, binDir) && !pathOverlaps(binDir, dataDir) {
		roPaths = append(roPaths, binDir)
	}

	for _, roPath := range roPaths {
		if err := addLandlockPathRule(rulesetFD, roPath, roDirMask, roFileMask); err != nil {
			return err
		}
	}

	// Ensure PR_SET_NO_NEW_PRIVS is set (already 1 in container; required by Landlock).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

// MaybeExecLandlock executes the internal Landlock + optional SECCOMP_RET_USER_NOTIF
// helper if args[1] matches landlockExecFlag. It returns false when args is a normal
// invocation. When it returns true, the caller should exit with exitNoRunner (a
// successful invocation replaces the process via unix.Exec and never returns).
func MaybeExecLandlock(args []string) bool {
	if len(args) < 6 || args[1] != landlockExecFlag {
		return false
	}
	sep := -1
	for i := 4; i < len(args); i++ {
		if args[i] == "--" {
			sep = i
			break
		}
	}
	if sep < 4 || sep+1 >= len(args) {
		return false
	}
	dataDir := args[2]
	runRoot := args[3]
	seccompFD := -1
	for _, opt := range args[4:sep] {
		if rawFD, ok := strings.CutPrefix(opt, seccompOptionPrefix); ok {
			if fd, err := strconv.Atoi(rawFD); err == nil && fd >= 3 {
				seccompFD = fd
			}
		}
	}
	cmdArgs := args[sep+1:]
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "【Liminwall】Landlock 実行補助の引数が不足しています。")
		return true
	}
	binPath, err := exec.LookPath(cmdArgs[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "【Liminwall】コマンドを見つけられません（%s）: %v\n", cmdArgs[0], err)
		return true
	}
	if abs, err := filepath.Abs(binPath); err == nil {
		binPath = abs
	}
	runtime.LockOSThread()
	if seccompFD >= 3 {
		// Install optional observational seccomp user_notif filter and hand off the
		// listener FD before applying Landlock or exec'ing the target command.
		installSeccompNotifyAndHandOff(seccompFD)
	}
	if runRoot != "" {
		if err := ApplyTaskLandlock(dataDir, runRoot, filepath.Dir(binPath)); err != nil {
			fmt.Fprintf(os.Stderr, "【Liminwall】Landlock 隔離を適用できません（fail-closed）: %v\n", err)
			return true
		}
	}
	if err := unix.Exec(binPath, cmdArgs, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "【Liminwall】Landlock 下でコマンドを起動できません: %v\n", err)
	}
	return true
}
