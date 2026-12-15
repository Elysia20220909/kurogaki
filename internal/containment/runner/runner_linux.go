//go:build linux

package runner

import (
	"bufio"
	"crypto/subtle"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// outputGrace is how long the runner keeps reading a command's output after the command itself
// has exited: a background child that still holds the output open must not hold the reply.
const outputGrace = time.Second

// Install puts this executable first on PATH under the name "bash", so that every "bash" this
// process starts is the relay. cleanup removes it again.
func Install() (cleanup func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "liminwall-relay-")
	if err != nil {
		return nil, err
	}
	if err := os.Symlink(exe, filepath.Join(dir, "bash")); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if err := os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	Installed = true
	return func() { os.RemoveAll(dir) }, nil
}

// Relay is the whole life of the relay process: run args (its own command line, "bash" first)
// in the runner and return the exit code.
func Relay(args []string) int {
	return relay(os.Getenv(AddrVar), args, workDir(), os.Environ(), os.Stdin, os.Stdout, os.Stderr)
}

// Exit codes of the relay itself, in the shell's range for "could not run the command".
const (
	exitNoRunner = 126
	exitLost     = 125
)

func relay(addr string, args []string, dir string, env []string, stdin *os.File, stdout, stderr io.Writer) int {
	if addr == "" {
		fmt.Fprintf(stderr, "【Liminwall】コマンドを実行できません: ランナーが設定されていません（%s）。この構成では、コマンドをサーバーと同じ場所では実行しません。\n", AddrVar)
		return exitNoRunner
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "【Liminwall】コマンドを実行できません: ランナーに接続できません（%v）。\n", err)
		return exitNoRunner
	}
	defer conn.Close()
	enc := gob.NewEncoder(conn)
	var mu sync.Mutex
	send := func(m msg) error {
		mu.Lock()
		defer mu.Unlock()
		return enc.Encode(m)
	}

	var token string
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == TokenVar {
			token = strings.TrimSpace(v)
		}
	}
	start := msg{Kind: kStart, Token: token, Args: args, Dir: dir, Env: forwardEnv(env)}
	fd := int(stdin.Fd())
	if old, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		// A terminal: the runner opens one for the command, and this one only carries bytes.
		raw := *old
		raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
		raw.Oflag &^= unix.OPOST
		raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
		raw.Cflag = raw.Cflag&^(unix.CSIZE|unix.PARENB) | unix.CS8
		raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err == nil {
			defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
		}
		start.TTY = true
		size := func() (rows, cols uint16) {
			if ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); err == nil {
				return ws.Row, ws.Col
			}
			return 0, 0
		}
		start.Rows, start.Cols = size()
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, unix.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for range winch {
				rows, cols := size()
				send(msg{Kind: kResize, Rows: rows, Cols: cols})
			}
		}()
	}
	if err := send(start); err != nil {
		fmt.Fprintf(stderr, "【Liminwall】コマンドを実行できません: ランナーへ送れません（%v）。\n", err)
		return exitNoRunner
	}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := stdin.Read(buf)
			if n > 0 && send(msg{Kind: kStdin, Data: buf[:n]}) != nil {
				return
			}
			if err != nil {
				send(msg{Kind: kStdinEOF})
				return
			}
		}
	}()
	dec := gob.NewDecoder(conn)
	for {
		var m msg
		if err := dec.Decode(&m); err != nil {
			fmt.Fprintf(stderr, "\n【Liminwall】ランナーとの接続が切れました（%v）。\n", err)
			return exitLost
		}
		switch m.Kind {
		case kStdout:
			stdout.Write(m.Data)
		case kStderr:
			stderr.Write(m.Data)
		case kExit:
			return m.Code
		}
	}
}

// runnerState tracks active process groups (PGIDs) and LEVEL 5 ABSOLUTE ICE
// lockdown status across all connections served by Serve.
type runnerState struct {
	mu           sync.Mutex
	lockdownFile string
	lockedDown   bool
	active       map[int]string // pgid -> command working directory
}

func newRunnerState(lockdownFile string) *runnerState {
	st := &runnerState{
		lockdownFile: lockdownFile,
		active:       map[int]string{},
	}
	if lockdownFile != "" {
		// Fail closed: if the persistent marker exists or cannot be stat'd,
		// start in lockdown until explicit human recovery clears it.
		if _, err := os.Stat(lockdownFile); err == nil {
			st.lockedDown = true
			log.Printf("[runner-ice] startup detected persistent ABSOLUTE ICE lockdown marker (%s); refusing spawns until unlocked", lockdownFile)
		} else if !errors.Is(err, fs.ErrNotExist) {
			st.lockedDown = true
			log.Printf("[runner-ice] startup failed closed: cannot stat lockdown marker %s (%v); refusing spawns until unlocked", lockdownFile, err)
		}
	}
	return st
}

func writeLockdownMarker(path string) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".liminwall-runner-ice-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	payload := fmt.Sprintf("{\"active\":true,\"locked_at\":%q}\n", time.Now().UTC().Format(time.RFC3339Nano))
	if _, err := tmp.WriteString(payload); err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func (st *runnerState) markerActive() bool {
	if st.lockdownFile == "" {
		return false
	}
	_, err := os.Stat(st.lockdownFile)
	// Fail closed: marker present OR unexpected stat error both keep runner locked.
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

func (st *runnerState) isLockedDown() bool {
	st.mu.Lock()
	locked := st.lockedDown
	st.mu.Unlock()
	return locked || st.markerActive()
}

// register atomically checks lockdown status and records pgid. Returning false
// means ABSOLUTE ICE engaged concurrently and the caller must SIGKILL -pgid immediately.
func (st *runnerState) register(pgid int, dir string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lockedDown || st.markerActive() {
		return false
	}
	st.active[pgid] = dir
	return true
}

func (st *runnerState) unregister(pgid int) {
	st.mu.Lock()
	delete(st.active, pgid)
	st.mu.Unlock()
}

// The runner is a child subreaper (#249, ServeWithLockdownFile): a process that a command leaves
// behind, by setsid, a double fork or plain "cmd &", reparents to the runner when its parent
// exits, instead of leaving the runner's tree for the container's init. That keeps such processes
// findable for the kills below, and makes their exit status the runner's to collect (reapOrphans).

// scanProcEntries reads pid, parent, group and state of every process from /proc/<pid>/stat.
// Processes that exit while it reads are skipped.
func scanProcEntries() ([]procEntry, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	entries := make([]procEntry, 0, len(dirs))
	for _, d := range dirs {
		name := d.Name()
		if !d.IsDir() || name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		raw, err := os.ReadFile("/proc/" + name + "/stat")
		if err != nil {
			continue
		}
		if e, ok := parseProcStat(string(raw)); ok {
			entries = append(entries, e)
		}
	}
	return entries, nil
}

// cwdIn returns an adopt function for planEscapedKill that accepts a process whose working
// directory is targetDir or lies under it.
func cwdIn(targetDir string) func(pid int) bool {
	return func(pid int) bool {
		cwd, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/cwd")
		return err == nil && DirMatchesTarget(cwd, targetDir)
	}
}

// freezeRounds bounds how many times killVictims reads /proc again to stop what the previous
// round had not yet seen. Each round stops a whole generation, so a tree that does not keep
// changing its session faster than one /proc read settles in two or three rounds.
const freezeRounds = 32

// killVictims stops the victims' process groups and every process planEscapedKill attributes to
// them, and returns how many groups and attributed processes it signalled.
//
// It freezes before it kills (#249). One /proc read followed by SIGKILL would miss a child that an
// attributed process forks between the read and the signal: once its parent dies, the child
// reparents to the runner and no longer descends from a victim. So it first SIGSTOPs the victims'
// groups, then reads /proc, SIGSTOPs every attributed group and process that is not stopped yet,
// and reads again, until a round finds nothing new (at most freezeRounds rounds). A stopped
// process neither forks nor exits, so the parent links stay intact for the next read, even for a
// lost connection where adopted orphans are not attributed. Only then does it SIGKILL everything it
// stopped. Without /proc it still kills the victims' groups.
func killVictims(victims, others []int, adopt func(pid int) bool) int {
	selfPID, selfPgrp := os.Getpid(), syscall.Getpgrp()
	for _, pgid := range victims {
		_ = syscall.Kill(-pgid, syscall.SIGSTOP)
		_ = syscall.Kill(pgid, syscall.SIGSTOP) // the root, should it have left its own group
	}
	stoppedPIDs := map[int]bool{}
	stoppedGroups := map[int]bool{}
	settled := false
	for round := 0; round < freezeRounds; round++ {
		entries, err := scanProcEntries()
		if err != nil {
			log.Printf("[runner] cannot read /proc (%v); signalling only the process groups found so far, other escaped descendants are not stopped", err)
			settled = true
			break
		}
		plan := planEscapedKill(entries, selfPID, selfPgrp, victims, others, adopt)
		fresh := false
		for _, pgrp := range plan.groups {
			if !stoppedGroups[pgrp] {
				stoppedGroups[pgrp] = true
				fresh = true
				_ = syscall.Kill(-pgrp, syscall.SIGSTOP)
			}
		}
		for _, pid := range plan.pids {
			if !stoppedPIDs[pid] {
				stoppedPIDs[pid] = true
				fresh = true
				_ = syscall.Kill(pid, syscall.SIGSTOP)
			}
		}
		if !fresh {
			settled = true
			break
		}
	}
	if !settled {
		log.Printf("[runner] the attributed processes kept changing for %d /proc reads; killing what was stopped, a process that kept leaving its session may remain", freezeRounds)
	}
	// Kill every group and process stopped above, also one a later round no longer listed: a
	// process left stopped would stay forever.
	for _, pgid := range victims {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		_ = syscall.Kill(pgid, syscall.SIGKILL)
	}
	for pgrp := range stoppedGroups {
		_ = syscall.Kill(-pgrp, syscall.SIGKILL)
	}
	for pid := range stoppedPIDs {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return len(victims) + len(stoppedPIDs)
}

// killDir stops the commands started in targetDir or under it (BLACK ICE for one task): their
// process groups, their descendants that left those groups, and the orphans the runner adopted
// whose working directory is there. Nothing in the tree of a command running elsewhere is touched.
func (st *runnerState) killDir(targetDir string) int {
	st.mu.Lock()
	var victims, others []int
	for pgid, dir := range st.active {
		if DirMatchesTarget(dir, targetDir) {
			victims = append(victims, pgid)
		} else {
			others = append(others, pgid)
		}
	}
	st.mu.Unlock()
	return killVictims(victims, others, cwdIn(targetDir))
}

// killCommand stops one command whose server side has gone: its group and its descendants, but
// not the orphans the runner adopted, which carry no mark of which command left them.
func (st *runnerState) killCommand(pgid int) {
	st.mu.Lock()
	others := make([]int, 0, len(st.active))
	for other := range st.active {
		if other != pgid {
			others = append(others, other)
		}
	}
	st.mu.Unlock()
	killVictims([]int{pgid}, others, nil)
}

func (st *runnerState) lockdownAll() int {
	st.mu.Lock()
	st.lockedDown = true
	lockFile := st.lockdownFile
	victims := make([]int, 0, len(st.active))
	for pgid := range st.active {
		victims = append(victims, pgid)
	}
	st.mu.Unlock()
	if lockFile != "" {
		if err := writeLockdownMarker(lockFile); err != nil && !errors.Is(err, syscall.EROFS) && !errors.Is(err, fs.ErrPermission) {
			log.Printf("[runner-ice] persistent lockdown marker write warning (%s): %v", lockFile, err)
		}
	}
	// Lockdown stops everything the runner started, adopted orphans included.
	return killVictims(victims, nil, func(int) bool { return true })
}

// orphans tracks the commands' own child processes, so that reaping adopted orphans never takes
// the exit status a command's Wait is waiting for. It is process-wide, like the subreaper flag:
// every Serve in the process shares it. The runner process starts children only in handle.
var orphans = struct {
	start sync.Once
	spawn sync.RWMutex // held shared while a command starts, exclusively while reaping
	mu    sync.Mutex
	owned map[int]bool // pids of started commands whose Wait has not returned
}{owned: map[int]bool{}}

func ownChild(pid int) {
	orphans.mu.Lock()
	orphans.owned[pid] = true
	orphans.mu.Unlock()
}

func disownChild(pid int) {
	orphans.mu.Lock()
	delete(orphans.owned, pid)
	orphans.mu.Unlock()
}

// startOrphanReaper reaps adopted orphans on every SIGCHLD, and every few seconds in case one was
// missed. Without it every orphan that exits stays a zombie in the runner and holds its pid.
func startOrphanReaper() {
	orphans.start.Do(func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGCHLD)
		go func() {
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-sig:
				case <-tick.C:
				}
				reapOrphans()
			}
		}()
	})
}

func reapOrphans() {
	orphans.spawn.Lock() // no command is between its start and ownChild
	defer orphans.spawn.Unlock()
	entries, err := scanProcEntries()
	if err != nil {
		log.Printf("[runner] cannot read /proc to reap adopted orphans: %v", err)
		return
	}
	orphans.mu.Lock()
	zombies := orphanZombies(entries, os.Getpid(), orphans.owned)
	orphans.mu.Unlock()
	for _, pid := range zombies {
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
	}
}

func (st *runnerState) unlock() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lockdownFile != "" {
		if err := os.Remove(st.lockdownFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			// On a read-only mount owned by the server, the server removes the
			// marker before calling Unlock; fail closed if the marker still exists.
			if (errors.Is(err, syscall.EROFS) || errors.Is(err, fs.ErrPermission)) && !st.markerActive() {
				st.lockedDown = false
				return nil
			}
			log.Printf("[runner-ice] cannot clear persistent lockdown marker (%s): %v", st.lockdownFile, err)
			return err
		}
	}
	st.lockedDown = false
	return nil
}

// Serve runs the commands that arrive on ln, one per connection, until ln is closed. dataDir is
// the data dir as the runner sees it: a command started in a run's folder there gets that run's
// own HOME (runHome); "" leaves every command the runner's HOME.
//
// There is no authentication: the listener belongs on the sandbox network, where only the
// server and the runner itself are, and a command inside the runner gains nothing by asking
// the runner to run a command.
func Serve(ln net.Listener, dataDir string) error {
	return ServeWithLockdownFile(ln, dataDir, ResolveLockdownFile())
}

func isSelfOrLoopbackPeer(remote net.Addr) bool {
	if remote == nil {
		return true
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		// Fail closed when local interface addresses cannot be read.
		return true
	}
	for _, a := range addrs {
		var localIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			localIP = v.IP
		case *net.IPAddr:
			localIP = v.IP
		}
		if localIP != nil && localIP.Equal(ip) {
			return true
		}
	}
	return false
}

// ServeWithLockdownFile is Serve with an explicit persistent/read-only lockdown
// marker path (used by `liminwall runner -lockdown-file` so no LIMINWALL_* env vars
// are needed inside the runner container).
func ServeWithLockdownFile(ln net.Listener, dataDir, lockdownFile string) error {
	return ServeWithOptions(ln, dataDir, ServeOptions{LockdownFile: lockdownFile})
}

// ServeWithOptions starts the runner listener with explicit lockdown, peer,
// token, and Landlock options (#202 / #245 / #249).
func ServeWithOptions(ln net.Listener, dataDir string, opts ServeOptions) error {
	// Become a child subreaper (#249), so that what a command leaves behind stays in the runner's
	// tree where the kills can find it. Fail closed: without it, BLACK ICE and lockdown would
	// silently miss every process that left its command's group.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("runner: cannot become a child subreaper (PR_SET_CHILD_SUBREAPER): %w", err)
	}
	startOrphanReaper()
	st := newRunnerState(opts.LockdownFile)
	hub := newEventHub()
	dedup := NewObserveDeduper(15 * time.Second)
	stopObs := make(chan struct{})
	defer close(stopObs)
	startProcessObserver(stopObs, st, dataDir, hub, dedup, opts.ObserveInterval)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleWithOptions(stopObs, conn, dataDir, st, hub, dedup, opts)
	}
}

func handle(conn net.Conn, dataDir string, st *runnerState) {
	handleWithOptions(nil, conn, dataDir, st, nil, nil, ServeOptions{})
}

func handleWithOptions(stopObs <-chan struct{}, conn net.Conn, dataDir string, st *runnerState, hub *eventHub, dedup *ObserveDeduper, opts ServeOptions) {
	defer conn.Close()
	if opts.RejectSelfPeer && isSelfOrLoopbackPeer(conn.RemoteAddr()) {
		log.Printf("[runner] rejected self/loopback relay connection from %v (#202)", conn.RemoteAddr())
		return
	}
	bw := bufio.NewWriter(conn)
	dec, enc := gob.NewDecoder(conn), gob.NewEncoder(bw)
	var mu sync.Mutex
	send := func(m msg) error {
		mu.Lock()
		defer mu.Unlock()
		if err := enc.Encode(m); err != nil {
			return err
		}
		return bw.Flush()
	}
	out := func(kind byte) io.Writer {
		return writerFunc(func(p []byte) (int, error) { return len(p), send(msg{Kind: kind, Data: p}) })
	}
	var h msg
	if err := dec.Decode(&h); err != nil {
		return
	}
	if opts.Token != "" && subtle.ConstantTimeCompare([]byte(h.Token), []byte(opts.Token)) != 1 {
		log.Printf("[runner] rejected unauthenticated relay frame (kind=%d, peer=%v)", h.Kind, conn.RemoteAddr())
		if h.Kind == kStart {
			_ = send(msg{Kind: kStderr, Data: []byte("【Liminwall】ランナー認証に失敗したためコマンド実行を拒否しました。\n")})
			_ = send(msg{Kind: kExit, Code: exitNoRunner})
		}
		return
	}
	switch h.Kind {
	case kKillDir:
		killed := st.killDir(h.Dir)
		_ = send(msg{Kind: kAck, Code: killed})
		return
	case kKillAll:
		killed := st.lockdownAll()
		_ = send(msg{Kind: kAck, Code: killed})
		return
	case kUnlock:
		code := 0
		if err := st.unlock(); err != nil {
			code = -1
		}
		_ = send(msg{Kind: kAck, Code: code})
		return
	case kStatus:
		code := 0
		if st.isLockedDown() {
			code = 1
		}
		_ = send(msg{Kind: kAck, Code: code})
		return
	case kWatch:
		if hub == nil {
			_ = send(msg{Kind: kAck, Code: -1})
			return
		}
		if err := send(msg{Kind: kAck, Code: 0}); err != nil {
			return
		}
		ch := hub.subscribe()
		defer hub.unsubscribe(ch)
		closed := make(chan struct{})
		go func() {
			// Detect peer disconnect promptly.
			var discard msg
			_ = dec.Decode(&discard)
			close(closed)
		}()
		for {
			select {
			case <-closed:
				return
			case ev := <-ch:
				evCopy := ev
				if err := send(msg{Kind: kEvent, Event: &evCopy}); err != nil {
					return
				}
			}
		}
	case kStart:
		if len(h.Args) == 0 {
			return
		}
	default:
		return
	}
	if st.isLockedDown() {
		send(msg{Kind: kStderr, Data: []byte("【LIMINWALL ICE】ABSOLUTE ICE 緊急封鎖中のため、ランナーでのコマンド実行を拒否しました。\n")})
		send(msg{Kind: kExit, Code: exitNoRunner})
		return
	}
	// A run's command never falls back to the HOME every run shares: a command can make this fail
	// (a link in the HOME's place), and the fallback would be the very thing the link was after.
	home, err := runHome(dataDir, h.Dir)
	if err != nil {
		send(msg{Kind: kStderr, Data: []byte("【Liminwall】コマンドを実行できません: この実行の HOME（作業用フォルダーの " + HomeDirName + "）を用意できません（" + err.Error() + "）。ほかの実行と共有する HOME では実行しません。\n")})
		send(msg{Kind: kExit, Code: exitNoRunner})
		return
	}
	var (
		cmd           *exec.Cmd
		parentSock    = -1
		childSockFile *os.File
	)
	taskID := TaskIDFromDir(dataDir, h.Dir)
	useLandlock := home != "" && !opts.DisableLandlock && LandlockABI() >= 1
	useSeccomp := taskID > 0 && hub != nil && !opts.DisableSeccompNotify && SeccompNotifySupported()

	if LandlockExecSupported && (useLandlock || useSeccomp) {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			send(msg{Kind: kStderr, Data: []byte("【Liminwall】Landlock 実行補助のバイナリを解決できません: " + exeErr.Error() + "\n")})
			send(msg{Kind: kExit, Code: exitNoRunner})
			return
		}
		runRoot := ""
		if useLandlock {
			runRoot = filepath.Dir(home)
		}
		llArgs := make([]string, 0, 5+len(h.Args))
		llArgs = append(llArgs, landlockExecFlag, dataDir, runRoot)
		if useSeccomp {
			if fds, spErr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0); spErr == nil {
				parentSock = fds[0]
				childSockFile = os.NewFile(uintptr(fds[1]), "seccomp-handoff")
				llArgs = append(llArgs, seccompOptionPrefix+"3")
			}
		}
		llArgs = append(llArgs, "--")
		llArgs = append(llArgs, h.Args...)
		cmd = exec.Command(exe, llArgs...)
		if childSockFile != nil {
			cmd.ExtraFiles = []*os.File{childSockFile}
		}
	} else {
		cmd = exec.Command(h.Args[0], h.Args[1:]...)
	}
	cmd.Dir = h.Dir
	cmd.Env = commandEnv(os.Environ(), h.Env, home)

	var (
		stdin io.WriteCloser
		ptmx  *os.File
		wait  = cmd.Wait
	)
	// Hold off reapOrphans from the start until the child is owned: it must never reap a
	// command's own child, whose exit status cmd.Wait collects.
	orphans.spawn.RLock()
	if h.TTY {
		// StartWithSize makes the command a session leader, so its pid is also its group.
		ptmx, err = pty.StartWithSize(cmd, &pty.Winsize{Rows: h.Rows, Cols: h.Cols})
		if err == nil {
			defer ptmx.Close()
			stdin = ptmx
			copied := make(chan struct{})
			go func() { io.Copy(out(kStdout), ptmx); close(copied) }()
			wait = func() error {
				err := cmd.Wait()
				select {
				case <-copied:
				case <-time.After(outputGrace):
				}
				return err
			}
		}
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Stdout, cmd.Stderr = out(kStdout), out(kStderr)
		cmd.WaitDelay = outputGrace
		if stdin, err = cmd.StdinPipe(); err == nil {
			err = cmd.Start()
		}
	}
	if err == nil {
		ownChild(cmd.Process.Pid)
	}
	orphans.spawn.RUnlock()
	if childSockFile != nil {
		_ = childSockFile.Close()
	}
	if err != nil {
		if parentSock >= 0 {
			_ = unix.Close(parentSock)
		}
		send(msg{Kind: kStderr, Data: []byte("【Liminwall】ランナーでコマンドを起動できません: " + err.Error() + "\n")})
		send(msg{Kind: kExit, Code: exitNoRunner})
		return
	}
	if parentSock >= 0 {
		go serveSeccompNotify(stopObs, parentSock, taskID, hub, dedup)
	}

	pgid := cmd.Process.Pid
	defer disownChild(pgid) // after wait() below has reaped it
	if !st.register(pgid, h.Dir) {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		wait()
		send(msg{Kind: kStderr, Data: []byte("【LIMINWALL ICE】ABSOLUTE ICE 緊急封鎖によりプロセスグループを即時終了しました。\n")})
		send(msg{Kind: kExit, Code: 128 + int(syscall.SIGKILL)})
		return
	}
	defer st.unregister(pgid)

	exited := make(chan struct{})
	go func() {
		for {
			var m msg
			if err := dec.Decode(&m); err != nil {
				select {
				case <-exited:
				default:
					// The server side is gone while the command still runs: stop its whole group and escaped descendants.
					st.killCommand(pgid)
				}
				return
			}
			switch m.Kind {
			case kStdin:
				stdin.Write(m.Data)
			case kStdinEOF:
				if !h.TTY { // a terminal has no end of input; closing it would hang up the command
					stdin.Close()
				}
			case kResize:
				if ptmx != nil {
					pty.Setsize(ptmx, &pty.Winsize{Rows: m.Rows, Cols: m.Cols})
				}
			}
		}
	}()

	wait()
	close(exited)
	code := exitNoRunner
	if ps := cmd.ProcessState; ps != nil {
		code = ps.ExitCode()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = 128 + int(ws.Signal())
		}
	}
	send(msg{Kind: kExit, Code: code})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Forward listens on ln and passes each connection on to upstream. The runner uses it to give
// commands the recording proxy on the loopback address they are told to use; the proxy still
// sees the connection coming from the sandbox network.
func Forward(ln net.Listener, upstream string) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			up, err := net.DialTimeout("tcp", upstream, 5*time.Second)
			if err != nil {
				log.Printf("[runner] 記録プロキシ %s に接続できません: %v", upstream, err)
				return
			}
			defer up.Close()
			go func() { io.Copy(up, conn); up.(*net.TCPConn).CloseWrite() }()
			io.Copy(conn, up)
		}()
	}
}
