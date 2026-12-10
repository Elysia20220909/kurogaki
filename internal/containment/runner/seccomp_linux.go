//go:build linux

package runner

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux seccomp user notification ABI (linux/seccomp.h, linux/audit.h, linux/filter.h).
const (
	seccompSetModeFilter         uintptr = 1
	seccompGetNotifSizes         uintptr = 3
	seccompFilterFlagNewListener uintptr = 1 << 3
	seccompRetAllow              uint32  = 0x7fff0000
	seccompRetUserNotif          uint32  = 0x7fc00000
	seccompUserNotifFlagContinue uint32  = 1 << 0
	seccompIoctlNotifRecv        uintptr = 0xc0502100 // _IOWR('!', 0, 80)
	seccompIoctlNotifSend        uintptr = 0xc0182101 // _IOWR('!', 1, 24)
	seccompIoctlNotifIDValid     uintptr = 0x40082102 // _IOW('!', 2, 8)
	seccompIoctlNotifIDValidOld  uintptr = 0x80082102 // Linux 5.0-5.4 compat
	seccompAuditArchX8664        uint32  = 0xc000003e
	seccompAuditArchAArch64      uint32  = 0xc00000b7
	seccompMaxSockaddrBytes      uint64  = 128
	seccompOptionPrefix                  = "seccomp="
)

type seccompData struct {
	Nr                 int32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

type seccompNotif struct {
	ID    uint64
	Pid   uint32
	Flags uint32
	Data  seccompData
}

type seccompNotifResp struct {
	ID    uint64
	Val   int64
	Error int32
	Flags uint32
}

type seccompNotifSizes struct {
	Notif     uint16
	NotifResp uint16
	Data      uint16
}

func seccompAuditArch() (uint32, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return seccompAuditArchX8664, true
	case "arm64":
		return seccompAuditArchAArch64, true
	default:
		return 0, false
	}
}

var (
	seccompProbeOnce sync.Once
	seccompSupported bool
)

// SeccompNotifySupported reports whether this Linux kernel/arch exposes
// SECCOMP_RET_USER_NOTIF with compatible ABI struct sizes (RFC 0005 5d Phase 2).
// If unavailable (e.g. old kernel or strict outer seccomp profile), the runner
// falls back cleanly to the Phase 1 /proc observer without blocking commands.
func SeccompNotifySupported() bool {
	seccompProbeOnce.Do(func() {
		if _, ok := seccompAuditArch(); !ok {
			return
		}
		var sizes seccompNotifSizes
		_, _, errno := unix.Syscall(
			unix.SYS_SECCOMP,
			seccompGetNotifSizes,
			0,
			uintptr(unsafe.Pointer(&sizes)),
		)
		if errno != 0 {
			return
		}
		if int(sizes.Notif) == int(unsafe.Sizeof(seccompNotif{})) &&
			int(sizes.NotifResp) == int(unsafe.Sizeof(seccompNotifResp{})) &&
			int(sizes.Data) == int(unsafe.Sizeof(seccompData{})) {
			seccompSupported = true
		}
	})
	return seccompSupported
}

// buildConnectListenBPF builds a minimal 7-instruction BPF program that returns
// SECCOMP_RET_USER_NOTIF strictly for connect(2) and listen(2) on the native
// architecture, and SECCOMP_RET_ALLOW for every other syscall.
func buildConnectListenBPF(arch uint32) []unix.SockFilter {
	const (
		ldW   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeqK  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		retK  = unix.BPF_RET | unix.BPF_K
		offNr = 0 // offsetof(seccomp_data, nr)
		offAr = 4 // offsetof(seccomp_data, arch)
	)
	return []unix.SockFilter{
		{Code: ldW, K: offAr},
		{Code: jeqK, Jt: 0, Jf: 4, K: arch},
		{Code: ldW, K: offNr},
		{Code: jeqK, Jt: 1, Jf: 0, K: uint32(unix.SYS_CONNECT)},
		{Code: jeqK, Jt: 0, Jf: 1, K: uint32(unix.SYS_LISTEN)},
		{Code: retK, K: seccompRetUserNotif},
		{Code: retK, K: seccompRetAllow},
	}
}

// installSeccompNotifyAndHandOff runs inside the re-exec child (on a locked OS
// thread before Landlock/unix.Exec), installs the observational connect/listen
// seccomp filter, passes the listener FD to the runner parent over handoffFD
// via SCM_RIGHTS, waits briefly for parent ack, and closes both FDs so the
// target command never inherits either descriptor.
//
// Any failure falls back cleanly (closing handoffFD so the parent goroutine
// exits immediately) and never prevents the command from running.
func installSeccompNotifyAndHandOff(handoffFD int) {
	defer unix.Close(handoffFD)
	arch, ok := seccompAuditArch()
	if !ok || !SeccompNotifySupported() {
		return
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return
	}
	insns := buildConnectListenBPF(arch)
	prog := unix.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	r1, _, errno := unix.Syscall(
		unix.SYS_SECCOMP,
		seccompSetModeFilter,
		seccompFilterFlagNewListener,
		uintptr(unsafe.Pointer(&prog)),
	)
	if errno != 0 {
		return
	}
	notifFD := int(r1)
	defer unix.Close(notifFD)

	rights := unix.UnixRights(notifFD)
	if err := unix.Sendmsg(handoffFD, []byte{1}, rights, nil, 0); err != nil {
		return
	}
	// Wait briefly for parent to receive notifFD and enter its notify loop so
	// even a 1ms connect() immediately after exec is guaranteed to be observed.
	_ = unix.SetsockoptTimeval(handoffFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	var ack [1]byte
	_, _ = unix.Read(handoffFD, ack[:])
}

func seccompIoctlRetry(fd int, req uintptr, arg unsafe.Pointer) unix.Errno {
	for {
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
		if errno == unix.EINTR {
			continue
		}
		return errno
	}
}

func seccompIDValid(notifFD int, id uint64) bool {
	errno := seccompIoctlRetry(notifFD, seccompIoctlNotifIDValid, unsafe.Pointer(&id))
	if errno == unix.ENOTTY {
		errno = seccompIoctlRetry(notifFD, seccompIoctlNotifIDValidOld, unsafe.Pointer(&id))
	}
	return errno == 0
}

func readRemoteSockaddr(pid int, addrPtr, addrLen uint64) ([]byte, bool) {
	if pid <= 0 || addrPtr == 0 || addrLen < 8 {
		return nil, false
	}
	if addrLen > seccompMaxSockaddrBytes {
		addrLen = seccompMaxSockaddrBytes
	}
	buf := make([]byte, addrLen)
	local := []unix.Iovec{{Base: &buf[0], Len: addrLen}}
	remote := []unix.RemoteIovec{{Base: uintptr(addrPtr), Len: int(addrLen)}}
	n, err := unix.ProcessVMReadv(pid, local, remote, 0)
	if err == nil && n >= 8 {
		return buf[:n], true
	}
	// Fallback: /proc/<pid>/mem (works for direct descendant under YAMA ptrace_scope=1).
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/mem")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	n, err = f.ReadAt(buf, int64(addrPtr))
	if err != nil && n < 8 {
		return nil, false
	}
	return buf[:n], true
}

func readProcComm(pid int) string {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func resolveTCPListenerTarget(pid int, sockFD int) (string, bool) {
	if pid <= 0 || sockFD < 0 {
		return "", false
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, sockFD))
	if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
		return "", false
	}
	inode := link[len("socket:[") : len(link)-1]
	sock, ok := readSocketTable()[inode]
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%s:%d", sock.LocalIP, sock.LocalPort), true
}

// serveSeccompNotify receives a task's seccomp user_notif FD over parentSock,
// sends a 1-byte ack, and streams real-time suspicious connect/listen events
// into hub until all processes sharing the filter exit (POLLHUP) or stop closes.
func serveSeccompNotify(stop <-chan struct{}, parentSock int, taskID int64, hub *eventHub, dedup *ObserveDeduper) {
	notifFD, ok := recvSeccompNotifyFD(parentSock)
	_ = unix.Close(parentSock)
	if !ok {
		return
	}
	defer unix.Close(notifFD)

	for {
		select {
		case <-stop:
			return
		default:
		}
		pfds := []unix.PollFd{{Fd: int32(notifFD), Events: unix.POLLIN}}
		n, err := unix.Poll(pfds, 250)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if n == 0 {
			continue
		}
		if pfds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 && pfds[0].Revents&unix.POLLIN == 0 {
			return
		}
		if pfds[0].Revents&unix.POLLIN == 0 {
			continue
		}

		// Kernel requires seccomp_notif struct to be zeroed before every RECV.
		var req seccompNotif
		if errno := seccompIoctlRetry(notifFD, seccompIoctlNotifRecv, unsafe.Pointer(&req)); errno != 0 {
			if errno == unix.ENOENT {
				continue // traced thread was interrupted/exited before recv
			}
			if errno == unix.EBADF {
				return
			}
			continue
		}

		pid := int(req.Pid)
		var (
			ev               ObserveEvent
			hasEv            bool
			deferListenCheck bool
			listenSockFD     int
		)

		switch uint32(req.Data.Nr) {
		case uint32(unix.SYS_CONNECT):
			if raw, ok := readRemoteSockaddr(pid, req.Data.Args[1], req.Data.Args[2]); ok && seccompIDValid(notifFD, req.ID) {
				if kind, target, susp := ClassifyConnectSockaddr(raw); susp {
					ev = ObserveEvent{
						TaskID:     taskID,
						Kind:       kind,
						Target:     target,
						Comm:       readProcComm(pid),
						PID:        pid,
						ObservedAt: time.Now().UTC(),
					}
					hasEv = true
				}
			}
		case uint32(unix.SYS_LISTEN):
			listenSockFD = int(int32(req.Data.Args[0]))
			if target, ok := resolveTCPListenerTarget(pid, listenSockFD); ok && seccompIDValid(notifFD, req.ID) {
				ev = ObserveEvent{
					TaskID:     taskID,
					Kind:       ObserveListener,
					Target:     target,
					Comm:       readProcComm(pid),
					PID:        pid,
					ObservedAt: time.Now().UTC(),
				}
				hasEv = true
			} else {
				deferListenCheck = true
			}
		}

		// Always allow the syscall to continue so observation can never deadlock the task.
		resp := seccompNotifResp{
			ID:    req.ID,
			Flags: seccompUserNotifFlagContinue,
		}
		_ = seccompIoctlRetry(notifFD, seccompIoctlNotifSend, unsafe.Pointer(&resp))

		// If listen() auto-bound an ephemeral TCP port on continue, resolve once now.
		if deferListenCheck && !hasEv {
			if target, ok := resolveTCPListenerTarget(pid, listenSockFD); ok {
				ev = ObserveEvent{
					TaskID:     taskID,
					Kind:       ObserveListener,
					Target:     target,
					Comm:       readProcComm(pid),
					PID:        pid,
					ObservedAt: time.Now().UTC(),
				}
				hasEv = true
			}
		}

		if hasEv && hub != nil && hub.hasSubscribers() && dedup.Allow(ev, ev.ObservedAt) {
			hub.publish(ev)
		}
	}
}

func recvSeccompNotifyFD(parentSock int) (int, bool) {
	_ = unix.SetsockoptTimeval(parentSock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	var (
		n, oobn int
		err     error
	)
	for {
		n, oobn, _, _, err = unix.Recvmsg(parentSock, buf, oob, unix.MSG_CMSG_CLOEXEC)
		if err == unix.EINTR {
			continue
		}
		break
	}
	if err != nil || n == 0 || oobn == 0 {
		return -1, false
	}
	cmsgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, false
	}
	for _, cm := range cmsgs {
		fds, err := unix.ParseUnixRights(&cm)
		if err == nil && len(fds) > 0 {
			// Close any extra unexpected FDs and acknowledge receipt to child.
			for _, extra := range fds[1:] {
				_ = unix.Close(extra)
			}
			_, _ = unix.Write(parentSock, []byte{1})
			return fds[0], true
		}
	}
	return -1, false
}
