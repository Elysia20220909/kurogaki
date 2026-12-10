//go:build linux

package runner

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type eventHub struct {
	mu   sync.Mutex
	subs map[chan ObserveEvent]struct{}
}

func newEventHub() *eventHub {
	return &eventHub{subs: make(map[chan ObserveEvent]struct{})}
}

func (h *eventHub) subscribe() chan ObserveEvent {
	ch := make(chan ObserveEvent, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *eventHub) unsubscribe(ch chan ObserveEvent) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *eventHub) hasSubscribers() bool {
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	return n > 0
}

func (h *eventHub) publish(ev ObserveEvent) {
	h.mu.Lock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			// Drop when subscriber is saturated; never block the scanner.
		}
	}
	h.mu.Unlock()
}

// startProcessObserver polls /proc/<pid>/stat, /proc/<pid>/cwd, /proc/<pid>/fd,
// and /proc/net/tcp{,6} to detect suspicious sockets opened by task processes
// inside the runner without ever reading /proc/<pid>/environ or cmdline (#249).
func startProcessObserver(stop <-chan struct{}, st *runnerState, dataDir string, hub *eventHub, dedup *ObserveDeduper, interval time.Duration) {
	if hub == nil || dataDir == "" {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	if dedup == nil {
		dedup = NewObserveDeduper(15 * time.Second)
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if !hub.hasSubscribers() {
					continue
				}
				now := time.Now().UTC()
				for _, ev := range scanSuspiciousEvents(st, dataDir, now) {
					if dedup.Allow(ev, now) {
						hub.publish(ev)
					}
				}
			}
		}
	}()
}

func readSocketTable() map[string]procSocket {
	table := make(map[string]procSocket)
	for _, src := range []struct {
		path string
		ipv6 bool
	}{
		{"/proc/net/tcp", false},
		{"/proc/net/tcp6", true},
	} {
		raw, err := os.ReadFile(src.path)
		if err != nil {
			continue
		}
		for _, sock := range ParseProcNetTCP(string(raw), src.ipv6) {
			table[sock.Inode] = sock
		}
	}
	return table
}

func scanSuspiciousEvents(st *runnerState, dataDir string, now time.Time) []ObserveEvent {
	entries, err := scanProcEntries()
	if err != nil {
		return nil
	}
	selfPID := os.Getpid()
	byPID := make(map[int]procEntry, len(entries))
	for _, e := range entries {
		byPID[e.pid] = e
	}

	// Map active task roots (and their descendants) + adopted orphans to task IDs.
	st.mu.Lock()
	activeCopy := make(map[int]string, len(st.active))
	for pgid, dir := range st.active {
		activeCopy[pgid] = dir
	}
	st.mu.Unlock()

	pidTask := make(map[int]int64)
	for pgid, dir := range activeCopy {
		tid := TaskIDFromDir(dataDir, dir)
		if tid <= 0 {
			continue
		}
		pidTask[pgid] = tid
		for _, desc := range collectDescendantPIDs(entries, []int{pgid}, selfPID) {
			pidTask[desc] = tid
		}
	}
	// Also attribute subreaper-adopted orphans via /proc/<pid>/cwd.
	for _, e := range entries {
		if e.pid == selfPID || e.ppid != selfPID {
			continue
		}
		if _, known := pidTask[e.pid]; known {
			continue
		}
		cwd, err := os.Readlink("/proc/" + strconv.Itoa(e.pid) + "/cwd")
		if err != nil {
			continue
		}
		if tid := TaskIDFromDir(dataDir, cwd); tid > 0 {
			pidTask[e.pid] = tid
			for _, desc := range collectDescendantPIDs(entries, []int{e.pid}, selfPID) {
				pidTask[desc] = tid
			}
		}
	}
	if len(pidTask) == 0 {
		return nil
	}

	sockTable := readSocketTable()
	if len(sockTable) == 0 {
		return nil
	}

	var events []ObserveEvent
	for pid, taskID := range pidTask {
		fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		comm := byPID[pid].comm
		for _, fd := range fds {
			link, err := os.Readlink(fdDir + "/" + fd.Name())
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			sock, ok := sockTable[inode]
			if !ok {
				continue
			}
			kind, target, suspicious := ClassifySocket(sock)
			if !suspicious {
				continue
			}
			events = append(events, ObserveEvent{
				TaskID:     taskID,
				Kind:       kind,
				Target:     target,
				Comm:       comm,
				PID:        pid,
				ObservedAt: now,
			})
		}
	}
	return events
}
