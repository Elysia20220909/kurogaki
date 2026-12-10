package runner

import (
	"slices"
	"strconv"
	"strings"
)

// The functions in this file decide, from one snapshot of /proc, which processes a kill or a
// reap may touch (#249). They only plan; runner_linux.go reads /proc and sends the signals. Being
// plain functions over a snapshot, their rules are tested on every platform.
//
// What they read is limited to pid, parent, process group and state from /proc/<pid>/stat (and,
// in runner_linux.go, the working directory link). They never read /proc/<pid>/environ or the
// command line: a command's arguments and environment can carry credentials.

// procEntry is the part of /proc/<pid>/stat that the plans and observer need.
type procEntry struct {
	pid   int
	ppid  int
	pgrp  int
	state byte   // 'R', 'S', 'Z' (zombie), ...
	comm  string // process name inside parentheses (never /proc/<pid>/cmdline or environ)
}

// parseProcStat parses pid, state, ppid and pgrp from a Linux /proc/<pid>/stat line. The command
// name in parentheses may hold spaces and parentheses, so the fields are counted from its last ')'.
func parseProcStat(line string) (procEntry, bool) {
	line = strings.TrimSpace(line)
	openIdx := strings.IndexByte(line, '(')
	closeIdx := strings.LastIndexByte(line, ')')
	if openIdx <= 0 || closeIdx <= openIdx {
		return procEntry{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line[:openIdx]))
	if err != nil || pid <= 0 {
		return procEntry{}, false
	}
	// Fields after the name: state ppid pgrp ...
	rest := strings.Fields(line[closeIdx+1:])
	if len(rest) < 3 || len(rest[0]) != 1 {
		return procEntry{}, false
	}
	ppid, err1 := strconv.Atoi(rest[1])
	pgrp, err2 := strconv.Atoi(rest[2])
	if err1 != nil || err2 != nil {
		return procEntry{}, false
	}
	return procEntry{pid: pid, ppid: ppid, pgrp: pgrp, state: rest[0][0], comm: line[openIdx+1 : closeIdx]}, true
}

// collectDescendantPIDs returns every pid descended from any of roots, without the roots
// themselves and never selfPID.
func collectDescendantPIDs(entries []procEntry, roots []int, selfPID int) []int {
	if len(roots) == 0 || len(entries) == 0 {
		return nil
	}
	children := make(map[int][]int, len(entries))
	for _, e := range entries {
		if e.pid <= 0 || e.pid == selfPID {
			continue
		}
		children[e.ppid] = append(children[e.ppid], e.pid)
	}
	visited := make(map[int]bool, len(roots))
	queue := make([]int, 0, len(roots)*2)
	for _, r := range roots {
		if r > 0 && !visited[r] {
			visited[r] = true
			queue = append(queue, r)
		}
	}
	var out []int
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range children[cur] {
			if visited[ch] {
				continue
			}
			visited[ch] = true
			out = append(out, ch)
			queue = append(queue, ch)
		}
	}
	return out
}

// escapePlan is what to SIGKILL besides the victims' own process groups.
type escapePlan struct {
	pids   []int // processes attributed to the victims, outside the victims' own groups or not
	groups []int // process groups every member of which is attributed to the victims
}

// planEscapedKill attributes processes to the victim commands, whose process groups (= their
// root pids) the caller kills anyway. A process belongs to the victims when it descends from a
// victim, or when it is a child of the runner (selfPID: a child subreaper, so orphans reparent to
// it) that adopt accepts, or descends from such a child.
//
// Rules, each with a test in proc_tree_test.go:
//   - A process in the tree of another active command (others and their descendants) is never
//     attributed, even when adopt would accept it.
//   - The runner itself is never attributed, even when a stale snapshot lists it under a victim.
//   - A process group is killed as a whole only when every member of it in the snapshot is a
//     victim or attributed. A descendant may join another command's group: its own pid is killed,
//     the group is not.
//   - Groups 0 and 1 and the runner's own group are never killed as a whole, even when the
//     snapshot shows no other member of them: kill(-1) signals every process, kill(0) and
//     kill(-selfPgrp) the runner itself.
func planEscapedKill(entries []procEntry, selfPID, selfPgrp int, victims, others []int, adopt func(pid int) bool) escapePlan {
	victimSet := setOf(victims)
	otherTree := setOf(others)
	for _, pid := range collectDescendantPIDs(entries, others, selfPID) {
		otherTree[pid] = true
	}

	var adopted []int
	if adopt != nil {
		for _, e := range entries {
			if e.ppid == selfPID && !victimSet[e.pid] && adopt(e.pid) {
				adopted = append(adopted, e.pid)
			}
		}
	}

	doomed := make(map[int]bool)
	add := func(pid int) {
		if !otherTree[pid] && !victimSet[pid] {
			doomed[pid] = true
		}
	}
	for _, pid := range collectDescendantPIDs(entries, victims, selfPID) {
		add(pid)
	}
	for _, pid := range adopted {
		add(pid)
	}
	for _, pid := range collectDescendantPIDs(entries, adopted, selfPID) {
		add(pid)
	}

	protected := map[int]bool{0: true, 1: true, selfPgrp: true}
	members := make(map[int][]int)
	for _, e := range entries {
		members[e.pgrp] = append(members[e.pgrp], e.pid)
	}
	var plan escapePlan
	seenGroup := make(map[int]bool)
	byPID := make(map[int]procEntry, len(entries))
	for _, e := range entries {
		byPID[e.pid] = e
	}
	for pid := range doomed {
		plan.pids = append(plan.pids, pid)
		g := byPID[pid].pgrp
		if seenGroup[g] || protected[g] || victimSet[g] {
			continue
		}
		seenGroup[g] = true
		whole := true
		for _, m := range members[g] {
			if !doomed[m] && !victimSet[m] {
				whole = false
				break
			}
		}
		if whole {
			plan.groups = append(plan.groups, g)
		}
	}
	slices.Sort(plan.pids)
	slices.Sort(plan.groups)
	return plan
}

// orphanZombies returns the zombie children of the runner whose exit status no command's Wait
// collects: orphans that reparented to the runner (a child subreaper) and then exited. A pid in
// owned belongs to a command the runner started; reaping it would steal that command's exit
// status, so it is never returned.
func orphanZombies(entries []procEntry, selfPID int, owned map[int]bool) []int {
	var out []int
	for _, e := range entries {
		if e.ppid == selfPID && e.pid != selfPID && e.state == 'Z' && !owned[e.pid] {
			out = append(out, e.pid)
		}
	}
	slices.Sort(out)
	return out
}

func setOf(pids []int) map[int]bool {
	s := make(map[int]bool, len(pids))
	for _, p := range pids {
		s[p] = true
	}
	return s
}
