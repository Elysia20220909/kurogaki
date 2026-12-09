package runner

import (
	"slices"
	"testing"
)

func TestParseProcStatHandlesSpacesAndParens(t *testing.T) {
	line := "4210 (my (weird) proc) Z 100 4210 100 0 -1 4194304"
	got, ok := parseProcStat(line)
	if !ok {
		t.Fatal("parseProcStat returned ok=false")
	}
	if got.pid != 4210 || got.ppid != 100 || got.pgrp != 4210 || got.state != 'Z' {
		t.Fatalf("unexpected entry: %+v", got)
	}
	for _, bad := range []string{"malformed", "12 (x) S 1", "12 (x) SS 1 1", "0 (x) S 1 1", "12 (x) S a 1"} {
		if _, ok := parseProcStat(bad); ok {
			t.Fatalf("parseProcStat(%q) should fail", bad)
		}
	}
}

func TestCollectDescendantPIDsWalksEscapedTree(t *testing.T) {
	entries := []procEntry{
		{pid: 1, ppid: 0, pgrp: 1},
		{pid: 10, ppid: 1, pgrp: 10},    // runner (selfPID)
		{pid: 100, ppid: 10, pgrp: 100}, // task 1 shell
		{pid: 101, ppid: 100, pgrp: 100},
		{pid: 102, ppid: 101, pgrp: 999}, // setsid() escaped grandchild (different pgrp!)
		{pid: 200, ppid: 10, pgrp: 200},  // task 2 shell (unrelated)
		{pid: 201, ppid: 200, pgrp: 200},
	}
	got := collectDescendantPIDs(entries, []int{100}, 10)
	slices.Sort(got)
	if want := []int{101, 102}; !slices.Equal(got, want) {
		t.Fatalf("collectDescendantPIDs(task1) = %v, want %v", got, want)
	}

	all := collectDescendantPIDs(entries, []int{10}, 10)
	slices.Sort(all)
	if want := []int{100, 101, 102, 200, 201}; !slices.Equal(all, want) {
		t.Fatalf("collectDescendantPIDs(runner) = %v, want %v", all, want)
	}
}

// The runner (pid 10, group 10) runs task A (root 100) and task B (root 200).
func planEntries() []procEntry {
	return []procEntry{
		{pid: 1, ppid: 0, pgrp: 1},
		{pid: 10, ppid: 1, pgrp: 10},
		{pid: 100, ppid: 10, pgrp: 100}, // task A root
		{pid: 101, ppid: 100, pgrp: 100},
		{pid: 102, ppid: 101, pgrp: 102}, // A: setsid, still under A
		{pid: 103, ppid: 102, pgrp: 102},
		{pid: 104, ppid: 101, pgrp: 200}, // A: joined task B's group
		{pid: 105, ppid: 101, pgrp: 1},   // A: joined group 1
		{pid: 200, ppid: 10, pgrp: 200},  // task B root
		{pid: 201, ppid: 200, pgrp: 200},
		{pid: 202, ppid: 200, pgrp: 202}, // B: setsid, still under B
		{pid: 300, ppid: 10, pgrp: 300},  // orphan adopted by the runner (an earlier A process)
		{pid: 301, ppid: 300, pgrp: 300},
		{pid: 400, ppid: 10, pgrp: 400}, // orphan from elsewhere
	}
}

func TestPlanEscapedKillTakesOnlyTheVictimsTree(t *testing.T) {
	adopt := func(pid int) bool { return pid == 300 || pid == 200 || pid == 202 }
	plan := planEscapedKill(planEntries(), 10, 10, []int{100}, []int{200}, adopt)
	if want := []int{101, 102, 103, 104, 105, 300, 301}; !slices.Equal(plan.pids, want) {
		t.Fatalf("pids = %v, want %v", plan.pids, want)
	}
	if want := []int{102, 300}; !slices.Equal(plan.groups, want) {
		t.Fatalf("groups = %v, want %v", plan.groups, want)
	}
}

func TestPlanEscapedKillNeverTouchesAnotherCommandsTree(t *testing.T) {
	adopt := func(int) bool { return true } // even an adopt that accepts everything
	plan := planEscapedKill(planEntries(), 10, 10, []int{100}, []int{200}, adopt)
	for _, pid := range plan.pids {
		if pid == 200 || pid == 201 || pid == 202 || pid == 10 || pid == 1 {
			t.Fatalf("pid %d of another command, the runner or init is in the plan: %v", pid, plan.pids)
		}
	}
	for _, g := range plan.groups {
		if g == 200 || g == 202 || g == 10 || g <= 1 || g == 100 {
			t.Fatalf("group %d must not be killed whole: %v", g, plan.groups)
		}
	}
}

func TestPlanEscapedKillGroupOnlyWhenEveryMemberIsAttributed(t *testing.T) {
	entries := []procEntry{
		{pid: 10, ppid: 1, pgrp: 10},
		{pid: 100, ppid: 10, pgrp: 100},
		{pid: 101, ppid: 100, pgrp: 500}, // A, in group 500
		{pid: 400, ppid: 10, pgrp: 500},  // an unattributed runner child, also in group 500
	}
	plan := planEscapedKill(entries, 10, 10, []int{100}, nil, nil)
	if want := []int{101}; !slices.Equal(plan.pids, want) {
		t.Fatalf("pids = %v, want %v", plan.pids, want)
	}
	if len(plan.groups) != 0 {
		t.Fatalf("group 500 holds pid 400, which is not attributed; groups = %v", plan.groups)
	}
}

// kill(-selfPgrp) would kill the runner: never, even when the snapshot misses the runner's entry.
func TestPlanEscapedKillNeverTakesTheRunnerGroup(t *testing.T) {
	entries := []procEntry{
		{pid: 100, ppid: 10, pgrp: 100},
		{pid: 101, ppid: 100, pgrp: 10}, // A, joined the runner's own group
	}
	plan := planEscapedKill(entries, 10, 10, []int{100}, nil, nil)
	if !slices.Equal(plan.pids, []int{101}) || len(plan.groups) != 0 {
		t.Fatalf("plan = %+v, want pid 101 only and no group", plan)
	}
}

// A stale snapshot (pids are reused) may list the runner under a victim: it is still never taken.
func TestPlanEscapedKillNeverTakesTheRunner(t *testing.T) {
	entries := []procEntry{
		{pid: 100, ppid: 1, pgrp: 100},
		{pid: 101, ppid: 100, pgrp: 100},
		{pid: 10, ppid: 101, pgrp: 10}, // the runner, as a stale entry would show it
	}
	plan := planEscapedKill(entries, 10, 10, []int{100}, nil, func(int) bool { return true })
	if slices.Contains(plan.pids, 10) || slices.Contains(plan.groups, 10) {
		t.Fatalf("the runner is in the plan: %+v", plan)
	}
}

// kill(-1) signals every process and kill(0) the runner's own group: a descendant in group 1 or 0
// must not turn into such a kill, even when /proc shows no other member of that group.
func TestPlanEscapedKillNeverTakesGroupZeroOrOne(t *testing.T) {
	for _, g := range []int{0, 1} {
		entries := []procEntry{
			{pid: 10, ppid: 1, pgrp: 10},
			{pid: 100, ppid: 10, pgrp: 100},
			{pid: 101, ppid: 100, pgrp: g},
		}
		plan := planEscapedKill(entries, 10, 10, []int{100}, nil, nil)
		if !slices.Equal(plan.pids, []int{101}) || len(plan.groups) != 0 {
			t.Fatalf("group %d: plan = %+v, want pid 101 only and no group", g, plan)
		}
	}
}

func TestPlanEscapedKillAdoptsAllRunnerChildrenForLockdown(t *testing.T) {
	plan := planEscapedKill(planEntries(), 10, 10, []int{100, 200}, nil, func(int) bool { return true })
	want := []int{101, 102, 103, 104, 105, 201, 202, 300, 301, 400}
	if !slices.Equal(plan.pids, want) {
		t.Fatalf("pids = %v, want %v", plan.pids, want)
	}
	if want := []int{102, 202, 300, 400}; !slices.Equal(plan.groups, want) {
		t.Fatalf("groups = %v, want %v", plan.groups, want)
	}
}

func TestPlanEscapedKillWithoutAdoptLeavesRunnerChildren(t *testing.T) {
	plan := planEscapedKill(planEntries(), 10, 10, []int{100}, []int{200}, nil)
	if slices.Contains(plan.pids, 300) || slices.Contains(plan.pids, 400) {
		t.Fatalf("without adopt no runner child is attributed: %v", plan.pids)
	}
}

func TestOrphanZombiesSkipsOwnedAndLiveChildren(t *testing.T) {
	entries := []procEntry{
		{pid: 10, ppid: 1, pgrp: 10, state: 'S'},
		{pid: 100, ppid: 10, pgrp: 100, state: 'Z'},  // a command's own child: its Wait reaps it
		{pid: 300, ppid: 10, pgrp: 300, state: 'Z'},  // an exited orphan
		{pid: 301, ppid: 10, pgrp: 301, state: 'S'},  // a live orphan
		{pid: 302, ppid: 300, pgrp: 300, state: 'Z'}, // someone else's zombie
	}
	got := orphanZombies(entries, 10, map[int]bool{100: true})
	if want := []int{300}; !slices.Equal(got, want) {
		t.Fatalf("orphanZombies = %v, want %v", got, want)
	}
}
