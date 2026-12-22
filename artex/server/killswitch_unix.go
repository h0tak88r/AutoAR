//go:build unix

package server

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scopeguard"
)

type procEntry struct {
	pid  int
	ppid int
	pgrp int
	stat string
	uids []int
	cwd  string // working directory, "" when unreadable
	task string // value of agent.ExecTaskEnv in the start environment, or ""
}

func readProcTable() []procEntry {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]procEntry, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 1 {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", name, "stat"))
		if err != nil {
			continue
		}
		s := string(statRaw)
		rparen := strings.LastIndexByte(s, ')')
		if rparen < 0 || rparen+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[rparen+2:])
		if len(fields) < 3 {
			continue
		}
		ppid, err1 := strconv.Atoi(fields[1])
		pgrp, err2 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil {
			continue
		}
		pe := procEntry{pid: pid, ppid: ppid, pgrp: pgrp, stat: fields[0]}
		if cwd, err := os.Readlink(filepath.Join("/proc", name, "cwd")); err == nil {
			pe.cwd = cwd
		}
		if envRaw, err := os.ReadFile(filepath.Join("/proc", name, "environ")); err == nil {
			for _, kv := range strings.Split(string(envRaw), "\x00") {
				if v, ok := strings.CutPrefix(kv, agent.ExecTaskEnv+"="); ok {
					pe.task = v
					break
				}
			}
		}
		if statusRaw, err := os.ReadFile(filepath.Join("/proc", name, "status")); err == nil {
			for _, line := range strings.Split(string(statusRaw), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					for _, uf := range strings.Fields(line[4:]) {
						if u, err := strconv.Atoi(uf); err == nil {
							pe.uids = append(pe.uids, u)
						}
					}
					break
				}
			}
		}
		out = append(out, pe)
	}
	return out
}

func (p procEntry) isZombie() bool {
	return p.stat == "Z" || p.stat == "X"
}

func (p procEntry) hasUID(uid int) bool {
	for _, u := range p.uids {
		if u == uid {
			return true
		}
	}
	return false
}

// reapDirectChildren is intentionally a no-op because Go's os/exec owns
// Wait4 on direct children; process liveness checks ignore Z/X zombie states.
func reapDirectChildren() {}

// findLocalTaskPIDs returns the live processes of the task whose directory is
// taskDir (see selectTaskProcs), read from /proc.
func findLocalTaskPIDs(taskDir string, priv ExecPrivilege) []int {
	pids, _ := findLocalTaskProcs(taskDir, priv)
	return pids
}

// findLocalTaskProcs is findLocalTaskPIDs plus the process groups that hold only
// processes of the task, both taken from one /proc snapshot.
func findLocalTaskProcs(taskDir string, priv ExecPrivilege) (pids, groups []int) {
	dir := resolveTaskDir(taskDir)
	if dir == "" {
		return nil, nil
	}
	if priv.PerRun {
		id, _ := strconv.ParseInt(filepath.Base(dir), 10, 64)
		uid, ok := scopeguard.Owner{TaskID: id}.UID()
		if !ok {
			return nil, nil
		}
		return selectUserProcs(readProcTable(), os.Getpid(), syscall.Getpgrp(), int(uid))
	}
	return selectTaskProcs(readProcTable(), os.Getpid(), syscall.Getpgrp(), dir, priv)
}

// selectUserProcs picks the live processes of uid, the user of one hunt
// (runowner_unix.go), and the process groups that hold no others. A process
// cannot change its user, so none escapes this.
func selectUserProcs(procs []procEntry, self, selfPGID, uid int) (pids, groups []int) {
	whole := map[int]bool{}
	for _, p := range procs {
		if p.isZombie() {
			continue
		}
		own := p.pid != self && p.hasUID(uid)
		if own {
			pids = append(pids, p.pid)
		}
		if p.pgrp > 1 && p.pgrp != selfPGID {
			if ok, known := whole[p.pgrp]; !known || ok {
				whole[p.pgrp] = own
			}
		}
	}
	for g, ok := range whole {
		if ok {
			groups = append(groups, g)
		}
	}
	return pids, groups
}

// resolveTaskDir returns taskDir as an absolute path with symlinks resolved, the
// form the kernel reports in /proc/<pid>/cwd, or "" for no task directory.
func resolveTaskDir(taskDir string) string {
	if strings.TrimSpace(taskDir) == "" {
		return ""
	}
	abs, err := filepath.Abs(taskDir)
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

// selectTaskProcs picks the processes of one task from a process table where all
// tasks share the executor's user (without the scope guard). In that mode every task runs as the same executor uid, so the uid alone cannot
// tell the tasks apart. Walking down from the server, the first process that
// names a task decides the owner of its whole subtree: its agent.ExecTaskEnv
// variable, which the planner and the worker put in the environment of every
// Bash they start, or else the task directory that holds its working directory
// (every agent run starts in tasks/<id>/main or tasks/<id>/i<N>). Descendants
// keep that owner wherever they move: a child of task A that changes into task
// B's directory stays A's. A process can only rename its own subtree this way,
// never another task's. Only descendants of self, the server, are considered:
// the engine makes the server a child subreaper, so a task process that escaped
// with setsid, nohup or a double fork is reparented to it and stays in the
// walk, and a process the server did not start is never selected. When priv is
// enabled, only processes running as the executor uid are selected, as before.
//
// groups lists the process groups (other than selfPGID) whose every live member
// is selected: signalling such a group reaches no process of another task, even
// one that joined a group of this task.
//
// Known limit: a process that lost its task ancestor (reparented to the server
// after setsid or a double fork), left the task directory and cleared the
// variable (env -i) is not found: nothing it cannot change ties it to a task.
func selectTaskProcs(procs []procEntry, self, selfPGID int, taskDir string, priv ExecPrivilege) (pids, groups []int) {
	if taskDir == "" {
		return nil, nil
	}
	taskID := filepath.Base(taskDir)
	tasksRoot := filepath.Dir(taskDir) + string(filepath.Separator)
	// taskOf returns the task a process names, or "".
	taskOf := func(p procEntry) string {
		if p.task != "" {
			return p.task
		}
		rest, ok := strings.CutPrefix(p.cwd, tasksRoot)
		if !ok {
			return ""
		}
		id, _, _ := strings.Cut(rest, string(filepath.Separator))
		return id
	}
	children := make(map[int][]procEntry, len(procs))
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p)
	}
	selected := map[int]bool{}
	seen := map[int]bool{}
	var walk func(parent int, owner string)
	walk = func(parent int, owner string) {
		for _, ch := range children[parent] {
			if ch.pid == self || seen[ch.pid] {
				continue
			}
			seen[ch.pid] = true
			own := owner
			if own == "" {
				own = taskOf(ch)
			}
			if own == taskID && !ch.isZombie() && (!priv.Enabled || ch.hasUID(int(priv.UID))) {
				selected[ch.pid] = true
				pids = append(pids, ch.pid)
			}
			walk(ch.pid, own)
		}
	}
	walk(self, "")

	// A group is whole while every live member seen so far is selected.
	whole := map[int]bool{}
	for _, p := range procs {
		if p.pgrp <= 1 || p.pgrp == selfPGID || p.isZombie() {
			continue
		}
		if ok, known := whole[p.pgrp]; !known || ok {
			whole[p.pgrp] = selected[p.pid]
		}
	}
	added := map[int]bool{}
	for _, p := range procs {
		if selected[p.pid] && whole[p.pgrp] && !added[p.pgrp] {
			added[p.pgrp] = true
			groups = append(groups, p.pgrp)
		}
	}
	return pids, groups
}

// KillLocalTaskProcesses terminates the live local processes of one task
// (including its setsid, nohup and nested double-fork daemons, see
// selectTaskProcs) using /proc directly, and leaves the processes of other tasks
// alone. Sends SIGTERM, polls up to 2s, then loops SIGKILL until none remain
// (well within the 5s pause SLA).
func KillLocalTaskProcesses(taskDir string, priv ExecPrivilege) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	// Sweep once immediately, and if nothing matched yet, wait briefly for
	// cancelExec to trigger child reparenting before declaring clean.
	pids, groups := findLocalTaskProcs(taskDir, priv)
	if len(pids) == 0 {
		time.Sleep(40 * time.Millisecond)
		pids, groups = findLocalTaskProcs(taskDir, priv)
		if len(pids) == 0 {
			return nil
		}
	}
	signalTaskProcs(pids, groups, syscall.SIGTERM)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		reapDirectChildren()
		if len(findLocalTaskPIDs(taskDir, priv)) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	for round := 0; round < 15; round++ {
		rem, remGroups := findLocalTaskProcs(taskDir, priv)
		if len(rem) == 0 {
			return nil
		}
		signalTaskProcs(rem, remGroups, syscall.SIGKILL)
		time.Sleep(30 * time.Millisecond)
		reapDirectChildren()
	}
	if rem := findLocalTaskPIDs(taskDir, priv); len(rem) > 0 {
		return errors.New("some local task processes survived SIGKILL")
	}
	return nil
}

// signalTaskProcs sends sig to each whole task process group, which also
// reaches members forked since the scan, and to each selected process.
func signalTaskProcs(pids, groups []int, sig syscall.Signal) {
	for _, pgid := range groups {
		_ = syscall.Kill(-pgid, sig)
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, sig)
	}
}
