//go:build unix

// Command artex-exec-wrap serves four roles inside artex-worker containers:
//  1. `--init`: runs as PID 1 inside the worker container, reaping all orphaned
//     children (including setsid/nohup/double-fork descendants) on SIGCHLD until
//     SIGTERM/SIGINT.
//  2. `--kill-uid <uid>`: executed as uid 10001 by artex-runner on Kill() (keeps --cap-drop ALL intact without CAP_KILL); scans /proc
//     directly (trusting zero agent-writable state), sends SIGTERM then SIGKILL to
//     every process owned by <uid> other than PID 1 and the killer itself, and
//     exits 0 only when verified zero matching processes remain.
//  3. `[--landlock=enforce|required|off] [--allow-read=<dir>|--allow-write=<dir>]... <timeout_ms> -- <argv...>`:
//     executes argv (zero shell interpolation) in its own process group,
//     enforcing timeout_ms (SIGTERM -> 5s -> SIGKILL, exit 124). With enforce
//     (the runner's default) or required, the command starts inside the Landlock
//     filesystem policy; the allow flags are operator-approved extra paths the
//     runner passes for this task. Without any flag the wrapper behaves like an
//     older build, which is what keeps administrator-supplied MCP images
//     working.
//  4. `--lockdown=<enforce|required> -- <argv...>`: internal stage of role 3.
//     Applies the policy to itself and turns into argv with exec, so the command
//     and every descendant inherit the domain and the process-group leadership
//     the timeout kill relies on. enforce runs the command without the policy
//     (and says so) when this kernel or runtime cannot enforce it; required
//     fails that exec closed instead.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

const (
	// landlockFlag lets the runner select the policy mode per exec. The flag is
	// not a security boundary: it is only read by the supervising stage that
	// artex-runner starts, and a policy can never be widened once applied, so a
	// nested copy of this command cannot gain access by passing it.
	landlockFlag = "--landlock="
	// landlockEnforce confines the command with WorkerPolicy, and degrades to
	// running it unconfined (with a warning) where the kernel or runtime cannot
	// enforce a policy. Backward compatible by design: a worker command must not
	// stop working because the host is older than Linux 5.13.
	landlockEnforce = "enforce"
	// landlockRequired is the strict variant: the same policy, but an exec that
	// cannot be confined fails closed with exit 126 instead of running.
	// It requires Landlock, not a specific ABI. Truncation control needs ABI 3+.
	landlockRequired = "required"
	// allowReadFlag and allowWriteFlag carry operator-approved extra paths for
	// this task's policy. They are validated here again, and a grant that does
	// not validate is refused in every mode: it is a runner bug, not a host
	// limitation.
	allowReadFlag  = "--allow-read="
	allowWriteFlag = "--allow-write="
	// execIDFlag tags one supervised execution so --kill-exec can stop that
	// command's process tree without affecting sibling commands in the worker.
	execIDFlag   = "--exec-id="
	killExecFlag = "--kill-exec"
	// landlockOff runs the command without the policy and without a warning. It
	// is also what an invocation without the flag does, so a wrapper shipped in
	// an administrator's MCP image keeps the behaviour it was built with.
	landlockOff = "off"
	// exitPolicyFailure mirrors what a shell returns when it cannot execute a
	// command, so a fail-closed policy looks like a normal exec failure.
	exitPolicyFailure = 126
	// exitNotFound is what a shell returns for an unknown command.
	exitNotFound = 127
)

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) == 2 && os.Args[1] == "--init" {
		return runInit()
	}
	if len(os.Args) == 3 && os.Args[1] == "--kill-uid" {
		uid, err := strconv.Atoi(strings.TrimSpace(os.Args[2]))
		if err != nil || uid <= 0 || uid != os.Geteuid() {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-uid <uid>")
			return 2
		}
		if err := killUID(uid); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if len(os.Args) == 3 && os.Args[1] == killExecFlag {
		execID := strings.TrimSpace(os.Args[2])
		if !validExecID(execID) {
			fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --kill-exec <exec_id>")
			return 2
		}
		if err := killExec("/proc", execID, os.Geteuid()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--lockdown=") {
		mode, grants, argv, err := parseLockdownArgs(os.Args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 2
		}
		return runLockdown(mode, grants, argv)
	}

	mode, grants, timeoutMS, argv, err := parseExecArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap ["+landlockFlag+"enforce|required|off] [--allow-read=<dir>|--allow-write=<dir>]... [--exec-id=<hex>] <timeout_ms> -- <argv...>")
		return 2
	}

	target := argv
	if mode == landlockEnforce || mode == landlockRequired {
		// Supervise this binary's lockdown stage instead of argv directly: it
		// applies the policy after the fork, then becomes the command through
		// exec, keeping both the process-group leadership and the domain.
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "artex-exec-wrap: locate the wrapper: %v\n", err)
			return exitPolicyFailure
		}
		target = append([]string{self, "--lockdown=" + mode}, grantArgs(grants)...)
		target = append(append(target, "--"), argv...)
	}
	cmd := exec.Command(target[0], target[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Listen before Start. Until then a SIGTERM has its default action, and one
	// that arrives while the command starts would end this process alone and
	// leave the command running. It now waits here for the select below: Start
	// returns once the command's process group exists.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitNotFound
	}
	pgid := cmd.Process.Pid

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer timer.Stop()

	select {
	case err := <-waitCh:
		return exitCodeFrom(err)
	case <-timer.C:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 124
	case <-sigCh:
		terminateGroup(pgid, waitCh, 5*time.Second)
		return 143
	}
}

// runInit runs as PID 1 inside the worker container, reaping any orphaned
// children via Wait4(-1, WNOHANG) so zombies never accumulate or block Kill().
func runInit() int {
	chldCh := make(chan os.Signal, 16)
	termCh := make(chan os.Signal, 2)
	signal.Notify(chldCh, syscall.SIGCHLD)
	signal.Notify(termCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(chldCh)
	defer signal.Stop(termCh)

	reap := func() {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
		}
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-chldCh:
			reap()
		case <-ticker.C:
			reap()
		case <-termCh:
			reap()
			return 0
		}
	}
}

func terminateGroup(pgid int, waitCh <-chan error, grace time.Duration) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-waitCh:
		return
	case <-time.After(grace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-waitCh
	}
}

// killUID scans /proc directly (never reading any agent-writable state) and
// terminates every non-zombie process belonging to targetUID except PID 1 and
// os.Getpid(). Sends SIGTERM, polls up to 2s, then loops SIGKILL until verified
// zero matching processes remain (exits 1 if any survive).
func killUID(targetUID int) error {
	self := os.Getpid()
	selfPGID := syscall.Getpgrp()

	pids, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(pids) == 0 {
		return nil
	}
	for _, pid := range pids {
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
		}
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}

	// Poll up to 2s so cooperative processes exit cleanly while hostile trap '' TERM
	// daemons still get SIGKILLed and verified dead well within the 5s SLA.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Escalate to SIGKILL in rounds to defeat fork/respawn loops.
	for round := 0; round < 20; round++ {
		rem, err := findProcessesByUID("/proc", targetUID, self)
		if err != nil {
			return err
		}
		if len(rem) == 0 {
			return nil
		}
		for _, pid := range rem {
			if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Millisecond)
	}

	rem, err := findProcessesByUID("/proc", targetUID, self)
	if err != nil {
		return err
	}
	if len(rem) > 0 {
		return fmt.Errorf("kill-uid %d: surviving pids=%v", targetUID, rem)
	}
	return nil
}

// findProcessesByUID returns all non-zombie PIDs (excluding PID 1 and excludePID)
// whose /proc/<pid>/status Uid line contains targetUID.
func findProcessesByUID(procDir string, targetUID, excludePID int) ([]int, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == excludePID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var state string
		var uids []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "Uid:"); ok {
				uids = strings.Fields(value)
			}
		}
		if state == "" || len(uids) != 4 {
			return nil, fmt.Errorf("incomplete process status for pid %d", pid)
		}
		matched := false
		for _, value := range uids {
			uid, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid uid for pid %d: %w", pid, err)
			}
			if uid == uint64(targetUID) {
				matched = true
			}
		}
		if matched && state[0] != 'Z' && state[0] != 'X' {
			out = append(out, pid)
		}
	}
	return out, nil
}

func validExecID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type procInfo struct {
	pid       int
	ppid      int
	pgid      int
	startTime string
	cmdline   []string
}

// parseProcStat extracts the process group ID (field 5) and immutable process
// start time in clock ticks (field 22) from /proc/<pid>/stat. Splitting after
// the last ')' safely handles executable names containing spaces or parens.
func parseProcStat(raw []byte) (pgid int, startTime string, ok bool) {
	idx := bytes.LastIndexByte(raw, ')')
	if idx < 0 || idx+1 >= len(raw) {
		return 0, "", false
	}
	fields := strings.Fields(string(raw[idx+1:]))
	if len(fields) <= 19 {
		return 0, "", false
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		return 0, "", false
	}
	st := fields[19]
	if st == "" {
		return 0, "", false
	}
	for i := 0; i < len(st); i++ {
		if st[i] < '0' || st[i] > '9' {
			return 0, "", false
		}
	}
	return pgrp, st, true
}

func scanProcTable(procDir string, targetUID, excludePID int) ([]procInfo, error) {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	var out []procInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == excludePID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var state string
		var ppid int
		var uids []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(line, "State:"); ok {
				state = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "PPid:"); ok {
				ppid, _ = strconv.Atoi(strings.TrimSpace(value))
			}
			if value, ok := strings.CutPrefix(line, "Uid:"); ok {
				uids = strings.Fields(value)
			}
		}
		if state == "" || len(uids) != 4 || state[0] == 'Z' || state[0] == 'X' {
			continue
		}
		matched := false
		for _, value := range uids {
			uid, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				continue
			}
			if uid == uint64(targetUID) {
				matched = true
			}
		}
		if !matched {
			continue
		}
		var pgid int
		var startTime string
		statRaw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "stat"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err == nil {
			if parsedPGID, parsedStart, ok := parseProcStat(statRaw); ok {
				pgid = parsedPGID
				startTime = parsedStart
			}
		}
		cmdRaw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "cmdline"))
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			continue
		}
		var cmdline []string
		if len(cmdRaw) > 0 {
			parts := bytes.Split(bytes.TrimRight(cmdRaw, "\x00"), []byte{0})
			cmdline = make([]string, 0, len(parts))
			for _, part := range parts {
				cmdline = append(cmdline, string(part))
			}
		}
		out = append(out, procInfo{
			pid:       pid,
			ppid:      ppid,
			pgid:      pgid,
			startTime: startTime,
			cmdline:   cmdline,
		})
	}
	return out, nil
}

func execIDFromCmdline(cmdline []string) (string, bool) {
	if len(cmdline) < 2 {
		return "", false
	}
	for _, arg := range cmdline[1:] {
		if arg == "--" {
			return "", false
		}
		if id, ok := strings.CutPrefix(arg, execIDFlag); ok && validExecID(id) {
			return id, true
		}
	}
	return "", false
}

func hasExecIDFlag(cmdline []string, execID string) bool {
	if len(cmdline) < 2 {
		return false
	}
	want := execIDFlag + execID
	for _, arg := range cmdline[1:] {
		if arg == "--" {
			return false
		}
		if arg == want {
			return true
		}
	}
	return false
}

func findExecTargets(procs []procInfo, execID string) (wrappers []int, descendants []int) {
	children := make(map[int][]int, len(procs))
	seen := make(map[int]bool)
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p.pid)
		if hasExecIDFlag(p.cmdline, execID) {
			wrappers = append(wrappers, p.pid)
			seen[p.pid] = true
		}
	}
	queue := append([]int(nil), wrappers...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if !seen[child] {
				seen[child] = true
				descendants = append(descendants, child)
				queue = append(queue, child)
			}
		}
	}
	return wrappers, descendants
}

type procKey struct {
	pid       int
	startTime string
}

// collectTrackedExecTargets discovers live wrapper and descendant PIDs for
// execID, retaining previously discovered descendants (keyed by pid+startTime)
// and their process groups across scans so processes that survive parent or
// wrapper exit and get reparented to PID 1 are still tracked and terminated,
// while sibling exec trees remain isolated.
func collectTrackedExecTargets(
	procs []procInfo,
	execID string,
	selfPGID int,
	tracked map[procKey]bool,
	wrapperPGIDs map[int]bool,
	seenPGIDs map[int]bool,
) (wrappers []int, descendants []int) {
	byPID := make(map[int]procInfo, len(procs))
	children := make(map[int][]int, len(procs))
	for _, p := range procs {
		byPID[p.pid] = p
		children[p.ppid] = append(children[p.ppid], p.pid)
	}

	// Step 1: Determine target ancestry first (target wrappers, previously
	// tracked descendants by pid+startTime, and their transitive children) so
	// a descendant that carries another --exec-id argument cannot be treated
	// as a sibling execution root or strip its own tracked process group.
	seenWrapper := make(map[int]bool)
	targetTree := make(map[int]bool)
	var targetQueue []int

	for _, p := range procs {
		if hasExecIDFlag(p.cmdline, execID) {
			wrappers = append(wrappers, p.pid)
			seenWrapper[p.pid] = true
			targetTree[p.pid] = true
			if p.pgid > 1 {
				wrapperPGIDs[p.pgid] = true
			}
			targetQueue = append(targetQueue, p.pid)
		}
	}
	for _, p := range procs {
		if targetTree[p.pid] {
			continue
		}
		if tracked[procKey{pid: p.pid, startTime: p.startTime}] {
			targetTree[p.pid] = true
			targetQueue = append(targetQueue, p.pid)
		}
	}
	for len(targetQueue) > 0 {
		cur := targetQueue[0]
		targetQueue = targetQueue[1:]
		for _, child := range children[cur] {
			if !targetTree[child] {
				targetTree[child] = true
				targetQueue = append(targetQueue, child)
			}
		}
	}

	// Step 2: Build the set of PIDs and PGIDs belonging to true sibling
	// --exec-id trees outside the target ancestry so PGID matching and
	// signaling cannot spill into sibling supervised commands.
	otherTree := make(map[int]bool)
	var otherQueue []int
	for _, p := range procs {
		if targetTree[p.pid] {
			continue
		}
		if id, ok := execIDFromCmdline(p.cmdline); ok && id != execID {
			otherTree[p.pid] = true
			otherQueue = append(otherQueue, p.pid)
		}
	}
	for len(otherQueue) > 0 {
		cur := otherQueue[0]
		otherQueue = otherQueue[1:]
		for _, child := range children[cur] {
			if !targetTree[child] && !otherTree[child] {
				otherTree[child] = true
				otherQueue = append(otherQueue, child)
			}
		}
	}
	otherPGIDs := make(map[int]bool)
	for pid := range otherTree {
		if p, ok := byPID[pid]; ok && p.pgid > 1 {
			otherPGIDs[p.pgid] = true
			delete(seenPGIDs, p.pgid)
		}
	}

	// Step 3: Re-attach any remaining live processes in tracked process groups
	// (outside true sibling trees) and walk their descendants.
	var pgidQueue []int
	for _, p := range procs {
		if targetTree[p.pid] || otherTree[p.pid] {
			continue
		}
		if p.pgid > 1 && seenPGIDs[p.pgid] && !wrapperPGIDs[p.pgid] {
			targetTree[p.pid] = true
			pgidQueue = append(pgidQueue, p.pid)
		}
	}
	for len(pgidQueue) > 0 {
		cur := pgidQueue[0]
		pgidQueue = pgidQueue[1:]
		for _, child := range children[cur] {
			if !targetTree[child] && !otherTree[child] {
				targetTree[child] = true
				pgidQueue = append(pgidQueue, child)
			}
		}
	}

	for _, p := range procs {
		if !targetTree[p.pid] || seenWrapper[p.pid] {
			continue
		}
		descendants = append(descendants, p.pid)
		tracked[procKey{pid: p.pid, startTime: p.startTime}] = true
		if p.pgid > 1 && p.pgid != selfPGID && !wrapperPGIDs[p.pgid] && !otherPGIDs[p.pgid] {
			seenPGIDs[p.pgid] = true
		}
	}
	return wrappers, descendants
}

// killExec terminates only the supervised command matching --exec-id=<execID>
// owned by targetUID, leaving sibling commands and the container alive.
func killExec(procDir, execID string, targetUID int) error {
	self := os.Getpid()
	selfPGID := syscall.Getpgrp()

	tracked := map[procKey]bool{}
	wrapperPGIDs := map[int]bool{}
	seenPGIDs := map[int]bool{}

	scanTargets := func() ([]int, []int, error) {
		procs, err := scanProcTable(procDir, targetUID, self)
		if err != nil {
			return nil, nil, err
		}
		// Fill missing PGIDs from syscall.Getpgid as fallback when /proc/<pid>/stat
		// was unavailable so wrapper, target, and sibling PGIDs stay consistent.
		for i := range procs {
			if procs[i].pgid <= 0 {
				if pgid, err := syscall.Getpgid(procs[i].pid); err == nil && pgid > 1 {
					procs[i].pgid = pgid
				}
			}
		}
		w, d := collectTrackedExecTargets(procs, execID, selfPGID, tracked, wrapperPGIDs, seenPGIDs)
		return w, d, nil
	}

	signalAll := func(ws, ds []int, sig syscall.Signal, signalWrappers bool) {
		for pgid := range seenPGIDs {
			_ = syscall.Kill(-pgid, sig)
		}
		for _, d := range ds {
			_ = syscall.Kill(d, sig)
		}
		if signalWrappers {
			for _, w := range ws {
				_ = syscall.Kill(w, sig)
			}
		}
	}

	wrappers, descendants, err := scanTargets()
	if err != nil {
		return err
	}
	if len(wrappers) == 0 && len(descendants) == 0 {
		return nil
	}

	signalAll(wrappers, descendants, syscall.SIGTERM, true)

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		w, d, err := scanTargets()
		if err != nil {
			return err
		}
		if len(w) == 0 && len(d) == 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Escalate to SIGKILL on descendants and tracked process groups first so
	// wrappers can exit cleanly with 143 once their children are gone; escalate
	// wrappers to SIGKILL in later rounds if they do not exit.
	for round := 0; round < 20; round++ {
		w, d, err := scanTargets()
		if err != nil {
			return err
		}
		if len(w) == 0 && len(d) == 0 {
			return nil
		}
		signalAll(w, d, syscall.SIGKILL, round >= 10)
		if round < 10 {
			for _, wpid := range w {
				_ = syscall.Kill(wpid, syscall.SIGTERM)
			}
		}
		time.Sleep(40 * time.Millisecond)
	}

	w, d, err := scanTargets()
	if err != nil {
		return err
	}
	if len(w) > 0 || len(d) > 0 {
		return fmt.Errorf("kill-exec %s: surviving wrappers=%v descendants=%v", execID, w, d)
	}
	return nil
}

// parseExecArgs parses the supervising invocation: the policy flag, the allow
// flags, optional --exec-id, the timeout and the argv after "--". A missing or
// invalid timeout keeps the historical default rather than failing the command.
// Without the policy flag the wrapper keeps the pre-Landlock behaviour, so an
// older caller (an administrator's MCP image, a hand-run wrapper) still works.
func parseExecArgs(args []string) (mode string, grants []landlock.Rule, timeoutMS int, argv []string, err error) {
	mode = landlockOff
	mode, grants, _, args, err = parseLeadingFlags(args)
	if err != nil {
		return "", nil, 0, nil, err
	}
	if len(args) < 3 || args[1] != "--" {
		return "", nil, 0, nil, errors.New("expected <timeout_ms> -- <argv...>")
	}
	timeoutMS, err = strconv.Atoi(args[0])
	if err != nil || timeoutMS <= 0 {
		timeoutMS = 600000
	}
	return mode, grants, timeoutMS, args[2:], nil
}

// parseLeadingFlags consumes the policy, allow, and exec-id flags that precede
// the timeout. A grant is validated here so an invalid one never reaches the
// lockdown stage.
func parseLeadingFlags(args []string) (mode string, grants []landlock.Rule, execID string, rest []string, err error) {
	mode = landlockOff
	for len(args) > 0 {
		arg := args[0]
		switch {
		case strings.HasPrefix(arg, landlockFlag):
			mode = strings.TrimSpace(strings.TrimPrefix(arg, landlockFlag))
			if mode != landlockEnforce && mode != landlockRequired && mode != landlockOff {
				return "", nil, "", nil, fmt.Errorf("invalid %s%s (want %s, %s or %s)", landlockFlag, mode, landlockEnforce, landlockRequired, landlockOff)
			}
		case strings.HasPrefix(arg, allowReadFlag):
			grant, err := grantRule(strings.TrimPrefix(arg, allowReadFlag), landlock.Read)
			if err != nil {
				return "", nil, "", nil, err
			}
			grants = append(grants, grant)
		case strings.HasPrefix(arg, allowWriteFlag):
			grant, err := grantRule(strings.TrimPrefix(arg, allowWriteFlag), landlock.Write)
			if err != nil {
				return "", nil, "", nil, err
			}
			grants = append(grants, grant)
		case strings.HasPrefix(arg, execIDFlag):
			id := strings.TrimSpace(strings.TrimPrefix(arg, execIDFlag))
			if !validExecID(id) {
				return "", nil, "", nil, fmt.Errorf("invalid %s (want 16 to 64 lowercase hex characters)", execIDFlag)
			}
			execID = id
		default:
			return mode, grants, execID, args, nil
		}
		args = args[1:]
	}
	return mode, grants, execID, args, nil
}

func grantRule(p string, access landlock.Access) (landlock.Rule, error) {
	clean, err := landlock.ValidateGrantPath(p)
	if err != nil {
		return landlock.Rule{}, err
	}
	return landlock.Rule{Path: clean, Access: access}, nil
}

// grantArgs re-emits validated grants for the lockdown stage.
func grantArgs(grants []landlock.Rule) []string {
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		switch {
		case g.Access == landlock.Read:
			out = append(out, allowReadFlag+g.Path)
		case g.Access == landlock.Write:
			out = append(out, allowWriteFlag+g.Path)
		}
	}
	return out
}

// parseLockdownArgs parses `--lockdown=<mode> [--allow-...] -- <argv...>`.
func parseLockdownArgs(args []string) (mode string, grants []landlock.Rule, argv []string, err error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], "--lockdown=") {
		return "", nil, nil, errors.New("expected --lockdown=<enforce|required>")
	}
	mode = strings.TrimPrefix(args[0], "--lockdown=")
	_, grants, execID, rest, err := parseLeadingFlags(append([]string{}, args[1:]...))
	if err != nil {
		return "", nil, nil, err
	}
	if execID != "" {
		return "", nil, nil, errors.New("unexpected --exec-id in lockdown stage")
	}
	if len(rest) < 2 || rest[0] != "--" {
		return "", nil, nil, errors.New("expected -- <argv...>")
	}
	return mode, grants, rest[1:], nil
}

// runLockdown applies the worker filesystem policy to this process and replaces
// it with argv. A kernel or runtime that cannot enforce the policy is not an
// error for the command: in enforce mode the command runs without the policy
// and the wrapper says so on stderr, so an older host keeps working and the
// operator still sees the degradation. Required mode and invalid grants
// fail closed.
func runLockdown(mode string, grants []landlock.Rule, argv []string) int {
	if mode != landlockEnforce && mode != landlockRequired {
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: invalid --lockdown=%s (want %s or %s)\n", mode, landlockEnforce, landlockRequired)
		return 2
	}
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: artex-exec-wrap --lockdown=<enforce|required> [--allow-read=<dir>|--allow-write=<dir>]... -- <argv...>")
		return 2
	}
	policy, err := landlock.WorkerPolicyWith(grants)
	if err != nil {
		// A grant the runner sent does not validate: refuse in every mode,
		// because the alternative is enforcing a policy nobody approved.
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: %s: invalid filesystem grant: %v\n", landlock.RefusedNotice, err)
		return exitPolicyFailure
	}
	// Resolve before restricting so "command not found" is reported as such
	// rather than as a policy denial.
	path, err := exec.LookPath(argv[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return exitNotFound
	}
	// A Landlock policy belongs to the thread that applied it and becomes part
	// of the process at exec. Staying on this thread is what makes the command,
	// and every process it later starts, inherit the domain.
	runtime.LockOSThread()
	if err := landlock.Restrict(policy); err != nil {
		// A failed grant lookup (including a symlink) must never trigger
		// the optional mode's fallback to an unrestricted command.
		if len(grants) > 0 && !errors.Is(err, landlock.ErrUnsupported) {
			fmt.Fprintf(os.Stderr, "artex-exec-wrap: %s: invalid filesystem grant or policy failure: %v\n", landlock.RefusedNotice, err)
			return exitPolicyFailure
		}
		// Restrict applies nothing when it returns an error, so the command
		// below is either fully confined or fully unconfined, never half.
		fmt.Fprintln(os.Stderr, unenforceablePolicy(mode, err))
		if mode == landlockRequired {
			return exitPolicyFailure
		}
	}
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "artex-exec-wrap: exec %s: %v\n", path, err)
		return exitPolicyFailure
	}
	return 0
}

// unenforceablePolicy is the one line the wrapper prints when the kernel or
// runtime refused the policy. enforce keeps the command running (an older host
// or a runtime without Landlock must not break the task); required fails closed.
func unenforceablePolicy(mode string, err error) string {
	if mode == landlockRequired {
		return fmt.Sprintf("artex-exec-wrap: %s: cannot enforce the filesystem policy (%v). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy.", landlock.RefusedNotice, err)
	}
	return fmt.Sprintf("artex-exec-wrap: WARNING: %s (%v); the command runs without filesystem confinement. Set ARTEX_LANDLOCK=required to fail closed instead.", landlock.DegradedNotice, err)
}

func exitCodeFrom(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}
