//go:build linux

package server

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var subreaperOnce sync.Once

// enableLocalKillSubreaper marks the panel process as a Linux child subreaper
// (PR_SET_CHILD_SUBREAPER) so orphaned descendants created via setsid, nohup, or
// double-fork are reparented to this process instead of PID 1 and remain visible
// for deterministic termination on Pause/Stop.
func enableLocalKillSubreaper() {
	subreaperOnce.Do(func() {
		const prSetChildSubreaper = 36
		_, _, _ = syscall.Syscall6(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0, 0, 0, 0)
	})
}

// orphanReapInterval is how often reapOrphans looks. Changed by tests.
var orphanReapInterval = time.Minute

// reapOrphans collects the exit status of orphans that enableLocalKillSubreaper
// brings here, until ctx ends: nobody else waits for them, not even an init
// process, and each keeps its process id, of which a container has only so many.
// It takes only children that were already dead one look earlier, because
// os/exec waits for the ones this process started itself.
func reapOrphans(ctx context.Context) {
	tick := time.NewTicker(orphanReapInterval)
	defer tick.Stop()
	var before map[int]string
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		dead := deadChildren()
		for pid, started := range dead {
			if before[pid] == started {
				_, _ = syscall.Wait4(pid, nil, syscall.WNOHANG, nil)
				delete(dead, pid)
			}
		}
		before = dead
	}
}

// deadChildren returns this process's children that ended and were not waited
// for, with their start time.
func deadChildren() map[int]string {
	entries, _ := os.ReadDir("/proc")
	self, out := strconv.Itoa(os.Getpid()), map[int]string{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The name in brackets can hold anything; the state follows it.
		f := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
		if len(f) > 19 && f[0] == "Z" && f[1] == self {
			out[pid] = f[19]
		}
	}
	return out
}
