package server

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// killTagged ends the processes that carry tag among their groups. A process
// passes its groups on and cannot give one up, so this finds the children a
// browser leaves behind too, whoever their parent is by now.
func killTagged(tag uint32) {
	want := strconv.FormatUint(uint64(tag), 10)
	for range 50 {
		found := false
		dirs, _ := os.ReadDir("/proc")
		for _, d := range dirs {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			status, err := os.ReadFile("/proc/" + d.Name() + "/status")
			if err != nil {
				continue // it has ended
			}
			dead, tagged := false, false
			for line := range strings.Lines(string(status)) {
				if v, ok := strings.CutPrefix(line, "State:"); ok {
					v = strings.TrimSpace(v)
					dead = strings.HasPrefix(v, "Z") || strings.HasPrefix(v, "X")
				} else if v, ok := strings.CutPrefix(line, "Groups:"); ok {
					tagged = slices.Contains(strings.Fields(v), want)
				}
			}
			if tagged && !dead {
				found = true
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if !found {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// firstToGo makes the kernel choose the calling process and its children before
// the engine when the container runs out of memory.
func firstToGo() {
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("700"), 0)
}
