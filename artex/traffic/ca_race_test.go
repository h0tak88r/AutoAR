//go:build unix

package traffic

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// treeEntry is what treeSnapshot records of one entry: type and mode, inode,
// link count and, for a regular file, its content.
type treeEntry struct {
	mode  fs.FileMode
	ino   uint64
	nlink uint64
	data  string
}

// treeSnapshot records every entry under root, without following symlinks.
func treeSnapshot(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	snap := map[string]treeEntry{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		e := treeEntry{mode: fi.Mode(), ino: uint64(st.Ino), nlink: uint64(st.Nlink)}
		if fi.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			e.data = string(b)
		}
		rel, _ := filepath.Rel(root, p)
		snap[rel] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// treeDiff describes what changed between two snapshots of a tree, or "".
func treeDiff(before, after map[string]treeEntry) string {
	var out []string
	for p, a := range after {
		b, ok := before[p]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("created %s (%v, %d bytes)", p, a.mode, len(a.data)))
		case a.mode != b.mode:
			out = append(out, fmt.Sprintf("%s mode %v -> %v", p, b.mode, a.mode))
		case a.ino != b.ino:
			out = append(out, fmt.Sprintf("%s replaced (inode %d -> %d)", p, b.ino, a.ino))
		case a.data != b.data:
			out = append(out, fmt.Sprintf("%s overwritten (%d -> %d bytes)", p, len(b.data), len(a.data)))
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out = append(out, "removed "+p)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

// caRaceAttack plants something in the traffic directory dir that would lead a
// write by path out of it: into outside, or onto victim, a file in outside.
type caRaceAttack struct {
	name  string
	plant func(dir, outside, victim string) error
}

var caRaceAttacks = []caRaceAttack{
	{"symlink mitmproxy-ca.pem -> outside file", func(dir, outside, victim string) error {
		return os.Symlink(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem"))
	}},
	{"symlink mitmproxy-ca.pem -> missing outside path", func(dir, outside, victim string) error {
		return os.Symlink(filepath.Join(outside, "created-by-the-proxy"), filepath.Join(dir, "_ca", "mitmproxy-ca.pem"))
	}},
	{"symlink _ca -> empty outside dir", func(dir, outside, victim string) error {
		if err := os.Rename(filepath.Join(dir, "_ca"), filepath.Join(dir, "_ca.moved")); err != nil {
			return err
		}
		return os.Symlink(filepath.Join(outside, "empty"), filepath.Join(dir, "_ca"))
	}},
	{"hard link mitmproxy-ca.pem -> outside file", func(dir, outside, victim string) error {
		return os.Link(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem"))
	}},
}

// caRaceRun is the outcome of one calibrated run.
type caRaceRun struct {
	plantedAt time.Duration // since Open started; 0 if Open returned first
	plantErr  error
	openTook  time.Duration
	openErr   error
	diff      string // what changed outside the traffic directory
}

// runCARace runs the first Open of an empty traffic directory while a racer
// plants a's link delay after Open starts, and reports what changed outside.
func runCARace(t *testing.T, a caRaceAttack, delay time.Duration) caRaceRun {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "traffic") // absent: Open creates it
	outside := t.TempDir()
	victim := filepath.Join(outside, "host-file")
	if err := os.WriteFile(victim, []byte("host file content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(outside, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := treeSnapshot(t, outside)

	var run caRaceRun
	done := make(chan struct{})
	planted := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(planted)
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-done:
			return
		case <-timer.C:
		}
		run.plantErr = a.plant(dir, outside, victim)
		run.plantedAt = time.Since(start)
	}()
	tr, err := Open(dir, "127.0.0.1:0")
	run.openTook, run.openErr = time.Since(start), err
	close(done)
	<-planted
	if err == nil {
		tr.Close()
	}
	run.diff = treeDiff(before, treeSnapshot(t, outside))
	return run
}

// The window Neon measured on 5138f35 is inside NewProxy: go-mitmproxy found no
// key, spent 200 to 350 ms generating one, then wrote the three CA files with
// os.Create, by path, so a link planted meanwhile led the writes out of the
// traffic directory, and no check before the call could see it. A racer plants
// each attack at 150 to 400 ms into the first Open of an empty traffic
// directory; whatever lands, nothing outside it is created or changed.
func TestOpenCalibratedCARace(t *testing.T) {
	if testing.Short() {
		t.Skip("calibrated race test")
	}
	// Exercise real RSA-2048 key generation so the calibrated 150-400 ms racer
	// still lands inside loadCA's key-generation window rather than racing
	// against TestMain's cached CA. Runs as a non-parallel top-level test so
	// swapping generateCAFile never races with parallel tests.
	prevGen := generateCAFile
	generateCAFile = newCAFile
	t.Cleanup(func() { generateCAFile = prevGen })

	const reps = 4
	delays := []time.Duration{150, 200, 250, 300, 350, 400}
	var total, landed, leaked atomic.Int64
	t.Cleanup(func() {
		t.Logf("TOTAL: %d runs, %d planted before Open returned, %d changed outside",
			total.Load(), landed.Load(), leaked.Load())
	})
	for _, a := range caRaceAttacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			var aLanded, aLeaked, aRefused atomic.Int64
			t.Cleanup(func() {
				landed.Add(aLanded.Load())
				leaked.Add(aLeaked.Load())
				t.Logf("SUMMARY %s: %d runs, %d planted before Open returned, %d Open refused, %d changed outside",
					a.name, len(delays)*reps, aLanded.Load(), aRefused.Load(), aLeaked.Load())
			})
			for _, ms := range delays {
				delay := ms * time.Millisecond
				t.Run(delay.String(), func(t *testing.T) {
					t.Parallel()
					for i := 0; i < reps; i++ {
						r := runCARace(t, a, delay)
						total.Add(1)
						if r.plantedAt > 0 && r.plantErr == nil && r.plantedAt < r.openTook {
							aLanded.Add(1)
						}
						if r.openErr != nil {
							aRefused.Add(1)
						}
						line := fmt.Sprintf("%s, delay %v: planted at %v (err %v), Open returned at %v (err %v)",
							a.name, delay, r.plantedAt.Round(time.Millisecond), r.plantErr, r.openTook.Round(time.Millisecond), r.openErr)
						if r.diff != "" {
							aLeaked.Add(1)
							t.Errorf("%s: OUTSIDE CHANGED: %s", line, r.diff)
						} else {
							t.Logf("%s: outside unchanged", line)
						}
					}
				})
			}
		})
	}
}
