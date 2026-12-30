package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// sweepNodes adds n scan nodes that are switched on.
func sweepNodes(t *testing.T, n int) (ids []int64) {
	t.Helper()
	poll := nodePoll
	nodePoll = 5 * time.Millisecond
	t.Cleanup(func() {
		nodePoll = poll
		sweepSlots.SetLimit(1)
	})
	for i := range n {
		id, err := db.InsertScanNode(db.ScanNode{Label: fmt.Sprintf("node %d", i), Host: "127.0.0.1", Port: 22, User: "root", SSHKey: "x", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// One full sweep runs per scan node; the next one says that it waits, and goes
// on when a node is added.
func TestFullSweepsRunSideBySideOnePerNode(t *testing.T) {
	ran, next := pauseSweep(t)
	ids := sweepNodes(t, 2)
	if err := db.SetScanNodeEnabled(ids[1], false); err != nil {
		t.Fatal(err)
	}
	one := startPauseSweep(t)
	batch(t, ran)
	if busy := globalNucleiSweepBusy(); !strings.Contains(busy, "1 global sweep(s)") {
		t.Errorf("one node with one full scan is busy, but it says %q", busy)
	}
	two := startPauseSweep(t)
	waitFor(t, "the row of the second one", func() bool { return scanStatus(two) == "running" })
	waitFor(t, "the second one to wait", func() bool { return pauseShown(t, two).WaitsForTurn })
	if pauseShown(t, one).WaitsForTurn {
		t.Error("the first one has its turn")
	}

	if err := db.SetScanNodeEnabled(ids[1], true); err != nil {
		t.Fatal(err)
	}
	if got := batch(t, ran); got != "https://a https://b" {
		t.Errorf("the second one began with %q", got)
	}
	waitFor(t, "it to stop waiting", func() bool { return !pauseShown(t, two).WaitsForTurn })
	if busy := globalNucleiSweepBusy(); !strings.Contains(busy, "2 global sweep(s)") {
		t.Errorf("both nodes have a full scan, but it says %q", busy)
	}

	// Three batches each: all but the last two follow one that ended.
	for range 4 {
		next <- struct{}{}
		batch(t, ran)
	}
	next <- struct{}{}
	next <- struct{}{}
	for _, id := range []string{one, two} {
		waitFor(t, "both to end", func() bool { return scanStatus(id) == "completed" })
	}
	if n, used := globalSweepActive.Load(), sweepSlots.Used(); n != 0 || used != 0 {
		t.Errorf("left: %d sweeps, %d places", n, used)
	}
}

// With a node free, automatic sweeps start beside a running one.
func TestAFreeNodeIsNotBusy(t *testing.T) {
	ran, next := pauseSweep(t)
	sweepNodes(t, 2)
	id := startPauseSweep(t)
	batch(t, ran)
	if busy := globalNucleiSweepBusy(); busy != "" {
		t.Errorf("a node is free, but: %q", busy)
	}
	for range 3 {
		next <- struct{}{}
	}
	waitFor(t, "it to end", func() bool { return scanStatus(id) == "completed" })
}

// The Scans page and MCP show how many hosts a full sweep has done.
func TestASweepShowsItsHosts(t *testing.T) {
	ran, next := pauseSweep(t)
	id := startPauseSweep(t)
	batch(t, ran)
	if rec := pauseShown(t, id); rec.HostsDone != 0 || rec.HostsTotal != 6 {
		t.Errorf("in the first batch: %d of %d", rec.HostsDone, rec.HostsTotal)
	}
	next <- struct{}{}
	batch(t, ran)
	if rec := pauseShown(t, id); rec.HostsDone != 2 || rec.HostsTotal != 6 {
		t.Errorf("in the second batch: %d of %d", rec.HostsDone, rec.HostsTotal)
	}
	next <- struct{}{}
	next <- struct{}{}
	waitFor(t, "it to end", func() bool { return scanStatus(id) == "completed" })
	if rec := pauseShown(t, id); rec.HostsTotal != 0 {
		t.Errorf("after its end: %d of %d", rec.HostsDone, rec.HostsTotal)
	}
}

// A full scan that someone puts first gets the place of the running one after its batch.
// Then that one goes on, before the one that waited all along.
func TestAFullScanThatIsPutFirst(t *testing.T) {
	ran, next := pauseSweep(t)
	one := startPauseSweep(t)
	batch(t, ran)
	waits := func(id string) bool { return scanStatus(id) == "running" && pauseShown(t, id).WaitsForTurn }
	two := startPauseSweep(t)
	waitFor(t, "the second one to wait", func() bool { return waits(two) })
	three := startPauseSweep(t)
	waitFor(t, "the third one to wait", func() bool { return waits(three) })
	if text, bad := control(t, "run_first", three); bad || !strings.Contains(text, "It runs next") {
		t.Fatal(text)
	}
	if !pauseShown(t, three).RunFirst || pauseShown(t, two).RunFirst || pauseShown(t, one).RunFirst {
		t.Error("only the third one goes first")
	}

	next <- struct{}{}
	if got := batch(t, ran); got != "https://a https://b" || !waits(two) {
		t.Fatalf("the third one did not start: %q", got)
	}
	waitFor(t, "the first one to make room", func() bool { return waits(one) && !waits(three) })
	for range 2 {
		next <- struct{}{}
		if batch(t, ran); waits(three) {
			t.Fatal("it made room for one that waits")
		}
	}
	next <- struct{}{}
	if got := batch(t, ran); got != "https://c https://d" || !waits(two) {
		t.Fatalf("the first one did not go on: %q", got)
	}
	for range 4 { // two batches of the first one, three of the second
		next <- struct{}{}
		batch(t, ran)
	}
	next <- struct{}{}
	for _, id := range []string{one, two, three} {
		waitFor(t, "all to end", func() bool { return scanStatus(id) == "completed" })
	}
	if n, used := globalSweepActive.Load(), sweepSlots.Used(); n != 0 || used != 0 {
		t.Errorf("left: %d sweeps, %d places", n, used)
	}
	if text, bad := control(t, "run_first", three); !bad || !strings.Contains(text, "does not wait any more: it is completed") {
		t.Errorf("a scan that is over: %s", text)
	}
}
