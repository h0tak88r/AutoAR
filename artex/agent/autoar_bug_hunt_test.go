package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// In the mode Bug hunt no low becomes a finding or a reason to look at the next route. In the
// mode Pentest, and for a task of ARTEX, all stays as it was.
func TestBugHuntLeavesOutLows(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("bug hunt", "bug hunt", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	switchTo := func(on bool) {
		t.Helper()
		if err := d.SetBugHunt(context.Background(), task.ID, on, "tester", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	report := func(severity, more string) (refused bool, text string) {
		t.Helper()
		n++
		before := len(findingNodes(t, ts))
		res := callGuardTool(t, ts.addFinding(), fmt.Sprintf(`{"vulnclass":"Class %d","name":"Flaw %d in /route%d","severity":%q,"summary":"GET /route%d shows it"%s}`, n, n, n, severity, n, more))
		if added := len(findingNodes(t, ts)) - before; res.IsError == (added == 1) {
			t.Errorf("%s: error %v, %d findings added: %s", severity, res.IsError, added, res.Flatten())
		}
		return res.IsError, res.Flatten()
	}
	const high = `,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"`

	if refused, text := report("low", ""); refused || bugHuntBlock(ts.ts) != "" {
		t.Errorf("a hunt that nobody switched refuses a low: %s", text)
	}
	switchTo(true)
	for _, severity := range []string{"low", "Low", "info", "informational"} {
		if refused, text := report(severity, ""); !refused || !strings.Contains(text, "mode Bug hunt") || !strings.Contains(text, "medium or worse result") {
			t.Errorf("%s in a bug hunt: %v %s", severity, refused, text)
		}
	}
	for _, severity := range []string{"medium", "high", "critical"} {
		if refused, text := report(severity, ""); refused {
			t.Errorf("%s in a bug hunt is refused: %s", severity, text)
		}
	}
	if refused, text := report("low", high); refused {
		t.Errorf("a finding whose vector is high is refused: %s", text)
	}
	if block := bugHuntBlock(ts.ts); !strings.Contains(block, "Mode of this hunt: Bug hunt") || !strings.Contains(block, "step to something worse") {
		t.Errorf("the agents read %q", block)
	}
	all := findingNodes(t, ts)
	if kept := ts.worthSweeping(all); len(kept) != len(all)-2 { // the low from before the change, and the one that is recorded as low
		t.Errorf("%d of %d findings are looked for elsewhere", len(kept), len(all))
	}
	switchTo(false)
	if refused, text := report("low", ""); refused || bugHuntBlock(ts.ts) != "" {
		t.Errorf("a pentest refuses a low: %s", text)
	}
	if all = findingNodes(t, ts); len(ts.worthSweeping(all)) != len(all) {
		t.Error("a pentest leaves lows out of its sweeps")
	}
}

// Without a hunt, or when its mode cannot be read, nothing is left out.
func TestBugHuntIsOffWhenUnknown(t *testing.T) {
	if bugHunt(nil) || bugHuntBlock(nil) != "" {
		t.Error("agents without a hunt are in the mode Bug hunt")
	}
	d := testDB(t)
	ts := NewToolSet(d.Exploration(1<<40), "worker")
	if bugHunt(ts.ts) {
		t.Error("a hunt that does not exist is in the mode Bug hunt")
	}
	_ = d.Close()
	if _, low := ts.lowNotReported("low", nil); low {
		t.Error("a low is lost when the mode cannot be read")
	}
}
