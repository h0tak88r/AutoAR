package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type stagnationFixture struct {
	t    *testing.T
	e    *Engine
	l    *stagnationLink
	task string
}

func newStagnationFixture(t *testing.T, m *Manager, task string) *stagnationFixture {
	t.Helper()
	e := NewEngine(m)
	m.stagnation = newStagnationLink(m, traffic.NewStagnationTracker(25))
	t.Cleanup(m.stagnation.stop)
	return &stagnationFixture{t: t, e: e, l: m.stagnation, task: task}
}

func (f *stagnationFixture) start(intent int64) {
	f.e.registerWorkForTask(f.task, intent, func(error) {})
}

// send observes n identical answers of POST /index.php to intent (0: unknown).
func (f *stagnationFixture) send(intent int64, n int) {
	f.sendTimed(intent, make([]int64, n)...)
}

// sendTimed is send for answers that took these milliseconds.
func (f *stagnationFixture) sendTimed(intent int64, durations ...int64) {
	for _, d := range durations {
		f.l.observed(traffic.Observed{
			ID: "1700000000-0001", TaskID: f.task, IntentID: intent, Method: "POST", URL: "http://app.example.test/index.php",
			Host: "app.example.test", Template: "/index.php", Status: 200,
			RespHeader: http.Header{"Content-Type": []string{"text/html"}}, RespBody: []byte("<html>login</html>"),
			DurationMS: d,
		})
	}
	f.l.wait()
}

// blocked says how the next call of a tool by an intent is answered.
func (f *stagnationFixture) blocked(intent int64, tool string) string {
	f.t.Helper()
	h := steerHooks{warnFor: func(name string, input []byte) (string, bool) { return f.e.drainWarnForTool(intent, name, input) }}
	blocked, msg, _ := h.PreToolUse(context.Background(), tool, nil)
	switch {
	case !blocked:
		return ""
	case strings.HasPrefix(msg, "[Target health] "):
		return "health"
	case strings.HasPrefix(msg, "[Stagnation detector] "):
		_, tier, _ := strings.Cut(msg, "(warning tier ")
		tier, _, _ = strings.Cut(tier, ",")
		return "tier " + tier
	}
	return msg
}

func (f *stagnationFixture) expect(when string, intent int64, tool, want string) {
	f.t.Helper()
	if got := f.blocked(intent, tool); got != want {
		f.t.Fatalf("%s: %s of intent %d is answered %q, want %q", when, tool, intent, got, want)
	}
}

// A worker that loops is stopped at every tier; its neighbour never is.
func TestStagnationBlocksOnlyTheIntentThatLoops(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.start(42)
	f.send(41, 24)
	f.expect("24 requests", 41, "Bash", "")
	for _, step := range []struct {
		more int
		tier string
	}{{1, "tier 25"}, {50, "tier 75"}, {75, "tier 150"}} {
		f.send(41, step.more)
		f.expect("loop", 41, "Bash", step.tier)
		f.expect("loop, warned already", 41, "Bash", "")
		f.expect("loop of 41", 42, "Bash", "")
	}
}

// A new intent on the same route starts from zero, and is stopped by its own loop.
func TestStagnationBudgetStartsWithTheIntent(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.send(41, 24)
	f.e.detachWork(41)
	f.start(42)
	f.send(42, 24)
	f.expect("24 requests after the 24 of 41", 42, "Bash", "")
	f.send(42, 1)
	f.expect("25 of its own", 42, "Bash", "tier 25")

	// The same intent resumed later is a new run as well.
	f.e.detachWork(42)
	f.start(42)
	f.send(42, 24)
	f.expect("resumed", 42, "Bash", "")

	// A command left behind by an intent that ended warns nobody.
	f.start(43)
	f.e.detachWork(42)
	f.send(42, 25)
	f.expect("requests of an ended intent", 43, "Bash", "")
	f.expect("requests of an ended intent", 42, "Bash", "")
	f.start(42) // they do not count for its next run either
	f.send(42, 25)
	f.expect("resumed after them", 42, "Bash", "tier 25")
}

// A time-based blind extraction gets the same page every time: its delay is the
// answer. The same page at one slow speed is a loop.
func TestStagnationSparesATimeBasedExtraction(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.start(42)
	for range 60 {
		f.sendTimed(41, 1010, 12, 1004, 1007, 9)
		f.sendTimed(42, 1010, 960, 1004, 1040, 990)
	}
	f.expect("extraction of 300 requests", 41, "Bash", "")
	f.expect("loop on a slow server", 42, "Bash", "tier 25")
}

// An intent that ended leaves no streak behind.
func TestStagnationForgetsAnEndedIntent(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	sample := traffic.StagnationSample{TaskID: "7", IntentID: 41, Host: "app.example.test", Method: "GET", Template: "/", StatusCode: 404}
	f.l.tracker.Observe(sample)
	if ev := f.l.tracker.Observe(sample); ev.Consecutive != 2 {
		t.Fatalf("while it runs: %+v, want a streak of 2", ev)
	}
	f.e.detachWork(41)
	if ev := f.l.tracker.Observe(sample); !ev.Novelty {
		t.Fatalf("after it ended: %+v, want a new streak", ev)
	}
}

// Samples without an intent warn the whole task, as before. Their streak starts
// again with an intent that runs alone, and goes on while another one runs.
func TestStagnationWithoutAnIntent(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.send(0, 24)
	f.e.detachWork(41)
	f.start(42)
	f.send(0, 24)
	f.expect("a new intent alone", 42, "Bash", "")
	f.start(43)
	f.send(0, 1)
	f.expect("a new intent next to another", 42, "Bash", "tier 25")
	f.expect("a new intent next to another", 43, "Bash", "tier 25")
}

// The file tools send no request: a stagnation warning waits for the next one that can.
func TestStagnationWarningSparesFileTools(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.send(41, 25)
	for _, tool := range []string{"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "record_fact", "RaceHTTP", "AuthMatrix", "verify_sqli", "verify_timing", "verify_graphql", "verify_jwt_oidc"} {
		f.expect("stagnation", 41, tool, "")
	}
	f.expect("stagnation", 41, "batch_probe", "tier 25")
}

// An outage concerns every worker, whoever saw it.
func TestTargetHealthStillWarnsTheWholeTask(t *testing.T) {
	t.Parallel()
	f := newStagnationFixture(t, &Manager{}, "7")
	f.start(41)
	f.start(42)
	f.send(41, 25)
	for i := range 16 {
		status := 502
		if i == 0 {
			status = 200
		}
		f.l.observed(traffic.Observed{ID: "1700000000-0002", TaskID: "7", IntentID: 41, Method: "GET", URL: "http://app.example.test/",
			Host: "app.example.test", Template: []string{"/a", "/b"}[i%2], Status: status, RespHeader: http.Header{}})
	}
	f.l.wait()
	f.expect("outage", 42, "Bash", "health")
	f.expect("outage", 42, "Bash", "")
	got := []string{f.blocked(41, "Bash"), f.blocked(41, "Bash")}
	if fmt.Sprint(got) != "[tier 25 health]" {
		t.Fatalf("intent 41 is answered %v, want its own loop and the outage", got)
	}
}

// Coverage mode: the cell is marked as before, and the warning goes to the intent.
func TestStagnationOfAnIntentMarksTheFrontierPG(t *testing.T) {
	d := openToolsPG(t)
	task, err := d.CreateTaskWithOptions("stagnation frontier", "g", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`INSERT INTO coverage_frontier(task_id, surface, risk_area, vector) VALUES ($1,'http://app.example.test/index.php','injection','http:post')`, task.ID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(task.ID, 10)
	f := newStagnationFixture(t, &Manager{assets: d.Assets(), tasks: map[string]*Task{id: {ID: id, TaskMode: db.TaskModeCoverage}}}, id)
	f.start(41)
	f.start(42)
	f.send(41, 25)
	f.expect("coverage mode", 42, "Bash", "")
	f.expect("coverage mode", 41, "Bash", "tier 25")
	var n int
	if err := d.QueryRow(`SELECT stagnation_count FROM coverage_frontier WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("stagnation_count = %d, %v, want 1", n, err)
	}
}

// The proxy learns the intent of a Bash call from the engine.
func TestBashLoopSessionNamesTheIntent(t *testing.T) {
	t.Parallel()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	session := bashLoopHooks(tr).Begin("7", 41, nil)
	if got := tr.BashLoopGuard().IntentOf("7", session.CallToken); got != 41 {
		t.Fatalf("the call belongs to intent %d, want 41", got)
	}
	session.Command(`printf 'Content-Length: 6\r\nTransfer-Encoding: chunked\r\n' | nc app.test 80`)
	if text := session.Finish(); !strings.Contains(text, "[ARTEX tool hint]") {
		t.Fatalf("the proxy does not read the command: %q", text)
	}
}
