package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

const (
	leaseApp = "app.example.test" // of banApp
	leaseAPI = "api.example.test"
)

// leaseClock is the time of a guard in a test.
type leaseClock struct{ now atomic.Int64 }

func (c *leaseClock) set(guard *intercept.StatefulTargetGuard) *leaseClock {
	c.now.Store(time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC).UnixNano())
	guard.SetClock(func() time.Time { return time.Unix(0, c.now.Load()) })
	return c
}

func (f *banFixture) wantClaims(ids ...int64) {
	f.t.Helper()
	for i, want := range ids {
		if got := f.claim(); got != want {
			f.t.Fatalf("claim %d took #%d, want #%d", i+1, got, want)
		}
	}
}

// putBack marks an intent as one that waits for hosts.
func putBack(in *db.Node, hosts ...string) {
	var p map[string]any
	_ = json.Unmarshal(in.Payload, &p)
	p["lease_hosts"], p["lease_tries"] = hosts, 1
	in.Payload, _ = json.Marshal(p)
}

func TestCheckOfATakenHostIsPassedOver(t *testing.T) {
	newHunt := func(t *testing.T) (*banFixture, *intercept.StatefulTargetGuard) {
		f := newBanFixture(t, "Test "+banApp+" and "+banAPI)
		return f, f.e.statefulGuardForTask(f.task)
	}
	t.Run("the claim counts", func(t *testing.T) {
		f, guard := newHunt(t)
		f.intent(1, 9, "Create an item on "+banApp)
		f.intent(2, 8, "Delete the item of "+banApp)
		waits := f.intent(3, 7, "") // its text says nothing about a change
		waits.Payload = json.RawMessage(`{"summary":"Check the cart of app.example.test","wait_for_lease":true}`)
		f.intent(4, 5, "Upload a file to "+banAPI)
		f.intent(5, 4, "Submit the form of "+banAPI)
		f.intent(6, 1, "Look at "+banApp)
		// Whatever the priority, then the changing ones by priority: no worker stands idle.
		f.wantClaims(1, 4, 6, 2, 3, 5, 0)
		for id := range int64(7) {
			guard.ReleaseIntent("7", id)
		}
		f.intent(7, 9, "Create an item on "+banApp)
		f.intent(8, 1, "Look at "+banApp)
		f.wantClaims(7, 8)
	})
	t.Run("free again", func(t *testing.T) {
		f, guard := newHunt(t)
		f.intent(1, 9, "Create an item on "+banApp)
		f.intent(2, 8, "Delete the item of "+banApp)
		f.intent(3, 1, "Look at "+banApp)
		f.wantClaims(1)
		guard.ReleaseIntent("7", 1)
		f.wantClaims(2, 3, 0)
	})
	t.Run("a reservation and a line", func(t *testing.T) {
		f, guard := newHunt(t)
		guard.AcquireMutationLease("7", leaseApp, 90)
		f.intent(1, 9, "Create an item on "+banApp)
		f.intent(2, 5, "Create an item on "+banAPI)
		f.wantClaims(2, 1)
		guard.AcquireMutationLease("7", leaseApp, 91) // stands in line now
		guard.ReleaseIntent("7", 90)
		guard.ReleaseIntent("7", 1)
		f.intent(3, 9, "Create an item on "+banApp)
		f.intent(4, 1, "Look at "+banAPI)
		f.wantClaims(4, 3)
	})
	t.Run("over many pages", func(t *testing.T) {
		f, guard := newHunt(t)
		guard.AcquireMutationLease("7", leaseApp, 9000)
		for id := range int64(2*banFrontier + 5) {
			f.intent(id+1, 9, "Create an item on "+banApp)
		}
		f.intent(8000, 1, "Look at "+banApp)
		f.wantClaims(8000, 1, 2)
	})
	t.Run("with a ban", func(t *testing.T) {
		f, guard := newHunt(t)
		guard.AcquireMutationLease("7", leaseApp, 90)
		guard.AcquireMutationLease("7", leaseAPI, 91)
		f.intent(1, 9, "Create an item on "+banAPI)
		f.intent(2, 8, "Create an item on "+banApp)
		f.intent(3, 1, "Look at "+banApp)
		f.ban(banAPI, 2400)
		f.wantClaims(3, 2, 0) // the banned host gets nothing, also when nothing else is left
	})
	t.Run("one that was put back", func(t *testing.T) {
		f, guard := newHunt(t)
		var clock leaseClock
		clock.set(guard)
		guard.AcquireMutationLease("7", leaseApp, 90)
		putBack(f.intent(1, 9, "Look at "+banApp), leaseApp)
		f.wantClaims(0) // it read already, so it has nothing to do without the host
		f.intent(2, 1, "Look at "+banApp)
		f.wantClaims(2, 0)
		clock.now.Add(int64(intercept.LeaseHandOver))
		f.wantClaims(1) // the holder changes nothing any more
	})
	t.Run("ones that were put back go before new ones", func(t *testing.T) {
		f, guard := newHunt(t)
		guard.AcquireMutationLease("7", leaseApp, 90)
		putBack(f.intent(1, 5, "Delete the item of "+banApp), leaseApp)
		putBack(f.intent(2, 4, "Upload a file to "+banApp), leaseApp)
		putBack(f.intent(3, 9, "Upload a file to "+banAPI), leaseAPI)
		guard.AcquireMutationLease("7", leaseAPI, 92)
		for id := range int64(4) {
			f.intent(10+id, 7-int(id), "Create an item on "+banApp) // 7, 6, 5 and 4
		}
		f.intent(20, 1, "Create an item on "+banAPI)
		f.wantClaims(10, 11, 0) // the others wait until #1, #2 and #3 had their hosts
		for _, id := range []int64{90, 10, 11} {
			guard.ReleaseIntent("7", id)
		}
		take := func(ids ...int64) { // as their runs do; the last one ends them all
			t.Helper()
			for _, id := range ids {
				f.wantClaims(id)
				guard.TakeHosts("7", id, "", []string{leaseApp})
			}
			f.wantClaims(0)
			for _, id := range ids {
				guard.ReleaseIntent("7", id)
			}
		}
		take(1, 12) // #12 matters more than #2, which still waits
		take(2, 13)
		guard.ReleaseIntent("7", 92)
		f.wantClaims(3)
	})
	t.Run("the guard is off", func(t *testing.T) {
		t.Setenv(intercept.StatefulGuardEnv, "0")
		f, _ := newHunt(t)
		f.intent(1, 9, "Create an item on "+banApp)
		f.intent(2, 8, "Delete the item of "+banApp)
		f.intent(3, 1, "Look at "+banApp)
		f.wantClaims(1, 2, 3)
	})
}

// Two workers that look at the same moment do not take two checks that change one host.
func TestTwoClaimsAtOnce(t *testing.T) {
	for range 20 {
		f := newBanFixture(t, "Test "+banApp)
		f.intent(1, 9, "Create an item on "+banApp)
		f.intent(2, 9, "Delete the item of "+banApp)
		f.intent(3, 1, "Look at "+banApp)
		f.intent(4, 1, "Look at "+banApp+"/help")
		var wg sync.WaitGroup
		got := make([]int64, 3)
		for i := range got {
			wg.Go(func() { got[i] = f.claim() })
		}
		wg.Wait()
		slices.Sort(got)
		if !slices.Equal(got, []int64{1, 3, 4}) {
			t.Fatalf("claimed %v", got)
		}
	}
}

// leaseModel is a worker model whose turns a test writes. A turn sends its tool calls
// itself, through the guard, and ends with a tool call for the worker or with "".
type leaseModel struct {
	turn  func(ctx context.Context, n int, req llm.CompletionRequest) (tool string, input any)
	turns atomic.Int64 // of this run
	calls atomic.Int64
}

func (m *leaseModel) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	n := int(m.turns.Add(1))
	tool, input := m.turn(ctx, n, req)
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if tool != "" {
		raw, _ := json.Marshal(input)
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprint("call-", m.calls.Add(1)), ToolName: tool},
			{Type: llm.SEToolInputJSON, Text: string(raw)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (m *leaseModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, m.Stream, req)
}

// asCall runs a request as the hooks of package guard run a Bash call.
func asCall(ctx context.Context, command string, during func()) error {
	in, _ := json.Marshal(map[string]string{"command": command})
	intercept.BeginStatefulCall(ctx, "Bash", in)
	defer intercept.EndStatefulCall(ctx, "Bash", in)
	if err := intercept.CheckStatefulTool(ctx, "Bash", in, "", ""); err != nil {
		return err
	}
	during()
	intercept.RecordStatefulReadOnly(ctx, "Bash", in, "", "")
	return nil
}

const (
	leaseRead   = "curl -s https://" + leaseApp + "/items"
	leaseChange = "curl -X POST https://" + leaseApp + "/items -d '{}'"
	leaseNeed   = "The mutation lease for " + leaseApp + " is free, then go on with the change"
)

func factCall(outcome, summary, need string) (string, any) {
	fact := map[string]any{"summary": summary, "evidence": "HTTP 200", "confidence": "observed", "source": "tool_output"}
	if outcome != "" {
		fact["outcome"], fact["revisit_condition"] = outcome, need
	}
	return "record_fact", map[string]any{"facts": []any{fact}}
}

func (b *blockerTest) facts(t *testing.T, intent int64) (out []string) {
	t.Helper()
	ids, err := b.task.Store.FactsYielded(intent)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		n := b.node(t, id)
		var p struct {
			Summary string `json:"summary"`
			Why     string `json:"dismissed_because"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		out = append(out, strings.TrimSuffix(n.State+": "+p.Summary+" "+p.Why, " "))
	}
	return out
}

// leaseTest is a hunt whose check changes app.example.test, which #9001 has reserved.
type leaseTest struct {
	*blockerTest
	guard  *intercept.StatefulTargetGuard
	clock  leaseClock
	model  *leaseModel
	worker *agent.Worker
}

func newLeaseTest(t *testing.T) *leaseTest {
	b := newBlockerTest(t)
	l := &leaseTest{blockerTest: b, guard: b.e.statefulGuardForTask(b.task), model: &leaseModel{}}
	l.worker = agent.NewWorker(l.model, "test-model", b.m.dir, transcript.NewStore(t.TempDir()), 0, 8)
	l.clock.set(l.guard)
	l.guard.RecordBaseline(b.task.ID, leaseApp)
	l.guard.AcquireMutationLease(b.task.ID, leaseApp, 9001)
	return l
}

func (l *leaseTest) run(t *testing.T) bool {
	l.model.turns.Store(0)
	return l.e.runWorkerStep(t.Context(), l.task, "work#1", l.worker)
}

func (l *leaseTest) use(t *testing.T, id int64) hostUse { return hostUseOf(l.node(t, id)) }

func TestCheckWithoutItsHostGoesBackToTheQueue(t *testing.T) {
	l := newLeaseTest(t)
	id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
	refused := func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
		switch n {
		case 1:
			if err := asCall(ctx, leaseChange, func() {}); err == nil {
				t.Error("the change was not refused")
			}
			return factCall("", "the list has 3 items", "")
		case 2:
			return factCall("blocked", "The item could not be created", leaseNeed)
		}
		return "", nil
	}
	l.model.turn = refused
	if !l.run(t) {
		t.Fatal("the check did not run")
	}
	if n, u := l.node(t, id), l.use(t, id); n.State != "open" || u.Tries != 1 || !slices.Equal(u.Waited, []string{leaseApp}) {
		t.Fatalf("the check is %s: %s", n.State, n.Payload)
	}
	want := []string{"confirmed: the list has 3 items", "dismissed: The item could not be created The check goes back to the queue and goes on when the host is free."}
	if got := l.facts(t, id); !slices.Equal(got, want) || len(l.open(t)) != 0 {
		t.Fatalf("its facts are %q, open blockers %v", got, l.open(t))
	}

	// Not before the host is free. Then it has the host at once, and goes on.
	if l.run(t) {
		t.Fatal("it ran while the host was reserved")
	}
	l.guard.ReleaseIntent(l.task.ID, 9001)
	l.model.turn = func(ctx context.Context, n int, req llm.CompletionRequest) (string, any) {
		if n > 1 {
			return "", nil
		}
		var before, told string
		for _, m := range req.Messages {
			before, told = before+told, m.Text()
		}
		if !strings.Contains(before, "Create an item on") || !strings.Contains(told, leaseApp+" is free now and reserved for you") || strings.Contains(told, "Create an item on") {
			t.Errorf("it does not go on from before: %q, then %q", before, told)
		}
		if err := asCall(ctx, leaseChange, func() {}); err != nil {
			t.Error(err)
		}
		if sts := l.guard.LeaseStatuses(l.task.ID, leaseApp); len(sts) != 1 || sts[0].HolderIntentID != id {
			t.Errorf("the host is held by %+v", sts)
		}
		return factCall("", "the item was created", "")
	}
	if !l.run(t) {
		t.Fatal("it does not run when the host is free")
	}
	if n, u := l.node(t, id), l.use(t, id); n.State != "done" || u.putBack() || u.Tries != 1 {
		t.Fatalf("the check is %s: %s", n.State, n.Payload)
	}
	if !l.guard.Quiet(l.task.ID) {
		t.Error("it left something reserved")
	}
}

// After LeaseTries it ends, and its fact is a note of the planner.
func TestCheckIsPutBackThreeTimes(t *testing.T) {
	l := newLeaseTest(t)
	id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
	l.model.turn = func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
		if n > 1 {
			return "", nil
		}
		// Another one gets the host first, every time.
		l.guard.ReleaseIntent(l.task.ID, id)
		l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001)
		if err := asCall(ctx, leaseChange, func() {}); err == nil {
			t.Error("the change was not refused")
		}
		return factCall("blocked", fmt.Sprint("The item could not be created, run ", l.use(t, id).Tries+1), leaseNeed)
	}
	for try := 1; try <= db.LeaseTries+1; try++ {
		if !l.run(t) {
			t.Fatalf("run %d did not start", try)
		}
		want, tries := "open", try
		if try > db.LeaseTries {
			want, tries = "done", db.LeaseTries
		}
		if n, u := l.node(t, id), l.use(t, id); n.State != want || u.Tries != tries || u.putBack() != (want == "open") {
			t.Fatalf("after run %d it is %s: %s", try, n.State, n.Payload)
		}
		l.guard.ReleaseIntent(l.task.ID, 9001)
	}
	facts := l.facts(t, id)
	if len(facts) != db.LeaseTries+1 || facts[db.LeaseTries] != "confirmed: The item could not be created, run 4" || len(l.open(t)) != 0 {
		t.Fatalf("facts %q, open blockers %v", facts, l.open(t))
	}
	l.e.Resume(l.task) // and a restart does not change that
	if s := l.node(t, id).State; s != "done" {
		t.Fatalf("it is %s after a resume", s)
	}
}

// One that got the host in the end is finished, whatever it wrote before.
func TestCheckThatGotItsHostIsFinished(t *testing.T) {
	l := newLeaseTest(t)
	id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
	l.model.turn = func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
		switch n {
		case 1:
			if err := asCall(ctx, leaseChange, func() {}); err == nil {
				t.Error("the change was not refused")
			}
			return factCall("blocked", "The item could not be created", leaseNeed)
		case 2:
			l.guard.ReleaseIntent(l.task.ID, 9001)
			if err := asCall(ctx, leaseChange, func() {}); err != nil {
				t.Error(err)
			}
			return factCall("", "the item was created", "")
		}
		return "", nil
	}
	l.run(t)
	want := []string{"dismissed: The item could not be created The check got the host after that.", "confirmed: the item was created"}
	if n := l.node(t, id); n.State != "done" || !slices.Equal(l.facts(t, id), want) {
		t.Fatalf("the check is %s, its facts %q", n.State, l.facts(t, id))
	}
}

// A pause, a stop and a hunt that ends keep their own ways.
func TestStoppedCheckIsNotPutBack(t *testing.T) {
	l := newLeaseTest(t)
	id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
	l.model.turn = func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
		if err := asCall(ctx, leaseChange, func() {}); err == nil {
			t.Error("the change was not refused")
		}
		l.e.Pause(l.task.ID, agent.AbortPausedByUser)
		<-ctx.Done()
		return "", nil
	}
	l.run(t)
	if n, u := l.node(t, id), l.use(t, id); n.State != "open" || u.putBack() || u.Tries != 0 {
		t.Fatalf("after a pause it is %s: %s", n.State, n.Payload)
	}
	if hosts := l.guard.RunHosts(l.task.ID, id).Refused; len(hosts) != 0 || l.guard.HostsFree(l.task.ID, 5, []string{leaseApp}) {
		t.Fatalf("it still stands in line for %v", hosts)
	}
	l.guard.ReleaseIntent(l.task.ID, 9001)
	if !l.guard.HostsFree(l.task.ID, 5, []string{leaseApp}) {
		t.Fatal("it still stands in line")
	}
}

// What had only waited for a reservation before this version came goes on when the hunt
// starts or resumes, once.
func TestFinishedChecksThatOnlyWaitedGoOn(t *testing.T) {
	b := newBlockerTest(t)
	b.e.statefulGuardForTask(b.task).RecordBaseline(b.task.ID, leaseAPI)
	summary := "Create an item on https://" + leaseApp + "/items"
	only := b.check(t, summary, "done", "")
	onlyFact := b.blocked(t, only, "The change could not be sent", leaseNeed)
	b.blocked(t, only, "Neither could the second", "the mutation lease of "+leaseApp)
	unsaid := b.check(t, "Test the second host", "exhausted", "")
	b.blocked(t, unsaid, "The change could not be sent", "mutation lease for "+leaseAPI+" is released")
	mixed := b.check(t, summary, "done", "")
	mixedFact := b.blocked(t, mixed, "The change could not be sent", "The mutation lease for "+leaseApp+" is free, and a second test account")
	stopped := b.check(t, summary, "stopped", "")
	b.blocked(t, stopped, "The change could not be sent", leaseNeed)
	closed := b.check(t, summary, "done", "")
	closedFact := b.blocked(t, closed, "The change could not be sent", leaseNeed)
	if err := b.task.Store.AnswerBlocker(t.Context(), closedFact, "", "", "not needed", "not_needed"); err != nil {
		t.Fatal(err)
	}
	taken := b.check(t, summary, "done", "")
	takenFact := b.blocked(t, taken, "The change could not be sent", leaseNeed)
	b.check(t, fmt.Sprintf("Go on with #%d on https://%s/items", takenFact, leaseApp), "done", "")

	b.e.Resume(b.task)
	for id, want := range map[int64]string{only: "open", unsaid: "open", mixed: "done", stopped: "stopped", closed: "done", taken: "done"} {
		if n := b.node(t, id); n.State != want {
			t.Errorf("#%d is %s, want %s: %s", id, n.State, want, n.Payload)
		}
	}
	if u := hostUseOf(b.node(t, only)); !slices.Equal(u.Waited, []string{leaseApp}) || u.Tries != 1 {
		t.Errorf("it waits for %v, try %d", u.Waited, u.Tries)
	}
	if u := hostUseOf(b.node(t, unsaid)); !slices.Equal(u.Waited, []string{leaseAPI}) {
		t.Errorf("the host is only in the fact, and it waits for %v", u.Waited)
	}
	if s := b.node(t, onlyFact).State; s != "dismissed" {
		t.Errorf("the fact is %s", s)
	}
	open := b.open(t)
	if q := open[strconv.FormatInt(mixedFact, 10)]; len(open) != 1 || q.Needs == "" || strings.Contains(q.Needs, "lease") {
		t.Errorf("a person reads %+v", open)
	}
	b.e.Resume(b.task)
	if u := hostUseOf(b.node(t, only)); u.Tries != 1 {
		t.Errorf("a second resume put it back again: %d", u.Tries)
	}
}

// A command that goes on in the background keeps the host until it ends.
func TestBackgroundCommandKeepsItsHost(t *testing.T) {
	guard := intercept.NewStatefulTargetGuard()
	clock := new(leaseClock).set(guard)
	guard.RecordBaseline("7", leaseApp)
	ctx := intercept.WithStatefulActor(intercept.WithStatefulGuard(t.Context(), guard), "7", 1)
	tasks, err := actool.NewManager("lease-" + strconv.FormatInt(time.Now().UnixNano(), 10))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tasks.Cleanup)
	tc := &actool.ToolContext{Tasks: tasks, WorkingDir: t.TempDir()}
	bash := keepsHosts(actool.NewBash())
	// The guard reads the change of the first command, and the second one stands for it.
	run := func(command string, background bool) {
		t.Helper()
		if err := asCall(ctx, leaseChange, func() {
			in, _ := json.Marshal(map[string]any{"command": command, "run_in_background": background})
			if res, err := bash.Call(ctx, in, tc); err != nil || res.IsError {
				t.Fatalf("%v %s", err, res.Flatten())
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	free := func() bool { return guard.HostsFree("7", 2, []string{leaseApp}) }
	run("true", false)
	clock.now.Add(int64(intercept.LeaseHandOver))
	if !free() {
		t.Fatal("a command that has ended keeps the host")
	}
	run("sleep 600", true)
	clock.now.Add(int64(10 * time.Minute))
	guard.Heartbeat("7", 1)
	if free() {
		t.Fatal("the host is free while the command runs")
	}
	for _, task := range tasks.List() {
		if !task.Status.Terminal() {
			_ = tasks.Kill(task.ID)
		}
	}
	waitUntil(t, "the command to end", func() bool {
		return !slices.ContainsFunc(tasks.List(), func(i actool.TaskInfo) bool { return !i.Status.Terminal() })
	})
	if free() {
		t.Fatal("the command ended a moment ago")
	}
	clock.now.Add(int64(intercept.LeaseHandOver))
	if !free() {
		t.Fatal("the command has ended, and the host stays reserved")
	}
}

// playedHunt is a hunt on one host in a time of its own: the clock goes on when every check
// that runs sleeps.
type playedHunt struct {
	*testing.T
	guard *intercept.StatefulTargetGuard
	task  string
	clock leaseClock
	mu    sync.Mutex
	runs  int // checks that run
	sleep []playedSleep

	state    int  // of the host, another one with every change
	changing int  // changes that run
	beside   bool // a check read while another one changed the host
	checks   map[string]*playedCheck
}

type playedSleep struct {
	until int64
	woken chan struct{}
}

// playedCheck is what a check has done, over all its runs.
type playedCheck struct {
	mu      sync.Mutex
	rng     *rand.Rand
	changes int
	saw     int // the state of the host it compares with
	gaveUp  int
	done    bool
}

func (h *playedHunt) begin() { h.mu.Lock(); h.runs++; h.mu.Unlock() }

func (h *playedHunt) end() { h.mu.Lock(); h.runs--; h.goOn(); h.mu.Unlock() }

func (h *playedHunt) goOn() {
	if len(h.sleep) == 0 || len(h.sleep) < h.runs {
		return
	}
	slices.SortStableFunc(h.sleep, func(a, b playedSleep) int { return cmp.Compare(a.until, b.until) })
	h.clock.now.Store(max(h.clock.now.Load(), h.sleep[0].until))
	close(h.sleep[0].woken)
	h.sleep = h.sleep[1:]
}

func (h *playedHunt) wait(ctx context.Context, seconds int) {
	s := playedSleep{h.clock.now.Load() + int64(seconds)*int64(time.Second), make(chan struct{})}
	h.mu.Lock()
	h.sleep = append(h.sleep, s)
	h.goOn()
	h.mu.Unlock()
	select {
	case <-s.woken:
	case <-ctx.Done():
	}
}

func (h *playedHunt) reads(ctx context.Context, c *playedCheck) {
	for range 2 { // the first one after the host passed on is refused, and says so
		err := asCall(ctx, leaseRead, func() {
			h.mu.Lock()
			c.saw = h.state
			h.beside = h.beside || h.changing > 0
			h.mu.Unlock()
			h.wait(ctx, 2)
		})
		if err == nil {
			return
		}
		if !strings.Contains(err.Error(), "do not compare it with what you read before") {
			h.Errorf("a read is refused: %v", err)
		}
	}
	h.Error("a second read is refused too")
}

// change is what the host sees of one.
func (h *playedHunt) change(ctx context.Context, id int64, c *playedCheck) {
	h.mu.Lock()
	if h.changing++; h.changing > 1 {
		h.Errorf("#%d: %d changes at once", id, h.changing)
	}
	if h.state != c.saw {
		h.Errorf("#%d compares with state %d of the host, which is %d", id, c.saw, h.state)
	}
	h.state++
	h.mu.Unlock()
	h.wait(ctx, 5+c.rng.IntN(180))
	h.mu.Lock()
	h.changing--
	h.state++
	c.saw = h.state
	h.mu.Unlock()
}

// changes sends one change, and reports false when the check gives up waiting for the host.
func (h *playedHunt) changes(ctx context.Context, id int64, c *playedCheck) bool {
	waits := 0
	for range 50 {
		err := asCall(ctx, leaseChange, func() { h.change(ctx, id, c) })
		switch {
		case err == nil:
			return true
		case strings.Contains(err.Error(), "fresh read-only request"):
			h.reads(ctx, c)
			continue
		case !strings.Contains(err.Error(), "wait_for_lease"):
			h.Errorf("#%d: %v", id, err)
			return false
		}
		if waits++; waits > 2 {
			return false
		}
		for range 30 { // wait_for_lease with 300 seconds
			res := h.guard.WaitForMutationLease(ctx, h.task, leaseApp, id, time.Millisecond, time.Millisecond)
			if res.Acquired {
				if res.Note != "" {
					h.reads(ctx, c)
				}
				break
			}
			h.wait(ctx, 10)
		}
	}
	h.Errorf("#%d gets no change through", id)
	return false
}

func (h *playedHunt) turn(ctx context.Context, _ int, req llm.CompletionRequest) (string, any) {
	actor, ok := intercept.StatefulActorFromContext(ctx)
	name, _, _ := strings.Cut(actor.IntentSummary, " of ")
	c := h.checks[name]
	if c == nil {
		h.Errorf("a turn of %q without its guard (%v)", name, ok)
		return "", nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(req.Messages) > 0 && lastToolResult(req.Messages[len(req.Messages)-1:]) != "" {
		h.end()
		return "", nil // it has recorded something
	}
	h.begin()
	if strings.HasPrefix(name, "Look") {
		for range 6 {
			h.wait(ctx, 10+c.rng.IntN(60))
			h.reads(ctx, c)
		}
		c.done = true
		return factCall("", name+" shows a list", "")
	}
	h.wait(ctx, 5+c.rng.IntN(30))
	h.reads(ctx, c)
	for c.changes < 4 {
		if c.changes == 3 { // it thinks for long, and reads, before the last one
			for range 10 {
				h.wait(ctx, 40)
				h.reads(ctx, c)
			}
		}
		if !h.changes(ctx, actor.IntentID, c) {
			c.gaveUp++
			return factCall("blocked", name+" could not be sent", leaseNeed)
		}
		c.changes++
		h.wait(ctx, 5+c.rng.IntN(60))
		if c.changes == 2 { // a script that sends more, while it has the host
			if err := asCall(ctx, "python3 race.py", func() { h.change(ctx, actor.IntentID, c) }); err != nil {
				h.Errorf("%s: %v", name, err)
			}
			h.wait(ctx, 5+c.rng.IntN(60))
		}
	}
	c.done = true
	return factCall("", name+" worked", "")
}

// Eight workers, ten checks that change one host and ten that read it.
func TestHuntOnOneHost(t *testing.T) {
	for seed := range uint64(3) {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			b := newBlockerTest(t)
			h := &playedHunt{T: t, guard: b.e.statefulGuardForTask(b.task), task: b.task.ID, checks: map[string]*playedCheck{}}
			h.clock.set(h.guard)
			began := h.clock.now.Load()
			ids := map[int64]string{}
			ctx, stop := context.WithTimeout(t.Context(), 4*time.Minute)
			defer stop()
			for i := range 20 {
				name, priority := fmt.Sprintf("Update item %d", i/2), 7
				if i%2 == 1 {
					name, priority = fmt.Sprintf("Look at page %d", i/2), 3
				}
				h.checks[name] = &playedCheck{rng: rand.New(rand.NewPCG(seed, uint64(i)))}
				id, err := b.task.Store.AddIntent(map[string]any{"summary": name + " of https://" + leaseApp}, priority, nil, "planner")
				if err != nil {
					t.Fatal(err)
				}
				ids[id] = name
			}
			ended := func() bool {
				for id := range ids {
					if n, err := b.task.Store.GetNode(id); err != nil || n.State == "open" || n.State == "running" {
						return false
					}
				}
				return true
			}
			var wg sync.WaitGroup
			worker := agent.NewWorker(&leaseModel{turn: h.turn}, "test-model", b.m.dir, transcript.NewStore(t.TempDir()), 0, 8)
			for w := range 8 {
				wg.Go(func() {
					for ctx.Err() == nil && !t.Failed() {
						if !b.e.runWorkerStep(ctx, b.task, fmt.Sprint("work#", w+1), worker) {
							if ended() {
								return
							}
							time.Sleep(5 * time.Millisecond)
						}
					}
				})
			}
			wg.Wait()
			again := 0
			for id, name := range ids {
				n, c := b.node(t, id), h.checks[name]
				if n.State != "done" || !c.done {
					t.Errorf("%s ended as %s: %s", name, n.State, n.Payload)
				}
				again += hostUseOf(n).Tries
				for _, f := range b.facts(t, id) {
					if strings.Contains(f, "could not be sent") && !strings.HasPrefix(f, "dismissed: ") {
						t.Errorf("%s left %q", name, f)
					}
				}
			}
			if !h.beside {
				t.Error("no check read the host while another one changed it")
			}
			if open := b.open(t); len(open) != 0 {
				t.Errorf("a person is asked for %+v", open)
			}
			t.Logf("20 checks in %v, %d times one went back to the queue", time.Duration(h.clock.now.Load()-began), again)
		})
	}
}

// again takes the check that was put back, or is still open, and runs it with turn.
func (l *leaseTest) again(t *testing.T, turn func(ctx context.Context, n int, req llm.CompletionRequest) (string, any)) {
	t.Helper()
	l.model.turn = turn
	if !l.run(t) {
		t.Fatal("the check did not run")
	}
}

// What a check needs is judged by what it wrote last, not by whether it ever had a host.
func TestCheckThatLostItsHostGoesOn(t *testing.T) {
	const other = "The mutation lease for " + leaseAPI + " is free, then go on with the change"
	change := func(t *testing.T, ctx context.Context) {
		if err := asCall(ctx, leaseChange, func() {}); err != nil {
			t.Error(err)
		}
	}
	for _, c := range []struct {
		name  string
		turn  func(t *testing.T, l *leaseTest, ctx context.Context, n int) (string, any)
		waits []string // it goes on when these are free, nil when it is finished
		facts []string
	}{
		{"the host passed on before it stopped", func(t *testing.T, l *leaseTest, ctx context.Context, n int) (string, any) {
			switch n {
			case 1:
				l.guard.ReleaseIntent(l.task.ID, 9001)
				change(t, ctx)
				l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001)
				l.clock.now.Add(int64(intercept.LeaseHandOver))
				if ok, _ := l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001); !ok {
					t.Error("the host did not pass on")
				}
				if err := asCall(ctx, leaseRead, func() {}); err == nil {
					t.Error("it is not told")
				}
				return factCall("blocked", "The second change could not be sent", leaseNeed)
			}
			return "", nil
		}, []string{leaseApp}, []string{"dismissed: The second change could not be sent The check goes back to the queue and goes on when the host is free."}},
		{"it only looked who has the host", func(t *testing.T, l *leaseTest, _ context.Context, n int) (string, any) {
			if n == 1 {
				return factCall("blocked", "The change was not sent", leaseNeed)
			}
			return "", nil
		}, []string{leaseApp}, []string{"dismissed: The change was not sent The check goes back to the queue and goes on when the host is free."}},
		{"it got one host and waits for another", func(t *testing.T, l *leaseTest, ctx context.Context, n int) (string, any) {
			switch n {
			case 1:
				return factCall("blocked", "The first change could not be sent", leaseNeed)
			case 2:
				l.guard.ReleaseIntent(l.task.ID, 9001)
				change(t, ctx)
				return factCall("blocked", "The second change could not be sent", other)
			}
			return "", nil
		}, []string{leaseAPI}, []string{
			"dismissed: The first change could not be sent The check got the host after that.",
			"dismissed: The second change could not be sent The check goes back to the queue and goes on when the host is free."}},
		{"the host passed on after its last change", func(t *testing.T, l *leaseTest, ctx context.Context, n int) (string, any) {
			if n == 1 {
				l.guard.ReleaseIntent(l.task.ID, 9001)
				change(t, ctx)
				l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001)
				l.clock.now.Add(int64(intercept.LeaseHandOver))
				l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001)
				return factCall("", "the item was created", "")
			}
			return "", nil
		}, nil, []string{"confirmed: the item was created"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLeaseTest(t)
			l.guard.RecordBaseline(l.task.ID, leaseAPI)
			id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
			l.again(t, func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) { return c.turn(t, l, ctx, n) })
			want := "done"
			if c.waits != nil {
				want = "open"
			}
			if n, u := l.node(t, id), l.use(t, id); n.State != want || !slices.Equal(u.Waited, c.waits) || len(l.open(t)) != 0 {
				t.Errorf("the check is %s and waits for %v, open blockers %v", n.State, u.Waited, l.open(t))
			}
			if got := l.facts(t, id); !slices.Equal(got, c.facts) {
				t.Errorf("its facts are %q", got)
			}
		})
	}
}

// A run that lost its claim, with nobody else in this engine who took the check, frees its
// host and its place in line.
func TestRunThatLostItsClaimFreesTheHost(t *testing.T) {
	l := newLeaseTest(t)
	l.guard.ReleaseIntent(l.task.ID, 9001)
	l.guard.RecordBaseline(l.task.ID, leaseAPI)
	l.guard.AcquireMutationLease(l.task.ID, leaseAPI, 9001)
	id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
	l.again(t, func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
		if err := asCall(ctx, leaseChange, func() {}); err != nil {
			t.Error(err)
		}
		if err := asCall(ctx, strings.ReplaceAll(leaseChange, leaseApp, leaseAPI), func() {}); err == nil {
			t.Error("two have a host")
		}
		l.e.workMu.Lock()
		cancel := l.e.work[id].cancel
		l.e.workMu.Unlock()
		cancel(agent.AbortWorkClaimLost)
		<-ctx.Done()
		return "", nil
	})
	l.guard.ReleaseIntent(l.task.ID, 9001)
	if !l.guard.Quiet(l.task.ID) {
		t.Fatalf("its hosts stay reserved: %+v", l.guard.LeaseStatuses(l.task.ID, ""))
	}
}

// A check that goes on from its conversation hears of what others changed since, also when
// the engine was started again and knows nothing of it.
func TestCheckThatGoesOnHearsOfTheOthers(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart ", restart), func(t *testing.T) {
			l := newLeaseTest(t)
			l.guard.ReleaseIntent(l.task.ID, 9001)
			id := l.check(t, "Create an item on https://"+leaseApp+"/items", "open", "")
			l.again(t, func(ctx context.Context, _ int, _ llm.CompletionRequest) (string, any) {
				if err := asCall(ctx, leaseRead, func() {}); err != nil { // a new check is told nothing
					t.Error(err)
				}
				if err := asCall(ctx, leaseChange, func() {}); err != nil {
					t.Error(err)
				}
				l.e.Pause(l.task.ID, agent.AbortPausedByUser)
				<-ctx.Done()
				return "", nil
			})
			why := "Intent #9001 had host " + leaseApp + " since your last run ended"
			if restart {
				l.e.statefulGuard = intercept.NewStatefulTargetGuard()
				l.guard, why = l.e.statefulGuard, "The hunt engine was started again"
				l.guard.RecordBaseline(l.task.ID, leaseApp)
			} else {
				l.guard.AcquireMutationLease(l.task.ID, leaseApp, 9001)
				l.guard.ReleaseIntent(l.task.ID, 9001)
			}
			l.e.Resume(l.task)
			ran := false
			l.again(t, func(ctx context.Context, n int, _ llm.CompletionRequest) (string, any) {
				if n > 1 {
					return "", nil
				}
				ran = true
				if err := asCall(ctx, leaseRead, func() {}); err == nil || !strings.Contains(err.Error(), why) {
					t.Errorf("it is told %v, want %q", err, why)
				}
				if err := asCall(ctx, leaseRead, func() {}); err != nil {
					t.Error(err)
				}
				if err := asCall(ctx, leaseChange, func() {}); err != nil {
					t.Error(err)
				}
				return factCall("", "the item was created", "")
			})
			if n := l.node(t, id); !ran || n.State != "done" {
				t.Fatalf("the check is %s, ran %v", n.State, ran)
			}
		})
	}
}
