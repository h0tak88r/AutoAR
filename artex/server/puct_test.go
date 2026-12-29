package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/traffic"
)

type puctLab struct {
	t    *testing.T
	m    *Manager
	task *Task
	e    *Engine
}

func newPuctLab(t *testing.T) *puctLab {
	t.Helper()
	m, task, e := planningLoopFixture(t)
	return &puctLab{t, m, task, e}
}

func (l *puctLab) intent(priority int, origin, summary string) int64 {
	l.t.Helper()
	id, err := l.task.Store.AddIntent(map[string]any{"summary": summary}, priority, nil, origin)
	if err != nil {
		l.t.Fatal(err)
	}
	return id
}

// finished runs an intent that ends in state.
func (l *puctLab) finished(state, summary string) {
	l.t.Helper()
	id := l.intent(0, "planner", summary)
	token, err := l.task.Store.ClaimIntentToken(id, "work#9")
	if err != nil || token == "" {
		l.t.Fatalf("claim: %q %v", token, err)
	}
	in, err := l.task.Store.GetNode(id)
	if err != nil {
		l.t.Fatal(err)
	}
	l.e.recordPuct(l.task, "work#9", in, token, state)
	if err := l.task.Store.SettleIntentClaim(id, token, state); err != nil {
		l.t.Fatal(err)
	}
}

func (l *puctLab) claims(n int) (out []int64) {
	l.t.Helper()
	for range n {
		in, token, at := l.e.claimNext(l.task, "work#1")
		if in == nil || token == "" || time.Since(at) > time.Minute {
			l.t.Fatalf("claim %d: %+v %q %v", len(out), in, token, at)
		}
		out = append(out, in.ID)
	}
	return out
}

func (l *puctLab) want(what string, got []int64, want ...int64) {
	l.t.Helper()
	if !slices.Equal(got, want) {
		l.t.Fatalf("%s: claimed %v, want %v", what, got, want)
	}
}

// signal makes the last planning round of the task have seen something at this place.
func (l *puctLab) signal(host, route string, weight float64) {
	l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: host, Route: route, Kind: "k", Weight: weight}})
}

// Three dead ends on one route: work on another host goes first, then work on another
// route of the same host.
func TestClaimPrefersWhatWasNotADeadEnd(t *testing.T) {
	l := newPuctLab(t)
	a := l.intent(9, "planner", "try https://a.test/login")
	b := l.intent(6, "planner", "try https://b.test/login")
	c := l.intent(5, "planner", "try https://a.test/other")
	for range 3 {
		l.finished("exhausted", "tried https://a.test/login")
	}
	l.want("after dead ends", l.claims(3), b, c, a)
}

// Work that is held back gets its turn, however much other work gains, also in a task with
// more outcomes than are read.
func TestClaimPuctLeavesThePlainOrderItsTurn(t *testing.T) {
	for _, older := range []int{0, 1000} {
		l := newPuctLab(t)
		if _, err := l.m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload,completed_at)
			SELECT $1,'intent','done','planner','{"puct":{"host":"a.test","route":"/login","reward":-0.35}}',now()-INTERVAL '1 hour' FROM generate_series(1,$2)`, l.task.Store.ID(), older); err != nil {
			t.Fatal(err)
		}
		a := l.intent(9, "planner", "try https://a.test/login")
		b := l.intent(6, "planner", "try https://b.test/login")
		c := l.intent(5, "planner", "try https://b.test/other")
		for range 4 {
			l.finished("exhausted", "tried https://a.test/login")
		}
		l.want(fmt.Sprintf("after %d and four outcomes", older), l.claims(1), a)
		l.finished("exhausted", "tried https://a.test/login")
		d := l.intent(9, "planner", "try https://a.test/login")
		l.want(fmt.Sprintf("after %d and five", older), l.claims(3), b, c, d)
	}
}

// An intent that a person asks for in the chat is not ranked with those of the planner.
func TestClaimKeepsWhatAPersonAskedFor(t *testing.T) {
	l := newPuctLab(t)
	first := func(writer string) (asked, claimed int64) {
		t.Helper()
		for _, tool := range agent.NewToolSet(l.task.Store, writer).MainAgentTools() {
			if tool.Name() != "add_intent" {
				continue
			}
			res, err := tool.Call(context.Background(), json.RawMessage(`{"summary":"`+writer+`: test https://a.test/login now","priority":9}`), nil)
			if err != nil || res.IsError {
				t.Fatalf("add_intent: %+v %v", res, err)
			}
		}
		ready, err := l.task.Store.ReadyFrontier(1)
		if err != nil || len(ready) != 1 || ready[0].Priority != 9 {
			t.Fatalf("ready %+v %v", ready, err)
		}
		claimed = l.claims(1)[0]
		for _, id := range []int64{ready[0].ID, claimed} {
			if err := l.task.Store.SetIntentState(id, "done"); err != nil {
				t.Fatal(err)
			}
		}
		return ready[0].ID, claimed
	}
	l.intent(6, "planner", "try https://b.test/login")
	l.intent(6, "planner", "try https://b.test/other")
	for range 3 {
		l.finished("exhausted", "tried https://a.test/login")
	}
	if asked, claimed := first("human"); claimed != asked {
		t.Fatalf("claimed #%d before #%d, which a person asked for", claimed, asked)
	}
	for _, writer := range []string{"planner", "orchestrator"} {
		if asked, claimed := first(writer); claimed == asked {
			t.Fatalf("#%d of the %s is not ranked", asked, writer)
		}
	}
}

// As in the plain order, it passes older work of the same priority on a host that costs
// much and gives little.
func TestClaimPutsPressureBehindAPerson(t *testing.T) {
	l := newPuctLab(t)
	b, id := l.e.hostBudget(l.task.ID), int64(5000)
	spend := func(runs int, host string, tokens int64, wrote agent.WriteCounts) {
		for range runs {
			id++
			b.Start(id)
			b.Request(id, host)
			b.Finish(id, agent.Spend{Tokens: tokens, Turns: 10}, wrote)
		}
	}
	spend(5, "a.test:443", 1000000, agent.WriteCounts{})
	spend(3, "b.test:443", 100, agent.WriteCounts{Findings: 1})
	b.Pressure(nil)
	if got := b.HighHosts(); !slices.Equal(got, []string{"a.test:443"}) {
		t.Fatalf("under pressure: %v", got)
	}
	first, second := l.intent(9, "planner", "try https://a.test/login"), l.intent(9, "planner", "try https://a.test/other")
	asked := l.intent(9, "human", "test https://b.test/now")
	l.signal("a.test", "", 0.5)
	l.want("a person waits", l.claims(3), asked, first, second)
}

func TestClaimWithoutHistoryKeepsThePlainOrder(t *testing.T) {
	l := newPuctLab(t)
	low := l.intent(1, "planner", "try https://a.test/x")
	top := l.intent(9, "planner", "try https://b.test/x")
	first := l.intent(5, "planner", "try https://a.test/y")
	second := l.intent(5, "planner", "try https://b.test/y")
	if in, _, _ := l.e.claimPuct(l.task, "work#1", nil, []string{"b.test:443"}); in != nil {
		t.Fatalf("intent %d is ranked by pressure alone", in.ID)
	}
	l.want("new task", l.claims(4), top, first, second, low)
}

func TestClaimPuctConditions(t *testing.T) {
	l := newPuctLab(t)
	a := l.intent(6, "planner", "try https://a.test/x")
	b := l.intent(5, "planner", "try https://b.test/x")
	c := l.intent(5, "planner", "try https://c.test/x")
	l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: "b.test", Route: "/x", Kind: "k", Weight: 1.5}, {Host: "c.test", Kind: "k", Weight: 0.01}})
	claim := func(hold *banHold, high ...string) int64 {
		t.Helper()
		in, _, _ := l.e.claimPuct(l.task, "work#1", hold, high)
		if in == nil {
			return 0
		}
		if err := l.task.Store.SetIntentState(in.ID, "open"); err != nil {
			t.Fatal(err)
		}
		return in.ID
	}
	banned := func(hosts ...string) *banHold {
		h := &banHold{}
		for _, host := range hosts {
			h.bans = append(h.bans, traffic.TargetBan{Host: host + ":443"})
		}
		return h
	}
	expect := func(what string, got, want int64) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: claimed %d, want %d (a=%d b=%d c=%d)", what, got, want, a, b, c)
		}
	}
	expect("a signal", claim(nil), b)
	expect("its host is banned", claim(banned("b.test")), a)
	expect("only one is not banned", claim(banned("a.test", "c.test")), 0)
	t.Setenv(db.PuctSchedulerEnv, "off")
	expect("switched off", claim(nil), 0)
	t.Setenv(db.PuctSchedulerEnv, "")

	l.signal("d.test", "", 1)
	expect("a signal for another host", claim(nil), 0)
	l.signal("c.test", "", 0.01)
	if _, err := l.m.pg.Exec(`UPDATE exploration_nodes SET priority=5 WHERE id=$1`, a); err != nil {
		t.Fatal(err)
	}
	expect("the best signal", claim(nil), c)
	expect("which is under pressure", claim(nil, "C.test:443"), a)

	// What did not come from the planner keeps its place: nothing behind it passes it, and
	// what waits ahead of it is ranked as before. One on a banned host holds back nothing.
	for _, origin := range []string{"human", "seed", "another"} {
		other := l.intent(5, origin, "try https://h.test/x")
		late := l.intent(5, "planner", "try https://c.test/late")
		l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: "c.test", Kind: "k", Weight: 0.01}, {Host: "c.test", Route: "/late", Kind: "l", Weight: 1}, {Host: "h.test", Kind: "k", Weight: 1.5}})
		expect(origin+" behind the others", claim(nil), c)
		expect(origin+" is banned", claim(banned("h.test")), late)
		if _, err := l.m.pg.Exec(`UPDATE exploration_nodes SET priority=6 WHERE id=$1`, other); err != nil {
			t.Fatal(err)
		}
		expect(origin+" comes first", claim(nil), 0)
		l.want(origin+" in the plain order", l.claims(1), other)
		for _, id := range []int64{other, late} {
			if err := l.task.Store.SetIntentState(id, "done"); err != nil {
				t.Fatal(err)
			}
		}
	}
	l.signal("c.test", "", 0.01)

	// Workers spread: a run on the best host makes room for the next one.
	in, _, _ := l.e.claimPuct(l.task, "work#1", nil, nil)
	if in == nil || in.ID != c {
		t.Fatalf("claimed %+v, want #%d", in, c)
	}
	l.intent(5, "planner", "try https://c.test/x")
	expect("while c.test is busy", claim(nil), a)

	l.e.StopTask(l.task.ID)
	if got := l.e.puctSignalsOf(l.task.ID); got != nil {
		t.Fatalf("signals of an ended task: %v", got)
	}
}

// A claim passes over an intent that another transaction holds, and ranks nothing when
// the outcomes cannot be read.
func TestClaimPuctWithoutARowOrTheOutcomes(t *testing.T) {
	l := newPuctLab(t)
	a := l.intent(6, "planner", "try https://a.test/x")
	b := l.intent(5, "planner", "try https://b.test/x")
	c := l.intent(5, "planner", "try https://c.test/x")
	l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: "b.test", Kind: "k", Weight: 1.5}, {Host: "c.test", Kind: "k", Weight: 1.2}})
	func() {
		if _, err := l.m.pg.Exec(`ALTER TABLE findings RENAME TO puct_out_of_reach`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := l.m.pg.Exec(`ALTER TABLE puct_out_of_reach RENAME TO findings`); err != nil {
				t.Error(err)
			}
		}()
		if in, _, _ := l.e.claimPuct(l.task, "work#1", nil, nil); in != nil {
			t.Fatalf("claimed #%d without the outcomes", in.ID)
		}
	}()
	tx, err := l.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // the lock is all it holds
	if _, err := tx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, b); err != nil {
		t.Fatal(err)
	}
	l.want("the best one is locked", l.claims(1), c)
	if _, err := tx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, a); err != nil {
		t.Fatal(err)
	}
	if in, token, _ := l.e.claimPuct(l.task, "work#1", nil, nil); in != nil || token != "" {
		t.Fatalf("claimed %+v, which is locked", in)
	}
}

// The first 200 ready intents are ranked, and no others.
func TestClaimPuctReach(t *testing.T) {
	l := newPuctLab(t)
	if _, err := l.m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,priority,payload)
		SELECT $1,'intent','open','planner',5,'{"summary":"try https://a.test/x"}' FROM generate_series(1,199)`, l.task.Store.ID()); err != nil {
		t.Fatal(err)
	}
	last := l.intent(5, "planner", "try https://b.test/x")
	l.intent(5, "planner", "try https://c.test/x")
	l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: "b.test", Kind: "k", Weight: 0.5}, {Host: "c.test", Kind: "k", Weight: 1.5}})
	l.want("a long queue", l.claims(1), last)
}

// Waiting work is no work in progress: the host with most of it is not held back.
func TestClaimPuctDoesNotCountWaitingWork(t *testing.T) {
	l := newPuctLab(t)
	first := l.intent(5, "planner", "try https://a.test/x")
	for range 3 {
		l.intent(5, "planner", "try https://a.test/y")
	}
	l.intent(5, "planner", "try https://b.test/x")
	l.e.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: "a.test", Kind: "k", Weight: 0.5}, {Host: "b.test", Kind: "k", Weight: 0.5}})
	l.want("equal hosts", l.claims(1), first)
}

// A lab or benchmark task ranks like any other.
func TestClaimPuctInCTFMode(t *testing.T) {
	l := newPuctLab(t)
	if _, err := l.m.pg.Exec(`UPDATE tasks SET task_mode='ctf' WHERE id=$1`, l.task.ID); err != nil {
		t.Fatal(err)
	}
	a := l.intent(5, "planner", "try https://a.test/x")
	b := l.intent(5, "planner", "try https://a.test/y")
	l.signal("a.test", "/y", 0.5)
	l.want("ctf", l.claims(2), b, a)
}

// The places of intents: the first asset with a host, else the text, else nothing.
func TestPuctPaths(t *testing.T) {
	t.Parallel()
	f := newBanFixture(t, "Test "+banApp)
	f.d.assets[1], f.d.assets[2] = banApp+"/shop/12", "https://b.test/x"
	f.d.scope = []db.TaskScope{{Kind: "root_domain", Domain: "scope.test", Source: "user"}}
	got := f.e.puctPaths(f.task, []*db.Node{
		f.intent(1, 5, "look at the shop", 1, 2),
		f.intent(2, 5, "look at /admin", 2, 1),
		f.intent(3, 5, "look at https://c.test:8443/y"),
		f.intent(4, 5, "look at app.example.test"),
		f.intent(5, 5, "scan 10.0.0.0/8 for file.txt"),
		f.intent(6, 5, "an asset without a name", 9, 2),
		f.intent(7, 5, "look at www.scope.test"),
	})
	want := []db.PuctPath{{Host: "app.example.test", Route: "/shop/{id}"}, {Host: "b.test", Route: "/admin"}, {Host: "c.test", Route: "/y"},
		{Host: "app.example.test"}, {}, {Host: "b.test", Route: "/x"}, {Host: "www.scope.test"}}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("intent %d: %+v, want %+v", i+1, got[i], want[i])
		}
	}
}

// A real run leaves its record, which no one sees who reads the intent.
func TestRunIntentRecordsItsOutcome(t *testing.T) {
	l := newPuctLab(t)
	run := func() (rec db.IntentRecord, stored bool) {
		t.Helper()
		id := l.intent(5, "planner", "compare https://a.test/orders/7")
		token, err := l.task.Store.ClaimIntentToken(id, "work#1")
		if err != nil {
			t.Fatal(err)
		}
		in, err := l.task.Store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		worker, _ := fixtureWorker(t)
		l.e.runIntent(context.Background(), l.task, "work#1", worker, in, token, time.Now(), "", "")
		if in, err = l.task.Store.GetNode(id); err != nil || in.State != "done" || strings.Contains(string(in.Payload), "puct") {
			t.Fatalf("intent %+v %s, %v", in, in.Payload, err)
		}
		var raw []byte
		if err := l.m.pg.QueryRow(`SELECT payload->'puct' FROM exploration_nodes WHERE id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if raw == nil {
			return rec, false
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		return rec, true
	}
	want := db.IntentRecord{PuctPath: db.PuctPath{Host: "a.test", Route: "/orders/{id}"}, Reason: "no_result"}
	if rec, ok := run(); !ok || rec != want {
		t.Fatalf("record %+v %v", rec, ok)
	}
	t.Setenv(db.PuctSchedulerEnv, "off")
	if rec, ok := run(); ok {
		t.Fatalf("recorded although it is switched off: %+v", rec)
	}
}

func TestNotePuctSignals(t *testing.T) {
	f := newBanFixture(t, "Test "+banApp)
	passive := []agent.PassiveSignalSummary{{Kind: "TIMING_ANOMALY", Severity: "high", Host: "app.example.test", Template: "/a"}}
	note := f.s.notePuctSignals(func(task int64) []agent.PassiveSignalSummary {
		if task != 7 {
			t.Errorf("task %d", task)
		}
		return passive
	})
	t.Setenv(db.PuctSchedulerEnv, "off")
	if got := note(7); len(got) != 1 || f.e.taskPuctSignals(7) != nil {
		t.Fatalf("switched off: %v, noted %v", got, f.e.taskPuctSignals(7))
	}
	t.Setenv(db.PuctSchedulerEnv, "on")
	if got := note(7); len(got) != 1 || got[0].Kind != "TIMING_ANOMALY" {
		t.Fatalf("the planner gets %v", got)
	}
	want := []db.PuctSignal{{Host: "app.example.test", Route: "/a", Kind: "TIMING_ANOMALY", Weight: 0.5}}
	if got := f.e.taskPuctSignals(7); !slices.Equal(got, want) || len(f.e.taskPuctSignals(8)) != 0 {
		t.Fatalf("noted %v", got)
	}
	passive = nil // the next round replaces them
	note(7)
	if got := f.e.taskPuctSignals(7); len(got) != 0 {
		t.Fatalf("still noted %v", got)
	}
}

// The planner of a real server notes the signals, and the coverage frontier reads them.
func TestPuctSignalsAreWired(t *testing.T) {
	l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) {
		opts.TaskMode, opts.CoverageRiskClasses = db.TaskModeCoverage, []string{"injection"}
	})
	tid := mustTaskID(t, l.task.ID)
	host := fmt.Sprintf("app.puct-wired-%d.test", tid)
	if _, err := l.s.m.assets.AddOperatorScope(tid, "subdomain", host, "test"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/a", "/b", "/c"} {
		if _, err := l.s.m.assets.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + host + path, Method: "GET", TaskID: tid}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := l.s.m.assets.RefreshFrontierFromTaskAssets(tid); err != nil {
		t.Fatal(err)
	}
	first := func() string {
		t.Helper()
		rep, err := l.s.m.assets.CoverageFrontierSummary(tid, 5)
		if err != nil || len(rep.TopUncovered) == 0 {
			t.Fatalf("frontier %+v %v", rep, err)
		}
		_, route := db.PuctSurface(rep.TopUncovered[0].Surface)
		return route
	}
	if got := first(); got == "/c" {
		t.Fatal("the plain order starts with the last route")
	}
	l.s.engine.puctSignals.Store(l.task.ID, []db.PuctSignal{{Host: host, Route: "/c", Kind: "k", Weight: 1}})
	if got := first(); got != "/c" {
		t.Fatalf("the route with a signal is not first but %q", got)
	}
	// The round queues nothing, which is an error of its own and does not matter here.
	_, _, _ = l.planner().Plan(t.Context(), tid, l.s.m.assets, l.task.Store, l.task.Goal, nil, nil, nil)
	if got := l.s.engine.taskPuctSignals(tid); len(got) != 0 {
		t.Fatalf("a planning round without traffic left %v", got)
	}
}

// Nothing may act on the world model unless its mode is active. In the other modes this
// must not even ask: the managers here have no database, so a query would panic.
func TestJepaPuctSignalsOnlyInActiveMode(t *testing.T) {
	for name, m := range map[string]*Manager{
		"off":    {},
		"shadow": {jepa: &jepaLink{mode: jepa.ModeShadow}},
	} {
		if got := m.jepaPuctSignals(7); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}

	m, _, tid, asset := jepaTestManager(t, jepa.ModeActive)
	ctx := context.Background()
	if got := m.jepaPuctSignals(tid); len(got) != 0 {
		t.Fatalf("no surprise, but %v", got)
	}
	for i, surprise := range []float32{1, 3, 2} {
		s := jepaTestSignal(tid, asset, i)
		s.Endpoint, s.Surprise = fmt.Sprintf("%016x", i), surprise
		if _, ok, err := m.pg.RecordJepaSurprise(ctx, s); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	// The asset of a stronger one is gone.
	s := jepaTestSignal(tid, asset, 9)
	s.Endpoint, s.Surprise = "00000000000000ff", 50
	if id, ok, err := m.pg.RecordJepaSurprise(ctx, s); err != nil || !ok {
		t.Fatal(ok, err)
	} else if _, err := m.pg.Exec(`UPDATE task_jepa_surprises SET asset_id=NULL WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	got := m.jepaPuctSignals(tid)
	want := db.PuctSignal{Host: "app.jepa-link-" + strconv.FormatInt(tid, 10) + ".test", Kind: "jepa_surprise", Weight: 0.375}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
}
