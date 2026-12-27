package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func newTournamentServer(t *testing.T, branches int) *stallLab {
	t.Helper()
	return newTournamentServerWith(t, branches, nil)
}

func newTournamentServerWith(t *testing.T, branches int, beforeTask func(*stallLab, *testing.T)) *stallLab {
	t.Helper()
	t.Setenv(EscalationAfterStallsEnv, "")
	t.Setenv(HypothesisTournamentEnv, "")
	t.Setenv(HypothesisLLMProfilesEnv, "")
	clearBudgetEnv(t)
	l := newStallLab(t, func(l *stallLab, opts *db.TaskCreateOptions) {
		opts.Launch = db.TaskLaunchOptions{HypothesisBranches: &branches}
		if beforeTask != nil {
			beforeTask(l, t)
		}
	})
	defaultSlots(t, l)
	bindCitedTraffic(t)
	return l
}

// defaultSlots gives the workers their default number: the setting is one of the whole
// database, and a test before this one may have changed it.
func defaultSlots(t *testing.T, l *stallLab) {
	t.Helper()
	old := l.s.m.Workers()
	if err := l.s.m.SetWorkers(defaultWorkers); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.s.m.SetWorkers(old) })
}

// bindCitedTraffic turns on the binding of the exchanges a report cites, whatever a test
// before this one left in the settings.
func bindCitedTraffic(t *testing.T) {
	t.Helper()
	old := agent.FindingTrafficBindingEnabled()
	agent.SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { agent.SetFindingTrafficBindingEnabled(old) })
}

// branches returns the intents of the task's tournaments, oldest first.
func (l *stallLab) branches(t *testing.T) (out []*db.Node) {
	t.Helper()
	nodes, err := l.task.Store.ListAllByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Origin == db.OriginTournament {
			out = append([]*db.Node{n}, out...)
		}
	}
	return out
}

func (l *stallLab) keys(t *testing.T, id int64) (state string, p map[string]any) {
	t.Helper()
	n, err := l.task.Store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return n.State, p
}

func (l *stallLab) notes(t *testing.T, part string) (out []string) {
	t.Helper()
	acts, _, err := l.task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		if a.Worker == "system" && strings.HasPrefix(a.Summary, "tournament: ") && strings.Contains(a.Summary, part) {
			out = append(out, a.Summary)
		}
	}
	return out
}

func TestTournamentBranches(t *testing.T) {
	number := func(n int) *int { return &n }
	for _, tc := range []struct {
		option *int
		env    string
		want   int
	}{
		{nil, "", 0}, {nil, "off", 0}, {nil, "0", 0}, {nil, "1", 0}, {nil, "4", 0}, {nil, "yes", 0},
		{nil, " ON ", 3}, {nil, "3", 3}, {nil, "2", 2},
		{number(0), "on", 0}, {number(2), "off", 2}, {number(3), "2", 3},
	} {
		t.Run(fmt.Sprintf("%v %q", tc.option != nil, tc.env), func(t *testing.T) {
			l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) { opts.Launch.HypothesisBranches = tc.option })
			t.Setenv(HypothesisTournamentEnv, tc.env)
			if got := l.s.engine.tournamentBranches(t.Context(), l.task); got != tc.want {
				t.Fatalf("branches = %d, want %d", got, tc.want)
			}
			// The option is read once. A cancelled context fails every read.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if got := l.s.engine.tournamentBranches(ctx, l.task); got != tc.want {
				t.Fatalf("second time = %d, want %d", got, tc.want)
			}
		})
	}

	l := newStallLab(t, nil)
	t.Setenv(HypothesisTournamentEnv, "on")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := l.s.engine.tournamentBranches(ctx, l.task); got != 0 {
		t.Fatalf("with a failed read = %d, want 0", got)
	}
	if got := l.s.engine.tournamentBranches(t.Context(), l.task); got != 3 {
		t.Fatalf("after a failed read = %d, want 3", got)
	}
	// A task of an old release has no origin node.
	l = newStallLab(t, nil)
	if _, err := l.s.m.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, l.task.ExpID); err != nil {
		t.Fatal(err)
	}
	if got := l.s.engine.tournamentBranches(t.Context(), l.task); got != 3 {
		t.Fatalf("without an origin node = %d, want 3", got)
	}
}

func TestOpenTournament(t *testing.T) {
	const host = "http://a.test/login"
	capability := func(l *stallLab, t *testing.T) int64 {
		id, err := l.task.Store.AddNode(db.KindFact, map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verb": "write_file", "object": host, "verified": true}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	dead := func(l *stallLab, t *testing.T) {
		l.on(t, "Probe "+host, "exhausted")
		l.on(t, "Read "+host, "exhausted")
	}
	// The stuck direction is in flight again, with an asset. Both start from one fact, or
	// from the root of the task, or the new one starts from the stuck one.
	flying := func(l *stallLab, t *testing.T, from string) {
		dead(l, t)
		stuck, err := l.task.Store.StalledObjective(t.Context())
		if err != nil || stuck == nil {
			t.Fatal(stuck, err)
		}
		again, err := l.task.Store.AddIntent(map[string]any{"summary": "Read " + host, "asset_ids": []int64{7}}, 1, nil, "orchestrator")
		if err != nil {
			t.Fatal(err)
		}
		parent, ids := stuck.ID, []int64{again}
		switch from {
		case "fact":
			parent, err = l.task.Store.AddNode(db.KindFact, map[string]any{"summary": "f"}, 0, "confirmed", "worker", nil)
			ids = append(ids, stuck.ID)
		case "root":
			parent, err = l.task.Store.OriginFactID()
			ids = append(ids, stuck.ID)
		}
		if err != nil || parent == 0 {
			t.Fatal(parent, err)
		}
		for _, id := range ids {
			if err := l.task.Store.Link(parent, db.RelDerivedFrom, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	installBanLink := func(l *stallLab, t *testing.T) {
		m := l.s.m // without traffic capture it has no link
		link := &stagnationLink{m: m, tracker: traffic.NewStagnationTracker(1000), health: traffic.NewTargetHealthTracker(),
			wake: make(chan struct{}, 1), sem: make(chan struct{}, 4), done: make(chan struct{}), auditStop: make(chan struct{})}
		m.stagnation = link
		go link.run()
		t.Cleanup(link.stop)
	}
	ban := func(l *stallLab, t *testing.T) {
		link := l.s.m.stagnation
		for _, answer := range []struct {
			path   string
			status int
			header http.Header
		}{{"/", 200, nil}, {"/login", 200, nil}, {"/", 429, http.Header{"Retry-After": {"2400"}}}, {"/login", 429, http.Header{"Retry-After": {"2400"}}}} {
			link.observed(traffic.Observed{ID: "1700000000-0001", TaskID: l.task.ID, Method: "GET", URL: "http://a.test" + answer.path, Template: answer.path,
				Host: "a.test", Status: answer.status, RespHeader: answer.header, RespBody: []byte("page")})
		}
		link.wait()
		if l.s.engine.banHold(l.task) == nil {
			t.Fatal("the host is not banned")
		}
	}
	for _, tc := range []struct {
		name   string
		k      int
		setup  func(l *stallLab, t *testing.T)
		want   int // branches
		reason string
	}{
		{"off", 0, dead, 0, ""},
		{"nothing happened", 3, func(*stallLab, *testing.T) {}, 0, ""},
		{"two dead ends on the host", 3, dead, 3, "2 finished intents on a.test in a row"},
		{"two branches", 2, dead, 2, "2 finished intents"},
		{"one dead end", 3, func(l *stallLab, t *testing.T) { l.on(t, "Probe "+host, "exhausted") }, 0, ""},
		{"one dead end that left a checkpoint", 3, func(l *stallLab, t *testing.T) {
			fact, err := l.task.Store.AddNode(db.KindFact, map[string]any{"subtype": db.FactSubtypeAutoCheckpoint, "checkpoint": "Stopped: out of steps"}, 0, "confirmed", "worker", nil)
			if err == nil {
				err = l.task.Store.Link(l.on(t, "Probe "+host, "exhausted").ID, db.RelYields, fact)
			}
			if err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"dead ends on two hosts", 3, func(l *stallLab, t *testing.T) {
			l.on(t, "Probe http://b.test/", "exhausted")
			l.on(t, "Probe "+host, "exhausted")
		}, 0, ""},
		{"one dead end and a planner without ideas", 3, func(l *stallLab, t *testing.T) {
			l.on(t, "Probe "+host, "exhausted")
			l.stalledRounds(t, 1)
		}, 3, "queued no work on the same input"},
		{"new input since the planner had no ideas", 3, func(l *stallLab, t *testing.T) {
			l.on(t, "Probe "+host, "exhausted")
			l.stalledRounds(t, 1)
			if _, err := l.task.Store.AddNode(db.KindFact, map[string]any{"summary": "new"}, 0, "confirmed", "worker", nil); err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"one dead end and a planning round that failed", 3, func(l *stallLab, t *testing.T) {
			l.on(t, "Probe "+host, "exhausted")
			snap, err := l.task.Store.PlanningSnapshot(t.Context())
			if err == nil {
				err = l.task.Store.RecordPlanningRetry(t.Context(), snap, "provider error", time.Now())
			}
			if err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"no dead end and a planner without ideas", 3, func(l *stallLab, t *testing.T) { l.stalledRounds(t, 2) }, 0, ""},
		{"two worker slots", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			if err := l.s.m.SetWorkers(2); err != nil {
				t.Fatal(err)
			}
		}, 2, ""},
		{"one worker slot", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			if err := l.s.m.SetWorkers(1); err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"direction in flight", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			if _, err := l.task.Store.AddIntent(map[string]any{"summary": "Read " + host}, 1, nil, "orchestrator"); err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"direction in flight from the same fact", 3, func(l *stallLab, t *testing.T) { flying(l, t, "fact") }, 0, ""},
		{"direction in flight on another asset from the root", 3, func(l *stallLab, t *testing.T) { flying(l, t, "root") }, 3, ""},
		{"direction in flight on another asset from the stuck one", 3, func(l *stallLab, t *testing.T) { flying(l, t, "stuck") }, 3, ""},
		{"direction without words", 3, func(l *stallLab, t *testing.T) {
			l.on(t, " ", "exhausted")
			l.on(t, " ", "exhausted")
		}, 0, ""},
		{"paused task", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			l.s.engine.Pause(l.task.ID, agent.AbortPausedByUser)
		}, 0, ""},
		{"finished task", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			if err := l.s.m.SetTaskStatus(l.task.ID, "done"); err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"no budget for a worker", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			t.Setenv("ARTEX_TASK_BUDGET_TOKENS", "100000")
			ledger := testBudgetLedger(t, l.s.engine, l.task.ID)
			_, meter := budgetIntent(t.Context(), ledger)
			meter.Record(llm.Usage{InputTokens: 60_000})
		}, 0, ""},
		{"banned host", 3, func(l *stallLab, t *testing.T) {
			dead(l, t)
			ban(l, t)
		}, 0, ""},
		{"capability on a banned host", 3, func(l *stallLab, t *testing.T) {
			l.s.engine.planSeen.Store(l.task.ID, capability(l, t))
			ban(l, t)
		}, 0, ""},
		{"capability the planner has seen", 3, func(l *stallLab, t *testing.T) { l.s.engine.planSeen.Store(l.task.ID, capability(l, t)) }, 3, "a verified capability"},
		{"capability the planner has not seen", 3, func(l *stallLab, t *testing.T) { l.s.engine.planSeen.Store(l.task.ID, capability(l, t)-1) }, 0, ""},
		{"capability before the first planning round", 3, func(l *stallLab, t *testing.T) { capability(l, t) }, 0, ""},
		{"a stall comes before a capability", 3, func(l *stallLab, t *testing.T) {
			l.s.engine.planSeen.Store(l.task.ID, capability(l, t))
			dead(l, t)
		}, 3, "2 finished intents"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var beforeTask func(*stallLab, *testing.T)
			if tc.name == "banned host" || tc.name == "capability on a banned host" {
				beforeTask = installBanLink
			}
			l := newTournamentServerWith(t, tc.k, beforeTask)
			tc.setup(l, t)
			wake := l.task.Store.IntentWake()
			for round := range 2 { // a second round opens no other one
				if round > 0 && tc.want > 0 { // the next direction has to wait
					l.on(t, "Search "+host, "exhausted")
				}
				if on := l.s.engine.openTournament(t.Context(), l.task); on != (tc.k > 0) {
					t.Fatalf("on = %v", on)
				}
				if got := l.branches(t); len(got) != tc.want {
					t.Fatalf("%d branches after round %d, want %d", len(got), round+1, tc.want)
				}
			}
			woken := false
			select {
			case <-wake:
				woken = true
			default:
			}
			if woken != (tc.want > 0) {
				t.Fatalf("workers woken = %v", woken)
			}
			notes := l.notes(t, tc.reason)
			if (len(notes) == 1) != (tc.want > 0) {
				t.Fatalf("activity = %v, want one with %q", notes, tc.reason)
			}
		})
	}
}

// The branches get the assets of the objective, and an asset outside the test scope
// keeps the tournament off.
func TestOpenTournamentAssets(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		k := 3
		name := fmt.Sprintf("t%d.test", time.Now().UnixNano())
		t.Setenv(EscalationAfterStallsEnv, "")
		clearBudgetEnv(t)
		l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) {
			opts.Launch = db.TaskLaunchOptions{HypothesisBranches: &k}
			if blocked {
				opts.InterceptRules = []db.TaskInterceptRuleInput{{Action: "block", Kind: "exact_domain", Pattern: name, Enabled: true}}
			}
		})
		defaultSlots(t, l)
		var asset int64
		if err := l.s.m.pg.QueryRow(`INSERT INTO assets(type,url,service_type,domain,root_domain) VALUES ('service',$1,'http',$2,$2) RETURNING id`, "http://"+name+"/", name).Scan(&asset); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = l.s.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, asset) })
		l.on(t, "Probe the login", "exhausted", asset)
		l.on(t, "Read the login", "exhausted", asset)
		l.s.engine.openTournament(t.Context(), l.task)
		got := l.branches(t)
		if blocked {
			if len(got) != 0 {
				t.Fatalf("%d branches on a blocked asset", len(got))
			}
			continue
		}
		if len(got) != 3 {
			t.Fatalf("%d branches, want 3", len(got))
		}
		n, err := l.task.Store.TournamentObjective(t.Context(), got[2].ID)
		if err != nil || !reflect.DeepEqual(n.Anchors, []int64{asset}) {
			t.Fatalf("anchors = %+v, %v", n, err)
		}
	}
}

// The real planner loop opens one tournament, and the workers take its branches.
func TestTournamentInPlannerLoop(t *testing.T) {
	l := newTournamentServer(t, 3)
	if _, err := l.task.Store.AddGoal(map[string]any{"text": l.task.Goal}, "human"); err != nil {
		t.Fatal(err)
	}
	if err := l.s.m.SetTaskStatus(l.task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	l.ended(t, "exhausted", 2)
	l.s.engine.Run(t.Context(), l.task)
	waitPlanning(t, 60*time.Second, func() bool {
		branches := l.branches(t)
		for _, b := range branches {
			if b.State != "exhausted" { // the model only says "done"
				return false
			}
		}
		p, err := l.task.Store.PlanningProgress(t.Context())
		return err == nil && len(branches) >= 3 && p.State == "stalled"
	})
	l.s.engine.StopTask(l.task.ID)
	if got := l.branches(t); len(got) != 3 {
		t.Fatalf("%d branches, want 3", len(got))
	}
}

// provingRecorder binds an exchange as proof to every finding.
type provingRecorder struct{ l *stallLab }

func (r provingRecorder) Record(ctx context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	in.TaskID, _ = parseTaskID(r.l.task.ID)
	rec, err := r.l.task.Store.RecordFinding(ctx, in)
	if err != nil {
		return nil, err
	}
	return rec, r.l.bindProof(rec.FindingID)
}

func (l *stallLab) bindProof(finding int64) error {
	snapshot := fmt.Sprintf("tournament-server-%d", finding)
	if _, err := l.s.m.pg.Exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES ($1,'t',0,'http://a.test/','GET',200,'','','','',0,0) ON CONFLICT DO NOTHING`, snapshot); err != nil {
		return err
	}
	_, err := l.s.m.pg.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position) VALUES ($1,$2,'proof',1) ON CONFLICT DO NOTHING`, finding, snapshot)
	return err
}

// slowRecorder waits for gate before it saves a finding. used gets the context it had.
type slowRecorder struct {
	provingRecorder
	entered, gate chan struct{}
	used          chan context.Context
}

func (r slowRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	close(r.entered)
	<-r.gate
	r.used <- ctx
	return r.provingRecorder.Record(ctx, in, refs)
}

// citingRecorder binds a proof only when the report cites an exchange, also one that is
// refused as a duplicate.
type citingRecorder struct{ provingRecorder }

func (r citingRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	if len(refs) > 0 {
		return r.provingRecorder.Record(ctx, in, refs)
	}
	in.TaskID, _ = parseTaskID(r.l.task.ID)
	return r.l.task.Store.RecordFinding(ctx, in)
}

func (r citingRecorder) BindForTask(_ context.Context, _, finding int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	if err := r.l.bindProof(finding); err != nil {
		return nil, err
	}
	out := &db.FindingTraffic{FindingID: finding}
	for _, ref := range refs {
		out.Bindings = append(out.Bindings, db.FindingTrafficBinding{
			Role:     ref.Role,
			Snapshot: db.TrafficEvidenceSnapshot{SourceTrafficID: ref.TrafficID},
		})
	}
	return out, nil
}

// start runs the open intent id on p in its own goroutine, and returns once p was asked.
func (l *stallLab) start(t *testing.T, id int64, p *requestLog, recorder ...agent.FindingRecorder) (ended chan struct{}) {
	t.Helper()
	token, err := l.task.Store.ClaimIntentToken(id, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: %q, %v", token, err)
	}
	ended = l.goOn(t, id, token, p, recorder...)
	waitUntil(t, "the first request", func() bool { return p.turn.Load() > 0 })
	return ended
}

func (l *stallLab) goOn(t *testing.T, id int64, token string, p *requestLog, recorder ...agent.FindingRecorder) (ended chan struct{}) {
	t.Helper()
	intent, err := l.task.Store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	w := agent.NewWorker(p, "test-model", l.s.m.dir, nil, 0, 8)
	w.SetFindingRecorder(append(recorder, provingRecorder{l})[0])
	if !l.s.engine.beginTaskOperation(l.task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	ended = make(chan struct{})
	go func() {
		defer close(ended)
		defer l.s.engine.decInflight(l.task.ID)
		l.s.engine.runIntent(context.Background(), l.task, "work#1", w, intent, token, time.Now(), "", "")
	}()
	return ended
}

func script(hold map[int64]chan struct{}, calls ...scriptedCall) *requestLog {
	return &requestLog{toolScript: &toolScript{calls: calls, hold: hold, results: make(chan string, 10)}}
}

func waitEnd(t *testing.T, ended chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		buf := make([]byte, 1<<20)
		t.Fatalf("the run did not end:\n%s", buf[:runtime.Stack(buf, true)])
	}
}

var provenReport = scriptedCall{tool: "report_finding", input: `{"vulnclass":"x","severity":"high","name":"n","summary":"s on http://a.test/login"}`}

// open3 holds a tournament with three branches.
func (l *stallLab) open3(t *testing.T) []*db.Node {
	t.Helper()
	l.ended(t, "exhausted", 2)
	l.s.engine.openTournament(t.Context(), l.task)
	got := l.branches(t)
	if len(got) != 3 {
		t.Fatalf("%d branches, want 3", len(got))
	}
	return got
}

// The first branch that reports a proven finding ends the others: one that runs, one that
// is paused and later one that a worker had claimed but not started.
func TestTournamentWinnerStopsSiblings(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	never := make(chan struct{})
	runner := script(map[int64]chan struct{}{2: never}, scriptedCall{tool: "Bash", input: `{"command":"echo data > loot.txt"}`})
	running := l.start(t, b[1].ID, runner)
	waitUntil(t, "the second request", func() bool { return runner.turn.Load() > 1 })
	// The worker took this branch, and its run has not begun when the decision falls.
	late, err := l.task.Store.ClaimIntentToken(b[2].ID, "work#2")
	if err != nil || late == "" {
		t.Fatal(late, err)
	}
	hold := make(chan struct{})
	winner := script(map[int64]chan struct{}{2: hold}, provenReport)
	won := l.start(t, b[0].ID, winner)
	waitEnd(t, running) // while the winner goes on
	if state, _ := l.keys(t, b[0].ID); state != "running" {
		t.Fatalf("winner is %s before its own end", state)
	}
	if state, p := l.keys(t, b[2].ID); state != "running" || p["branch_halt"] != true {
		t.Fatalf("claimed branch is %s with %v", state, p)
	}
	claimed := script(nil)
	waitEnd(t, l.goOn(t, b[2].ID, late, claimed))
	if n := claimed.turn.Load(); n != 0 {
		t.Fatalf("the lost branch asked the model %d times", n)
	}
	close(hold)
	waitEnd(t, won)
	for i, want := range []string{"done", "stopped", "stopped"} {
		state, p := l.keys(t, b[i].ID)
		if state != want || p["branch_halt"] != nil || p["branch_winner_id"] != float64(b[0].ID) {
			t.Errorf("branch %d is %s with %v, want %s", i, state, p, want)
		}
	}
	if !slices.ContainsFunc(l.task.drainTriggers(), func(ev agent.TriggerEvent) bool { return ev.Kind == "finding" && ev.IntentID == b[0].ID }) {
		t.Error("the planner is not told about the finding")
	}
	// A checkpoint would offer the lost direction for continuation.
	if facts, err := l.task.Store.FactsYielded(b[1].ID); err != nil || len(facts) != 0 {
		t.Errorf("facts of the stopped branch = %v, %v", facts, err)
	}
	if notes := l.notes(t, "showed objective"); len(notes) != 1 || !strings.Contains(notes[0], "2 other branches stopped") {
		t.Errorf("activity = %v", notes)
	}
	l.s.engine.workMu.Lock()
	left := len(l.s.engine.work)
	l.s.engine.workMu.Unlock()
	if left != 0 {
		t.Errorf("%d runs are still registered", left)
	}

	// An operator can run a loser again, and it ends as any intent does.
	if ok, err := l.task.Store.ReopenIntent(b[1].ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	again := script(nil)
	waitEnd(t, l.start(t, b[1].ID, again))
	if state, _ := l.keys(t, b[1].ID); state != "exhausted" {
		t.Errorf("rerun of the loser ended %s", state)
	}
	// Only the prompt of a branch holds an angle.
	if got := strings.Join(winner.reqs[0].System, "\n"); !strings.Contains(got, "[Your angle, branch A]") {
		t.Error("the prompt of branch A lacks its angle")
	}
	plain := script(nil)
	waitEnd(t, l.start(t, l.intent(t).ID, plain))
	if got := strings.Join(plain.reqs[0].System, "\n"); strings.Contains(got, "[Your angle") {
		t.Error("an intent of the planner has an angle")
	}
}

// A sibling that is saving a finding of its own at the decision still saves it.
func TestTournamentKeepsTheReportInFlight(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	slow := slowRecorder{provingRecorder{l}, make(chan struct{}), make(chan struct{}), make(chan context.Context, 1)}
	other := provenReport
	other.input = strings.Replace(other.input, `"n"`, `"another one","force_register":true`, 1)
	loser := l.start(t, b[1].ID, script(nil, other), slow)
	waitEnd(t, slow.entered)
	waitEnd(t, l.start(t, b[0].ID, script(nil, provenReport)))
	close(slow.gate)
	waitEnd(t, loser)
	if state, p := l.keys(t, b[1].ID); state != "stopped" || p["branch_winner_id"] != float64(b[0].ID) {
		t.Errorf("the other branch is %s with %v", state, p)
	}
	waitUntil(t, "the findings of both branches", func() bool { // the run does not wait for its last tool call
		findings, err := l.task.Store.ListAllByKind(db.KindFinding, 10)
		return err == nil && len(findings) == 2
	})
	select {
	case <-(<-slow.used).Done():
	case <-time.After(10 * time.Second): // it had 30 seconds
		t.Error("the context of the report outlives the report")
	}
}

func knownReport(refs string) scriptedCall {
	return scriptedCall{tool: "report_finding", input: `{"vulnclass":"hash","severity":"high","name":"Weak hash","summary":"Weak hash on http://a.test/login?id=1"` + refs + `}`}
}

// Two branches report the same defect, and only the second one has the exchange: it wins,
// although the finding is the one of the first.
func TestTournamentProofOfAKnownFinding(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	first := script(map[int64]chan struct{}{2: make(chan struct{})}, knownReport(""))
	without := l.start(t, b[0].ID, first, citingRecorder{provingRecorder{l}})
	waitUntil(t, "the first report", func() bool { return first.turn.Load() > 1 })
	if state, p := l.keys(t, b[0].ID); state != "running" || p["branch_winner_id"] != nil {
		t.Fatalf("a report without an exchange decided: %s, %v", state, p)
	}
	const refs = `,"traffic_refs":[{"traffic_id":"1700000000-0001","role":"proof"}]`
	waitEnd(t, l.start(t, b[1].ID, script(nil, knownReport(refs)), citingRecorder{provingRecorder{l}}))
	waitEnd(t, without)
	for i, want := range []string{"stopped", "done", "stopped"} {
		if state, p := l.keys(t, b[i].ID); state != want || p["branch_winner_id"] != float64(b[1].ID) {
			t.Errorf("branch %d is %s with %v, want %s", i, state, p, want)
		}
	}
	// To report once more what is proven is no result of a run.
	again := l.intent(t).ID
	waitEnd(t, l.start(t, again, script(nil, knownReport(refs)), citingRecorder{provingRecorder{l}}))
	if state, _ := l.keys(t, again); state != "exhausted" {
		t.Errorf("the run that found nothing new ended %s", state)
	}
	if findings, err := l.task.Store.ListAllByKind(db.KindFinding, 10); err != nil || len(findings) != 1 {
		t.Errorf("%d findings, %v; want one", len(findings), err)
	}
}

// slowBinder waits for gate before it binds the proof of a known finding.
type slowBinder struct {
	citingRecorder
	entered, gate chan struct{}
}

func (r slowBinder) BindForTask(ctx context.Context, task, finding int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	close(r.entered)
	<-r.gate
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return r.citingRecorder.BindForTask(ctx, task, finding, refs)
}

// A branch brings the first proof of a known finding when another one wins with something
// else: the proof is kept.
func TestTournamentKeepsTheProofInFlight(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	first := script(map[int64]chan struct{}{2: make(chan struct{})}, knownReport(""))
	known := l.start(t, b[2].ID, first, citingRecorder{provingRecorder{l}})
	waitUntil(t, "the first report", func() bool { return first.turn.Load() > 1 })
	slow := slowBinder{citingRecorder{provingRecorder{l}}, make(chan struct{}), make(chan struct{})}
	loser := l.start(t, b[1].ID, script(nil, knownReport(`,"traffic_refs":[{"traffic_id":"1700000000-0001","role":"proof"}]`)), slow)
	waitEnd(t, slow.entered)
	other := provenReport
	other.input = strings.Replace(other.input, `"n"`, `"another one","force_register":true`, 1)
	waitEnd(t, l.start(t, b[0].ID, script(nil, other)))
	close(slow.gate)
	waitEnd(t, loser)
	waitEnd(t, known)
	waitUntil(t, "the proof of the known finding", func() bool { // the run does not wait for its last tool call
		var n int
		err := l.s.m.pg.QueryRow(`SELECT count(*) FROM finding_traffic_bindings b JOIN findings f ON f.id=b.finding_id
WHERE f.task_id=$1 AND f.name='Weak hash'`, l.task.ID).Scan(&n)
		return err == nil && n == 1
	})
}

// Another writer holds a branch longer than a decision waits for it. No claim sweep runs
// here: the report itself decides as soon as it can.
func TestTournamentDecidesAfterALock(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	tx, err := l.s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM exploration_nodes WHERE id=$1 FOR UPDATE`, b[1].ID); err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	reported := script(map[int64]chan struct{}{2: hold}, provenReport)
	winner := l.start(t, b[0].ID, reported)
	waitUntil(t, "a finding", func() bool {
		var n int
		err := l.s.m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, l.task.ID).Scan(&n)
		return err == nil && n == 1
	})
	time.Sleep(time.Second)
	if _, p := l.keys(t, b[0].ID); p["branch_winner_id"] != nil {
		t.Fatal("decided beside the lock")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the decision", func() bool { _, p := l.keys(t, b[0].ID); return p["branch_winner_id"] != nil })
	close(hold)
	waitEnd(t, winner)
}

// A finding that a check of report_finding doubts does not end the others, although it
// has a proof.
func TestTournamentDoubtedReport(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	for i, doubt := range []string{"Impact check: ", "Decoy check: "} {
		call := provenReport
		call.input = strings.Replace(call.input, `"n"`, fmt.Sprintf(`"n%d","force_register":true,"counterevidence":"tried it twice\n%sno"`, i, doubt), 1)
		waitEnd(t, l.start(t, b[i].ID, script(nil, call)))
		if state, p := l.keys(t, b[i].ID); state != "done" || p["branch_winner_id"] != nil {
			t.Errorf("%q: the branch is %s with %v", doubt, state, p)
		}
	}
}

// The reporter binds the proof after the report, while both branches go on: the claim
// sweep notices it.
func TestTournamentProofBoundLater(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	hold := make(chan struct{})
	reported := script(map[int64]chan struct{}{2: hold}, knownReport(""))
	winner := l.start(t, b[0].ID, reported, citingRecorder{provingRecorder{l}})
	loser := l.start(t, b[1].ID, script(map[int64]chan struct{}{1: make(chan struct{})}))
	waitUntil(t, "the report", func() bool { return reported.turn.Load() > 1 })
	ctx, stop := context.WithCancel(t.Context())
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		l.s.engine.claimSweepLoop(ctx, l.task, 20*time.Millisecond)
	}()
	select {
	case <-loser:
		t.Fatal("the other branch ended without a proof")
	case <-time.After(200 * time.Millisecond):
	}
	var finding int64
	if err := l.s.m.pg.QueryRow(`SELECT id FROM findings WHERE task_id=$1`, l.task.ID).Scan(&finding); err != nil {
		t.Fatal(err)
	}
	if err := l.bindProof(finding); err != nil {
		t.Fatal(err)
	}
	waitEnd(t, loser)
	stop()
	waitEnd(t, swept)
	if state, _ := l.keys(t, b[0].ID); state != "running" {
		t.Errorf("the winner is %s before its own end", state)
	}
	close(hold)
	waitEnd(t, winner)
	for i, want := range []string{"done", "stopped", "stopped"} {
		if state, _ := l.keys(t, b[i].ID); state != want {
			t.Errorf("branch %d is %s, want %s", i, state, want)
		}
	}
}

// A paused branch and an open one end with the decision itself.
func TestTournamentStopsWaitingBranches(t *testing.T) {
	l := newTournamentServer(t, 3)
	b := l.open3(t)
	if err := l.task.Store.SetIntentState(b[0].ID, "paused"); err != nil {
		t.Fatal(err)
	}
	waitEnd(t, l.start(t, b[2].ID, script(nil, provenReport)))
	for i, want := range []string{"stopped", "stopped", "done"} {
		if state, _ := l.keys(t, b[i].ID); state != want {
			t.Errorf("branch %d is %s, want %s", i, state, want)
		}
	}
}

// Two branches report at the same moment, over and over.
func TestTournamentTwoWinners(t *testing.T) {
	l := newTournamentServer(t, 2)
	l.ended(t, "exhausted", 2)
	l.s.engine.openTournament(t.Context(), l.task)
	b := l.branches(t)
	gate := make(chan struct{})
	var ends []chan struct{}
	for i, n := range b {
		call := provenReport
		call.input = strings.Replace(call.input, `"n"`, fmt.Sprintf(`"n%d","force_register":true`, i), 1)
		ends = append(ends, l.start(t, n.ID, script(map[int64]chan struct{}{1: gate}, call)))
	}
	close(gate)
	for _, end := range ends {
		waitEnd(t, end)
	}
	_, first := l.keys(t, b[0].ID)
	_, second := l.keys(t, b[1].ID)
	if first["branch_winner_id"] == nil || first["branch_winner_id"] != second["branch_winner_id"] || first["branch_halt"] != nil || second["branch_halt"] != nil {
		t.Fatalf("branches = %v and %v", first, second)
	}
	for _, n := range b {
		// The loser may have finished before the decision reached it.
		if state, _ := l.keys(t, n.ID); state != "done" && state != "stopped" {
			t.Errorf("branch %d is %s", n.ID, state)
		}
	}
	if notes := l.notes(t, "showed objective"); len(notes) != 1 {
		t.Errorf("activity = %v", notes)
	}
}

// A restart in the middle: the run of the loser is gone and its claim is open again.
func TestTournamentAfterRestart(t *testing.T) {
	l := newTournamentServer(t, 2)
	l.ended(t, "exhausted", 2)
	l.s.engine.openTournament(t.Context(), l.task)
	b := l.branches(t)
	if _, err := l.task.Store.ClaimIntentToken(b[1].ID, "work#1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.m.pg.Exec(`UPDATE exploration_nodes SET payload=payload||jsonb_build_object('branch_winner_id',$2::bigint)||CASE WHEN id=$2 THEN '{}'::jsonb ELSE '{"branch_halt":true}' END WHERE id=ANY($1::bigint[])`, []int64{b[0].ID, b[1].ID}, b[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at=now()-interval '1 day' WHERE id=$1`, b[1].ID); err != nil {
		t.Fatal(err)
	}
	if n, err := l.task.Store.ResetRunningIntents(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	token, err := l.task.Store.ClaimIntentToken(b[1].ID, "work#1")
	if err != nil || token == "" {
		t.Fatal(token, err)
	}
	p := script(nil)
	waitEnd(t, l.goOn(t, b[1].ID, token, p))
	if state, keys := l.keys(t, b[1].ID); state != "stopped" || keys["branch_halt"] != nil || p.turn.Load() != 0 {
		t.Fatalf("loser is %s with %v after %d model calls", state, keys, p.turn.Load())
	}
}

// A pause, a deletion or the end of the task that meets the decision keeps its own
// meaning, and no branch stays running.
func TestTournamentAgainstOtherStops(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(l *stallLab, id int64) error
		want string
	}{
		{"task paused", func(l *stallLab, _ int64) error { l.s.engine.Pause(l.task.ID, agent.AbortPausedByUser); return nil }, "stopped"},
		{"branch paused", func(l *stallLab, id int64) error { return l.s.engine.ControlWork(context.Background(), id, "pause") }, "stopped"},
		{"killed by the planner", func(l *stallLab, id int64) error { return l.s.engine.KillWork(id) }, "stopped"},
		{"deleted", func(l *stallLab, id int64) error {
			if err := l.s.engine.ControlWork(context.Background(), id, "cancel"); err != nil {
				return err
			}
			_, err := l.task.Store.SoftDeleteIntent(id, "not needed")
			if errors.Is(err, db.ErrIntentStateConflict) {
				err = nil // the decision was faster, as the end of any run may be
			}
			return err
		}, db.StateIntentDeleted},
		{"task over", func(l *stallLab, _ int64) error {
			l.s.engine.cancelExec(l.task.ID, agent.AbortSettleDrainTimeout)
			return nil
		}, "exhausted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTournamentServer(t, 2)
			l.ended(t, "exhausted", 2)
			l.s.engine.openTournament(t.Context(), l.task)
			b := l.branches(t)
			ended := l.start(t, b[0].ID, script(map[int64]chan struct{}{1: make(chan struct{})}))
			fact, err := l.task.Store.AddNode(db.KindFact, map[string]any{"summary": "f"}, 0, "confirmed", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			goal, err := l.task.Store.AddGoal(map[string]any{"text": "g"}, "human")
			if err != nil {
				t.Fatal(err)
			}
			if err := l.task.Store.Link(b[1].ID, db.RelYields, fact); err != nil {
				t.Fatal(err)
			}
			if ok, err := l.task.Store.LinkAndMarkGoalMet(t.Context(), fact, goal, nil); err != nil || !ok {
				t.Fatal(ok, err)
			}
			var wg sync.WaitGroup
			wg.Go(func() {
				if err := tc.stop(l, b[0].ID); err != nil {
					t.Error(err)
				}
			})
			waitUntil(t, "the stop", func() bool {
				state, _ := l.keys(t, b[0].ID)
				l.s.engine.workMu.Lock()
				run := l.s.engine.work[b[0].ID]
				stopping := run == nil || run.action != ""
				l.s.engine.workMu.Unlock()
				return state != "running" || stopping || tc.name != "branch paused" && tc.name != "deleted"
			})
			l.s.engine.settleTournaments(l.task)
			waitEnd(t, ended)
			wg.Wait()
			if state, p := l.keys(t, b[0].ID); state != tc.want && (state != "stopped" || tc.want != db.StateIntentDeleted) || p["branch_halt"] != nil || p["branch_winner_id"] != float64(b[1].ID) {
				t.Fatalf("branch is %s with %v, want %s", state, p, tc.want)
			}
		})
	}
}

// A goal that the planner proves with a fact of a branch decides at once, while the
// planning round goes on.
func TestTournamentGoalProvenByPlanner(t *testing.T) {
	l := newTournamentServer(t, 2)
	l.ended(t, "exhausted", 2)
	if _, err := l.task.Store.AddGoal(map[string]any{"text": "stays open"}, "human"); err != nil {
		t.Fatal(err)
	}
	goal, err := l.task.Store.AddGoal(map[string]any{"text": "g"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.m.SetTaskStatus(l.task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	planner := agent.NewPlanner(&planningLoopProvider{response: func(n int, _ llm.CompletionRequest) (llm.Message, string, error) {
		b := l.branches(t)
		switch n {
		case 1:
			const seen = "uid=0(root) gid=0(root)"
			step, err := l.task.Store.AppendActivity(db.Activity{NodeID: &b[1].ID, Worker: "work#1", Kind: "tool_result", Tool: "Bash", Detail: seen})
			var fact int64
			if err == nil {
				fact, err = l.task.Store.AddNode(db.KindFact, map[string]any{"summary": "commands run", "evidence": seen, "confidence": "observed",
					"source": "tool_output", "provenance": "recorded_activity", "provenance_activity_id": step}, 0, "confirmed", "work#1", nil)
			}
			if err == nil {
				err = l.task.Store.Link(b[1].ID, db.RelYields, fact)
			}
			if err != nil {
				t.Error(err)
			}
			return planningTool("prove_goal", map[string]any{"goal_id": goal, "evidence_id": fact}), "tool_use", nil
		case 2:
			if _, p := l.keys(t, b[0].ID); p["branch_winner_id"] != float64(b[1].ID) {
				t.Errorf("not decided after prove_goal: %v", p)
			}
		}
		return planningText("done"), "end_turn", nil
	}}, "test-model", l.s.m.dir, nil, 0, 3)
	planner.SetNonStreaming(func() bool { return true })
	never := make(chan struct{}) // for both branches, whichever asks first
	worker := agent.NewWorker(script(map[int64]chan struct{}{1: never, 2: never}), "test-model", l.s.m.dir, nil, 0, 3)
	// An engine of its own: the one of the server may already run a task that another
	// test left in the database.
	e := NewEngine(l.s.m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	e.Run(t.Context(), l.task)
	waitUntil(t, "the end of the other branch", func() bool {
		b := l.branches(t)
		return len(b) == 2 && b[0].State == "stopped"
	})
	if acts, _, err := l.task.Store.ActivityList(nil, 0, 1000); err != nil || !slices.ContainsFunc(acts, func(a db.Activity) bool { return a.Kind == "tool_result" && a.Tool == "prove_goal" }) {
		t.Errorf("the step of the planner is not in the activity: %v", err)
	}
	e.StopTask(l.task.ID)
}

// Each branch may have a model profile of its own, also without stall escalation.
func TestTournamentProfiles(t *testing.T) {
	zero := int64(0)
	for _, tc := range []struct {
		name     string
		profiles func(l *stallLab) string
		want     string // model of each branch: n or e
		traces   int
	}{
		{"none", func(*stallLab) string { return "" }, "nnn", 0},
		{"by id for the second", func(l *stallLab) string { return fmt.Sprintf("0, %d ,", l.esc.id) }, "nen", 1},
		{"by name for the first", func(l *stallLab) string { return l.esc.name }, "enn", 1},
		{"missing profile", func(*stallLab) string { return "no-such-profile,," }, "nnn", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := 3
			t.Setenv(EscalationAfterStallsEnv, "")
			clearBudgetEnv(t)
			l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) {
				opts.Launch = db.TaskLaunchOptions{HypothesisBranches: &k, EscalationLLMProfileID: &zero}
			})
			defaultSlots(t, l)
			t.Setenv(HypothesisLLMProfilesEnv, tc.profiles(l))
			got := ""
			for _, b := range l.open3(t) {
				l.runIntent(t, b.ID)
				normal, esc := len(l.normal.take()), len(l.esc.take())
				if normal+esc != 1 {
					t.Fatalf("branch %d: %d and %d calls", b.ID, normal, esc)
				}
				got += []string{"n", "e"}[esc]
			}
			if got != tc.want {
				t.Fatalf("models = %s, want %s", got, tc.want)
			}
			acts, _, err := l.task.Store.ActivityList(nil, 0, 1000)
			if err != nil {
				t.Fatal(err)
			}
			traces := 0
			for _, a := range acts {
				if a.Kind == "llm_switch" {
					traces++
				}
			}
			if traces != tc.traces {
				t.Fatalf("%d traces, want %d", traces, tc.traces)
			}
			// An intent of the planner takes no part in it.
			if normal, esc := l.run(t); normal != 1 || esc != 0 {
				t.Fatalf("intent of the planner: %d and %d calls", normal, esc)
			}
		})
	}
}

// POST /api/tasks stores the field; 0 and an absent field stay different.
func TestCreateTaskHypothesisBranches(t *testing.T) {
	g := newGateServer(t)
	number := func(n int) *int { return &n }
	for _, tc := range []struct {
		field string
		code  int
		want  *int
	}{
		{``, 201, nil},
		{`,"hypothesis_branches":0`, 201, number(0)},
		{`,"hypothesis_branches":2`, 201, number(2)},
		{`,"hypothesis_branches":3`, 201, number(3)},
		{`,"hypothesis_branches":1`, 400, nil},
		{`,"hypothesis_branches":4`, 400, nil},
		{`,"hypothesis_branches":-1`, 400, nil},
		{`,"hypothesis_branches":"3"`, 400, nil},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"tournament create","goal":"`+gateTestGoal+`"`+tc.field+`}`)
		if code != tc.code {
			t.Fatalf("%q: %d %v, want %d", tc.field, code, body, tc.code)
		}
		if code != 201 {
			continue
		}
		id, _ := body["id"].(string)
		g.cleanupTask(t, id)
		task, _ := g.m.Task(id)
		opts, err := task.Store.LaunchOptions(t.Context())
		if err != nil || !reflect.DeepEqual(opts.HypothesisBranches, tc.want) {
			t.Fatalf("%q: stored %+v, %v", tc.field, opts, err)
		}
	}
}
