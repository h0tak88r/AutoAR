package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// endTestHunt is a running hunt with one open goal on an unattended engine.
func endTestHunt(t *testing.T) (*Engine, *Task, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	task, id := resumeTestTask(t, m)
	e := NewEngine(m)
	e.unattended = true
	return e, task, id
}

func lastNote(t *testing.T, e *Engine, task *Task) string {
	t.Helper()
	var s string
	_ = e.m.pg.QueryRow(`SELECT summary FROM activity WHERE exploration_id=$1 AND worker='system' ORDER BY id DESC LIMIT 1`, task.ExpID).Scan(&s)
	return s
}

func addChecks(t *testing.T, e *Engine, task *Task, n int) {
	t.Helper()
	if _, err := e.m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload,created_at,completed_at)
SELECT $1,'intent','done','planner',jsonb_build_object('summary','check '||g),clock_timestamp(),clock_timestamp() FROM generate_series(1,$2::int) g`, task.ExpID, n); err != nil {
		t.Fatal(err)
	}
}

func addFact(t *testing.T, e *Engine, task *Task) {
	t.Helper()
	if _, err := e.m.pg.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload,created_at) VALUES($1,'fact','confirmed','work#1','{"summary":"seen"}',clock_timestamp())`, task.ExpID); err != nil {
		t.Fatal(err)
	}
}

func TestHuntEndsWhenChecksBringNothingNew(t *testing.T) {
	e, task, _ := endTestHunt(t)
	addChecks(t, e, task, huntIdleChecks+5)
	addFact(t, e, task)
	addChecks(t, e, task, huntIdleChecks-1)
	if e.huntOver(context.Background(), task) {
		t.Fatal("ended although a check brought something new")
	}
	addChecks(t, e, task, 1)
	if !e.huntOver(context.Background(), task) || e.m.TaskStatus(task.ID) != "done" {
		t.Fatalf("did not end, status %q", e.m.TaskStatus(task.ID))
	}
	if note := lastNote(t, e, task); !strings.HasPrefix(note, "Finished: the last 40 checks brought nothing new.") {
		t.Fatalf("note %q", note)
	}
	// Started again by a person, it gets a fresh allowance.
	if err := e.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if e.huntOver(context.Background(), task) {
		t.Fatal("ended again at once")
	}
}

// The most checks of one run: the hunt says so where people look, and goes on for as
// many again when a person resumes it.
func TestHuntCanBeResumedAfterTheMostChecks(t *testing.T) {
	e, task, id := endTestHunt(t)
	s := newAdmissionTestServer(e.m, nil)
	e = s.engine
	if err := e.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	addChecks(t, e, task, huntMaxChecks-1)
	addFact(t, e, task)
	if e.huntOver(context.Background(), task) {
		t.Fatal("stopped before the limit")
	}
	insertNode(t, e.m, id, "intent", "open", "")
	if !e.huntOver(context.Background(), task) {
		t.Fatal("goes on after the limit")
	}
	want := "Paused: 1000 checks are the most one run of a hunt makes. Resume it for another 1000."
	if lc := task.lifecycleSnapshot(); !lc.Paused || lc.PauseReason != want || lastNote(t, e, task) != want {
		t.Fatalf("paused %v, status %q, reason %q, note %q", lc.Paused, lc.Status, lc.PauseReason, lastNote(t, e, task))
	}
	qs, err := e.m.pg.OperatorQuestions(context.Background(), operatorQuestionLead, 0)
	if err != nil || !slices.ContainsFunc(qs, func(q db.OperatorQuestion) bool { return q.TaskID == id && q.Question == want }) {
		t.Fatalf("AutoAR is not told: %+v %v", qs, err)
	}
	if out, err := s.applyTaskControl(task, "resume"); err != nil || out.Paused {
		t.Fatalf("resume: %+v %v", out, err)
	}
	if e.huntOver(context.Background(), task) {
		t.Fatal("stopped again at once")
	}
}

func TestHuntEndsWithoutIdeas(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, reason, paused, status, note string
		state                              string
		failures                           int
		personWork, noChecks               bool
	}{
		{name: "nothing usable", noChecks: true, state: "needs_attention", reason: planStalled + "open_goals=1; terminal=completed.", status: "created", paused: "Paused: the planning model gave no usable answer"},
		{name: "no ideas", state: "needs_attention", reason: planStalled + "open_goals=1; terminal=completed.", status: "done", note: "Finished: the planner has no more checks"},
		{name: "says that nothing is left", state: "needs_attention", reason: agent.PlanningNothingLeft + "All tested.", status: "done", note: "Finished: nothing useful is left to test. All tested. Goals"},
		{name: "nothing left but a person's part", state: "needs_attention", reason: agent.PlanningNothingLeft + "All tested.", personWork: true, status: "created", paused: "Paused: everything else is done, and 1 checks"},
		{name: "a check waits for a person", state: "needs_attention", reason: planStalled + "open_goals=1; terminal=completed.", personWork: true, status: "created", paused: "Paused: everything else is done, and 1 checks"},
		{name: "refused", state: "needs_attention", reason: planStalled + "provider refused the request; terminal=completed.", status: "created", paused: "Paused: the planning model declined"},
		{name: "cut off", state: "needs_attention", reason: planStalled + "open_goals=1; terminal=timeout.", status: "created", paused: "Paused: planning was cut off 3 times"},
		{name: "provider down for an hour", state: "needs_attention", reason: "503 unavailable", failures: 5, status: "created"},
		{name: "provider down for a day", state: "needs_attention", reason: "503 unavailable", failures: 51, status: "created", paused: "Paused: planning has failed for 24 hours. Last error: 503 unavailable."},
		{name: "a stalled round is tried again first", state: "stalled", reason: planStalled + "terminal=completed.", status: "created"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, task, _ := endTestHunt(t)
			if !tc.noChecks {
				addChecks(t, e, task, 1)
			}
			if tc.personWork {
				insertNode(t, e.m, mustTaskID(t, task.ID), "intent", "paused", "")
			}
			if _, err := e.m.pg.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures) VALUES($1,$2,$3,$5,$4)`, task.ExpID, tc.state, tc.reason, max(tc.failures, 3), mustSnapshot(t, task).Fingerprint); err != nil {
				t.Fatal(err)
			}
			e.huntStuck(ctx, task)
			lc := task.lifecycleSnapshot()
			if got := e.m.TaskStatus(task.ID); got != tc.status || lc.Paused != (tc.paused != "") || !strings.HasPrefix(lc.PauseReason, tc.paused) {
				t.Fatalf("status %q paused %v reason %q", got, lc.Paused, lc.PauseReason)
			}
			if !strings.HasPrefix(lastNote(t, e, task), tc.note) {
				t.Fatalf("note %q", lastNote(t, e, task))
			}
			if tc.name == "provider down for an hour" {
				p, _ := task.Store.PlanningProgress(ctx)
				if p.NextCheck == nil || time.Until(*p.NextCheck) < 29*time.Minute || p.State != "retrying" {
					t.Fatalf("no later try: %+v", p)
				}
			}
		})
	}
}

func TestModelOutageHoldsTheHunt(t *testing.T) {
	e := &Engine{}
	now := time.Now()
	again, down, wait := e.modelFailed("1", 10, now)
	if !again || down || wait != time.Minute || !e.modelHeld("1") || e.modelHeld("2") {
		t.Fatalf("first failure: %v %v %v", again, down, wait)
	}
	// Four workers that fail together are one failure.
	if again, _, wait = e.modelFailed("1", 11, now.Add(time.Second)); !again || wait != 0 {
		t.Fatalf("second worker: %v %v", again, wait)
	}
	tries := 1
	for at := now.Add(time.Minute); ; at = at.Add(wait) {
		if again, down, wait = e.modelFailed("1", 10, at); down {
			if at.Sub(now) < huntOutageMax {
				t.Fatalf("gave up after %v", at.Sub(now))
			}
			break
		}
		if tries++; tries > 60 {
			t.Fatal("never gives up")
		}
	}
	if tries < 40 || e.modelHeld("1") {
		t.Fatalf("%d tries in a day, held %v", tries, e.modelHeld("1"))
	}
	// The model works for others: the check itself is the problem.
	e.modelAnswered("1")
	e.outage("1").ok = now.Add(48 * time.Hour)
	if again, _, _ = e.modelFailed("1", 10, now.Add(49*time.Hour)); again {
		t.Fatal("a check only it fails on is tried for ever")
	}
}

// A model answers again: the hunts that wait for one go on at once and no other is
// disturbed. A hunt that a person resumes goes on at once too.
func TestModelsBackEndsTheWait(t *testing.T) {
	e, held, _ := endTestHunt(t)
	planning, _ := resumeTestTask(t, e.m)
	silent, _ := resumeTestTask(t, e.m)
	paused, _ := resumeTestTask(t, e.m)
	e.modelFailed(held.ID, 1, time.Now())
	e.modelFailed(paused.ID, 1, time.Now())
	e.paused.Store(paused.ID, true)
	plan := func(task *Task, reason string) {
		t.Helper()
		if _, err := e.m.pg.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at) VALUES($1,'retrying',$2,'f',5,now()+interval '30 minutes')`, task.ExpID, reason); err != nil {
			t.Fatal(err)
		}
	}
	plan(planning, planStalled+"open_goals=1 ready=0 running=0; terminal=model_error")
	plan(silent, planStalled+"open_goals=1 ready=0 running=0; terminal=completed")
	state := func(task *Task) string {
		p, err := task.Store.PlanningProgress(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return p.State
	}

	rec := httptest.NewRecorder()
	(&Server{m: e.m, engine: e}).autoarModelsBack(rec, httptest.NewRequest("POST", "/api/autoar/models-back", nil))
	if rec.Code != 200 || e.modelHeld(held.ID) || state(planning) != "" {
		t.Fatalf("still waits: %s, held %v, planner %q", rec.Body, e.modelHeld(held.ID), state(planning))
	}
	if state(silent) != "retrying" || !e.modelHeld(paused.ID) {
		t.Fatalf("disturbed: planner %q, paused hunt held %v", state(silent), e.modelHeld(paused.ID))
	}
	// Going on does not forget which check failed.
	if _, seen := e.outage(held.ID).first[1]; !seen {
		t.Fatal("a check only it fails on starts from nothing")
	}
	e.Resume(paused)
	e.ResumePlanning(paused)
	if e.modelHeld(paused.ID) {
		t.Fatal("a resumed hunt still waits")
	}
}

func TestHoldForModelReopensTheCheck(t *testing.T) {
	e, task, id := endTestHunt(t)
	insertNode(t, e.m, id, "intent", "open", "")
	fr, err := task.Store.ReadyFrontier(1)
	if err != nil || len(fr) != 1 {
		t.Fatal(err)
	}
	token, _ := task.Store.ClaimIntentToken(fr[0].ID, "work#1")
	if !e.holdForModel(task, fr[0].ID, token, errors.New("502 no provider answered")) {
		t.Fatal("not held")
	}
	n, err := task.Store.GetNode(fr[0].ID)
	if err != nil || n.State != "open" {
		t.Fatalf("state %v %v", n, err)
	}
	if note := lastNote(t, e, task); note != "No model answers. The hunt waits and tries again in 1 min. Last error: 502 no provider answered." {
		t.Fatalf("note %q", note)
	}
}

// AutoAR tells the operator about a hunt that paused itself, once per pause.
func TestAutoarUpdatesTellAboutAPausedHunt(t *testing.T) {
	e, task, id := endTestHunt(t)
	asked := func() (out []db.OperatorQuestion) {
		t.Helper()
		qs, err := e.m.pg.OperatorQuestions(context.Background(), operatorQuestionLead, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range qs {
			if q.TaskID == id {
				out = append(out, q)
			}
		}
		return out
	}
	e.pauseHunt(task, "Paused: no model has answered for 24 hours.")
	if q := asked(); len(q) != 1 || q[0].Question != "Paused: no model has answered for 24 hours." || q[0].Task != task.Name || q[0].ID == "" || q[0].ID != asked()[0].ID {
		t.Fatalf("questions %+v", q)
	}
	if _, err := e.m.pg.Exec(`UPDATE tasks SET pause_reason='' WHERE id=$1`, id); err != nil { // paused by a person
		t.Fatal(err)
	}
	if q := asked(); len(q) != 0 {
		t.Fatalf("a pause by a person is told: %+v", q)
	}
}

// A hunt with nothing left but a wait says so to the operator, once while nothing is
// new, and not while a check can still run or already asks.
func TestAutoarUpdatesTellWhatAHuntWaitsFor(t *testing.T) {
	e, task, id := endTestHunt(t)
	ctx := context.Background()
	asked := func(of int64) (out []db.OperatorQuestion) {
		t.Helper()
		qs, err := e.m.pg.OperatorQuestions(ctx, operatorQuestionLead, of)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range qs {
			if q.TaskID == id {
				out = append(out, q)
			}
		}
		return out
	}
	wait := func(reason string) {
		t.Helper()
		snap, err := task.Store.PlanningSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		next := time.Now().Add(10 * time.Minute)
		if err := task.Store.SavePlanningProgress(ctx, snap, "waiting", reason, &next); err != nil {
			t.Fatal(err)
		}
	}
	wait("The console needs the second-factor code.")
	first := asked(0)
	if len(first) != 1 || first[0].Question != "The console needs the second-factor code." || first[0].IntentID != 0 || len(asked(id)) != 1 {
		t.Fatalf("questions %+v, of the hunt %+v", first, asked(id))
	}
	wait("Still no code for the console.")
	if q := asked(0); len(q) != 1 || q[0].ID != first[0].ID {
		t.Fatalf("the same wait is told again: %+v", q)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "another check"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if q := asked(0); len(q) != 0 {
		t.Fatalf("a check is waiting to run: %+v", q)
	}
	if _, err := e.m.pg.Exec(`UPDATE exploration_nodes SET state='done' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	wait("The billing sign-in has a captcha.")
	if q := asked(0); len(q) != 1 || q[0].ID == first[0].ID {
		t.Fatalf("a new wait is not told: %+v", q)
	}
}
