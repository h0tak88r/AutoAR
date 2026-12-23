package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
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

// Planning goes on by itself while no model answers. A planner that has no more ideas
// waits for a person, as in the original.
func TestHuntPlansAgainWhenTheModelWorks(t *testing.T) {
	ctx := context.Background()
	stalled := (&agent.PlanningNoProgressError{}).Error()
	if !strings.HasPrefix(stalled, planStalled) {
		t.Fatalf("a round without progress says %q", stalled)
	}
	for _, tc := range []struct {
		name, reason, paused, state string
		failures                    int
	}{
		{name: "down for an hour", reason: "503 unavailable", failures: 5, state: "retrying"},
		{name: "down for a day", reason: "503 unavailable", failures: 51, state: "needs_attention", paused: "Paused: planning has failed for 24 hours. Last error: 503 unavailable."},
		{name: "no ideas", reason: stalled, failures: 3, state: "needs_attention"},
		{name: "no ideas, and a tool that ran out of time", reason: stalled + "open_goals=1; terminal=completed. Tool failures: timeout", failures: 3, state: "needs_attention"},
		{name: "cut off by its time budget", reason: stalled + "open_goals=1; terminal=timeout. No valid wait", failures: 4, state: "retrying"},
		{name: "cut off by its time budget, the last try", reason: stalled + "open_goals=1; terminal=timeout. No valid wait", failures: 9, state: "retrying"},
		{name: "cut off by its time budget again and again", reason: stalled + "open_goals=1; terminal=timeout. No valid wait", failures: 10, state: "needs_attention", paused: "Paused: planning ran out of time 10 times in a row."},
		{name: "refused", reason: stalled + "provider refused the request; do not automatically retry. terminal=timeout.", failures: 1, state: "needs_attention"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, task, _ := endTestHunt(t)
			snap, err := task.Store.PlanningSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.m.pg.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures) VALUES($1,'needs_attention',$2,$3,$4)`, task.ExpID, tc.reason, snap.Fingerprint, tc.failures); err != nil {
				t.Fatal(err)
			}
			e.huntStuck(ctx, task)
			lc := task.lifecycleSnapshot()
			p, err := task.Store.PlanningProgress(ctx)
			if err != nil || p.State != tc.state || lc.Paused != (tc.paused != "") || !strings.HasPrefix(lc.PauseReason, tc.paused) {
				t.Fatalf("%+v paused %v %q (%v)", p, lc.Paused, lc.PauseReason, err)
			}
			if tc.state == "retrying" && (p.NextCheck == nil || time.Until(*p.NextCheck) < 29*time.Minute) {
				t.Fatalf("no later try: %+v", p)
			}
		})
	}
}

// slowPlannerModel answers every call late: it reads the goals, one call after the
// other, and has not come to add a step when the round's time is over.
type slowPlannerModel struct {
	calls int
	wait  time.Duration
}

func (p *slowPlannerModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if len(req.Tools) == 0 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "Not finished: the time is over."}}}, "end_turn", llm.Usage{}, nil
	}
	select {
	case <-time.After(p.wait):
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	raw, _ := json.Marshal(map[string]any{"page": p.calls})
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-" + strconv.Itoa(p.calls), Name: "list_goals", Input: raw}}}, "tool_use", llm.Usage{}, nil
}

func (p *slowPlannerModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, context.Canceled) }
}

// A planning round has a time budget (agents.run_seconds, 20 minutes). When slow answers cut off four rounds in a
// row, the hunt does not wait for a person: the models are the cause, as in an outage.
func TestSlowPlanningRoundsAreTriedAgain(t *testing.T) {
	ctx := context.Background()
	e, task, id := endTestHunt(t)
	model := &slowPlannerModel{wait: 60 * time.Millisecond}
	p := agent.NewPlanner(model, "slow", t.TempDir(), nil, 100000, 50)
	p.SetNonStreaming(func() bool { return true })
	p.SetRunTimeout(200 * time.Millisecond)
	for round := 1; round <= db.MaxPlanningFailures+1; round++ {
		_, _, err := p.Plan(ctx, id, nil, task.Store, "Compare the records", nil, nil, nil)
		var empty *agent.PlanningNoProgressError
		if !errors.As(err, &empty) || !empty.TimedOut {
			t.Fatalf("round %d was to end by its time budget: %v", round, err)
		}
	}
	if got, err := task.Store.PlanningProgress(ctx); err != nil || got.State != "needs_attention" || got.NextCheck != nil {
		t.Fatalf("the original no longer gives up after %d rounds: %+v %v", db.MaxPlanningFailures+1, got, err)
	}
	e.huntStuck(ctx, task)
	got, err := task.Store.PlanningProgress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "retrying" || got.NextCheck == nil {
		t.Fatalf("after huntStuck the hunt is still parked: state %s, next check %v, reason %q", got.State, got.NextCheck, got.Reason)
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
	plan := func(task *Task, state, reason string) {
		t.Helper()
		if _, err := e.m.pg.Exec(`INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at) VALUES($1,$2,$3,'f',2,now()+interval '30 minutes')`, task.ExpID, state, reason); err != nil {
			t.Fatal(err)
		}
	}
	plan(planning, "retrying", "openai: status 503")
	plan(silent, "stalled", planStalled+"open_goals=1 ready=0 running=0; terminal=completed")
	state := func(task *Task) string {
		p, err := task.Store.PlanningProgress(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return p.State
	}

	rec := httptest.NewRecorder()
	s := &Server{m: e.m, engine: e, ctx: context.Background()}
	s.autoarModelsBack(rec, httptest.NewRequest("POST", "/api/autoar/models-back", nil))
	s.resumeWG.Wait()
	if rec.Code != 200 || e.modelHeld(held.ID) || state(planning) != "" {
		t.Fatalf("still waits: %s, held %v, planner %q", rec.Body, e.modelHeld(held.ID), state(planning))
	}
	if state(silent) != "stalled" || !e.modelHeld(paused.ID) {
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

// A hunt that starts while no model answers waits for one instead of failing. A person
// can pause it meanwhile, and it goes on when the models are back, also when they go
// away again as soon as the goals are written down.
func TestHuntStartedInAnOutageWaits(t *testing.T) {
	skipWithoutDSN(t)
	defer func(w []time.Duration) { huntOutageWaits = w }(huntOutageWaits)
	huntOutageWaits = []time.Duration{time.Hour}
	var up, wrote atomic.Bool
	var asked atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if !up.Load() || wrote.Swap(true) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"No AI model is available right now."}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"goal-1","type":"function","function":{"name":"set_goals","arguments":"{\"goals\":[{\"text\":\"Review the shop\"}]}"}}]},"finish_reason":"tool_calls"}]}`))
	}))
	defer gateway.Close()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	s.allowLoopbackModels, s.engine.unattended = true, true
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	once := db.RetryRule{Attempts: -1}
	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: "outage", Format: "openai", BaseURL: gateway.URL + "/v1", Model: "m", APIKey: "test-key",
		Retry: db.RetryOverride{Connect: once, Empty: once, Stream: once}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(pid) })
	task, err := m.CreateTaskWithOptions("outage", "Review the shop", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	waits := func() bool { return s.engine.modelHeld(task.ID) }

	if _, err := s.admitTask(task, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the hunt to wait", waits)
	if note, st := lastNote(t, s.engine, task), m.TaskStatus(task.ID); st != "running" ||
		note != "No model answers. The hunt waits and tries again in 60 min. Last error: No AI model is available right now." {
		t.Fatalf("status %q, note %q", st, note)
	}
	before := asked.Load()
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	quiet, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if err := s.waitTaskQuiescent(quiet, task.ID); err != nil {
		t.Fatalf("a paused hunt still waits: %v", err)
	}
	if st := m.TaskStatus(task.ID); st != "running" || !task.lifecycleSnapshot().Paused || asked.Load() != before {
		t.Fatalf("paused by a person: status %q, %+v, asked %d and %d times", st, task.lifecycleSnapshot(), before, asked.Load())
	}
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "another try after the resume", func() bool { return asked.Load() > before && waits() })
	if s.engine.Started(task.ID) {
		t.Fatal("runs without goals")
	}

	up.Store(true)
	s.autoarModelsBack(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/autoar/models-back", nil))
	waitUntil(t, "the hunt to go on", func() bool { return s.engine.Started(task.ID) })
	if goals, err := task.Store.ListByKind(db.KindGoal, 10); err != nil || len(goals) != 1 || m.TaskStatus(task.ID) != "running" {
		t.Fatalf("status %q, goals %+v %v", m.TaskStatus(task.ID), goals, err)
	}
}

// Waiting helps only when no model answers.
func TestGoalsThatFailOtherwiseDoNotWait(t *testing.T) {
	e, task, _ := endTestHunt(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, cause := range []error{
		errors.New("hunt has empty goal"),
		fmt.Errorf("%w after retry", agent.ErrGoalDecompositionContract),
		fmt.Errorf("goal decomposition failed: %w", errors.New("openai: status 400: bad request")),
	} {
		if e.holdGoals(ctx, task, cause) || e.modelHeld(task.ID) {
			t.Errorf("waits after: %v", cause)
		}
	}
	// After a day without a model the hunt is paused like any other.
	e.modelFailed(task.ID, 0, time.Now().Add(-huntOutageMax))
	down := fmt.Errorf("goal decomposition failed: %w", errors.New("openai: status 503: down"))
	if e.holdGoals(e.execContextFor(ctx, task.ID), task, down) {
		t.Error("tries for ever")
	}
	if l := task.lifecycleSnapshot(); !l.Paused || !strings.HasPrefix(l.PauseReason, "Paused: no model has answered for 24 hours. Last error: ") {
		t.Errorf("not paused: %+v", l)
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
	// A step that a person paused: the hunt asks when it no longer checks by itself, and only
	// once when the step has a question of its own.
	if _, err := e.m.pg.Exec(`UPDATE exploration_nodes SET state='paused' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	wait("The step about the orders is paused.")
	if q := asked(0); len(q) != 0 {
		t.Fatalf("the hunt still checks again by itself: %+v", q)
	}
	if _, err := e.m.pg.Exec(`UPDATE planner_progress SET next_check_at=NULL WHERE exploration_id=$1`, task.ExpID); err != nil {
		t.Fatal(err)
	}
	if q := asked(0); len(q) != 1 || q[0].Question != "The step about the orders is paused." || q[0].IntentID != 0 {
		t.Fatalf("the hunt waits for good and does not say so: %+v", q)
	}
	ask := userActivityWithAttachments("worker", operatorQuestionLead+"Which account?", nil)
	ask.NodeID = &intent
	e.emitActivity(task, ask)
	if q := asked(0); len(q) != 1 || q[0].IntentID != intent {
		t.Fatalf("questions %+v, want only that of the step", q)
	}
	if err := e.m.SetTaskStatus(task.ID, "timeout"); err != nil {
		t.Fatal(err)
	}
	if q, page := asked(0), asked(id); len(q)+len(page) != 0 {
		t.Fatalf("a hunt that has ended waits for an answer: %+v, on its page %+v", q, page)
	}
}

// AutoAR writes what it knows about the program into the description of a hunt, so the
// report carries the hunt's name.
func TestReportIsNamedAfterTheHunt(t *testing.T) {
	e, task, _ := endTestHunt(t)
	s := newAdmissionTestServer(e.m, nil)
	heading := func() string {
		w := httptest.NewRecorder()
		s.getReport(w, httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil))
		first, _, _ := strings.Cut(w.Body.String(), "\n")
		return first
	}
	if got := heading(); got != "# Penetration Test Report — resume after a restart" {
		t.Fatalf("without a name: %q", got)
	}
	task.Name = "Tickets and settings"
	if got := heading(); got != "# Penetration Test Report — Tickets and settings" {
		t.Fatalf("with a name: %q", got)
	}
}
