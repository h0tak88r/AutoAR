package server

import (
	"context"
	"encoding/json"
	"iter"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestOnlyPerson(t *testing.T) {
	const person, mail, nobody = "person", "its own mail", "nobody"
	for _, c := range []struct {
		question string
		grant    bool
		want     string
	}{
		{"Please solve the captcha in the attached screenshot, the form of shop.example.com refuses without it.", true, person},
		{"The sign-up page shows a Turnstile box that asks for a click.", false, person},
		{"A page says: verify you are human. Take over the browser.", false, person},
		{"Enter the SMS code that shop.example.com sent to the phone.", true, person},
		{"The form wants a phone number that gets a call.", false, person},
		{"I need the 6-digit code of the authenticator app for tester@example.com.", true, person},
		{"The account asks for the second factor, please enter it.", false, person},
		{"Please sign in to id.example.com in the browser, only your company account works.", false, person},
		{"Take over the browser, log in and hand it back.", true, person},
		{"Enter the code sent to tester@example.com by e-mail.", false, person},
		{"The code went by e-mail to tester@example.com, which I cannot read.", true, person},
		{"Which code came by mail to tester+a2b3c4@example.com?", true, mail},
		{"I wait for the confirmation link in the mailbox.", true, mail},
		{"Please open the confirmation link in the mailbox.", true, mail},
		{"Please open the confirmation link from the mailbox yourself: click.example.net is out of scope and the host stays closed.", true, person},
		// Decisions, commands and leave to do something stay undelivered.
		{"Should I test the OTP for a missing rate limit with 100 requests?", false, nobody},
		{"May I register a second account?", true, nobody},
		{"Do you want me to report the login page?", false, nobody},
		{"Run: curl -sI https://shop.example.com and paste the status line", false, nobody},
		{"The repeated sign-in test fails with 500, what now?", false, nobody},
	} {
		got := nobody
		if yes, m := onlyPerson(c.question, c.grant); yes {
			got = person
		} else if m {
			got = mail
		}
		if got != c.want {
			t.Errorf("%q (sign-ups %v): for %s, want %s", c.question, c.grant, got, c.want)
		}
	}
}

// askingModel asks a person in its first turn, then works like toldModel.
type askingModel struct {
	*toldModel
	ask   func()
	asked atomic.Bool
}

func (m *askingModel) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if m.asked.Swap(true) {
		return m.toldModel.Stream(ctx, req)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		go m.ask()
		<-ctx.Done() // the question ends this run
		yield(llm.StreamEvent{}, ctx.Err())
	}
}

func (m *askingModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, m.Stream, req)
}

// turboAsker is a hunt in Turbo mode whose check asks question when it runs.
func turboAsker(t *testing.T, question string) (b *blockerTest, id int64, worker *agent.Worker, reply func() string) {
	t.Helper()
	b = newBlockerTest(t)
	b.task.turbo.Store(true)
	id = b.check(t, "Register an account on the shop", "open", "")
	answers := make(chan string, 8)
	ask := func() {
		in, _ := json.Marshal(map[string]string{"question": question})
		task, _ := strconv.ParseInt(b.task.ID, 10, 64)
		res, err := b.s.toolAskOperator().Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task, IntentID: id}), in, &actool.ToolContext{})
		if err != nil {
			t.Error(err)
		}
		answers <- res.Flatten()
	}
	model := &askingModel{toldModel: b.model, ask: ask}
	worker = agent.NewWorker(model, "test-model", b.m.dir, nil, 0, 3)
	b.e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return new(agent.Planner), worker })
	return b, id, worker, func() string { return <-answers }
}

func (b *blockerTest) age(t *testing.T, id int64) {
	t.Helper()
	if _, err := b.m.pg.Exec(`UPDATE exploration_nodes SET payload=payload || jsonb_build_object('asked_at', now()-interval '31 minutes') WHERE id=$1 AND payload->>'asked_at' IS NOT NULL`, id); err != nil {
		t.Fatal(err)
	}
}

// A CAPTCHA that is shown is put to a person in Turbo mode too. The check pauses without a
// worker or a claim, the others go on, and after a while it goes on by itself.
func TestTurboAsksWhatOnlyAPersonCanSettle(t *testing.T) {
	b, id, worker, reply := turboAsker(t, "Please solve the CAPTCHA on shop.example.com/signup.")
	ctx := t.Context()
	if !b.e.runWorkerStep(ctx, b.task, "work#1", worker) {
		t.Fatal("nothing to claim")
	}
	if said := reply(); !strings.Contains(said, "Question delivered") {
		t.Fatalf("the agent is told: %s", said)
	}
	key := strconv.FormatInt(id, 10)
	if q := b.open(t)[key]; q.Kind != db.BlockerQuestion || q.Text != "Please solve the CAPTCHA on shop.example.com/signup." || q.Until == "" || b.node(t, id).State != "paused" {
		t.Fatalf("the question: %+v, the check is %s", q, b.node(t, id).State)
	}

	other := b.check(t, "Read the headers", "open", "")
	if !b.e.runWorkerStep(ctx, b.task, "work#1", worker) || b.node(t, other).State == "open" {
		t.Errorf("another check does not run while the question waits: %s", b.node(t, other).State)
	}
	b.e.endUnanswered(ctx, b.task)
	if s := b.node(t, id).State; s != "paused" {
		t.Fatalf("the question ended at once: %s", s)
	}
	b.age(t, id)
	b.e.endUnanswered(ctx, b.task)
	if s := b.node(t, id).State; s != "open" || len(b.open(t)) != 0 {
		t.Fatalf("nobody answered, and the check is %s, open %v", s, b.open(t))
	}
	if !b.e.runWorkerStep(ctx, b.task, "work#1", worker) || !b.model.heard("nobody answered your question") {
		t.Fatalf("the check was told %q", b.model.told)
	}
	if s := b.node(t, id).State; s != "done" {
		t.Errorf("the check ended as %s", s)
	}
	// It is told once, and does not ask a second time.
	run := agent.RunInfo{TaskID: 1, IntentID: id}
	if wentUnanswered(b.node(t, id)) || b.s.turboAsk(b.task, run, "Please solve the CAPTCHA.") != askOperatorTurboReply {
		t.Errorf("after no answer: %s", b.node(t, id).Payload)
	}
	if h := b.hints(t); len(h) != 0 {
		t.Errorf("the planner reads as a word of the operator: %q", h)
	}
}

// Who solves the CAPTCHA at the last minute has a moment to write the answer after giving
// the browser back.
func TestQuestionWaitsForWhoWasInTheBrowser(t *testing.T) {
	b, id, worker, reply := turboAsker(t, "Please solve the CAPTCHA on shop.example.com/signup.")
	b.e.runWorkerStep(t.Context(), b.task, "work#1", worker)
	reply()
	b.e.endUnanswered(t.Context(), b.task)
	browser, _ := openBrowserOf(t, agent.RunInfo{TaskID: mustTaskID(t, b.task.ID), IntentID: id})
	state := func() string {
		t.Helper()
		b.age(t, id)
		b.e.endUnanswered(t.Context(), b.task)
		return b.node(t, id).State
	}
	for _, takes := range []bool{true, false} {
		if err := browser.view.SetOperator("mona", takes); err != nil {
			t.Fatal(err)
		}
		if s := state(); s != "paused" {
			t.Fatalf("mona has the browser: %v, and the check is %s", takes, s)
		}
	}
	browser.view.mu.Lock()
	browser.view.lastHeld = time.Now().Add(-personAfter)
	browser.view.mu.Unlock()
	if s := state(); s != "open" {
		t.Errorf("she wrote nothing, and the check is %s", s)
	}
}

// The time of a question runs only while the hunt does, in Turbo mode. When it goes on, the
// person has the whole time again.
func TestQuestionWaitsWithTheHunt(t *testing.T) {
	b, id, worker, reply := turboAsker(t, "Please solve the CAPTCHA on shop.example.com/signup.")
	b.e.runWorkerStep(t.Context(), b.task, "work#1", worker)
	reply()
	key := strconv.FormatInt(id, 10)
	for what, still := range map[string]func(bool){
		"the hunt is paused": func(on bool) { b.e.paused.Store(b.task.ID, on) },
		"Turbo is off":       func(on bool) { b.task.turbo.Store(!on) },
	} {
		b.e.endUnanswered(t.Context(), b.task)
		still(true)
		b.age(t, id)
		b.e.endUnanswered(t.Context(), b.task)
		if q, s := b.open(t)[key], b.node(t, id).State; s != "paused" || q.Kind != db.BlockerQuestion || q.Until != "" {
			t.Errorf("%s: the check is %s, the question %+v", what, s, q)
		}
		still(false)
		b.e.endUnanswered(t.Context(), b.task)
		if q, s := b.open(t)[key], b.node(t, id).State; s != "paused" || q.Until == "" {
			t.Fatalf("%s no longer: the check is %s, the question %+v", what, s, q)
		}
	}
	b.age(t, id)
	b.e.endUnanswered(t.Context(), b.task)
	if s := b.node(t, id).State; s != "open" {
		t.Errorf("nobody answered while the hunt ran, and the check is %s", s)
	}
}

// A person who runs the check again is there, so it may ask again.
func TestRerunCheckAsksAgain(t *testing.T) {
	b, id, _, _ := turboAsker(t, "")
	ask := func() bool {
		return b.s.turboAsk(b.task, agent.RunInfo{TaskID: mustTaskID(t, b.task.ID), IntentID: id}, "Please solve the CAPTCHA on shop.example.com/signup.") == ""
	}
	if !ask() {
		t.Fatal("the first question is not delivered")
	}
	for what, rerun := range map[string]func() error{
		"among the blockers": func() error {
			return b.task.Store.AnswerBlocker(t.Context(), "", id, "blocked", "open", "Try again.", "rerun")
		},
		"on its own": func() error { _, err := b.task.Store.ReopenIntent(id); return err },
		"with all":   func() error { _, err := b.task.Store.ReopenBlockedIntents(); return err },
	} {
		if err := b.task.Store.SetIntentState(id, "paused"); err != nil {
			t.Fatal(err)
		}
		if ended, err := b.task.Store.EndUnanswered(t.Context(), id); err != nil || !ended {
			t.Fatalf("the question does not end: %v", err)
		}
		if ask() {
			t.Fatal("it asks again by itself")
		}
		if err := b.task.Store.SetIntentBlockedReason(id, "network"); err != nil {
			t.Fatal(err)
		}
		if err := rerun(); err != nil {
			t.Fatal(err)
		}
		if b.node(t, id).State != "open" || !ask() {
			t.Errorf("run again %s, and it cannot ask: %s", what, b.node(t, id).Payload)
		}
	}
}

// An answer in time goes the way of every answer, and a later pause by a person has no end.
func TestAnswerToATurboHunt(t *testing.T) {
	b, id, worker, reply := turboAsker(t, "Enter the SMS code of shop.example.com.")
	b.e.runWorkerStep(t.Context(), b.task, "work#1", worker)
	reply()
	if code, saved := b.answer(t, id, `{"answer":"It is 482913."}`); code != 200 || saved {
		t.Fatalf("answer: %d, saved %v", code, saved)
	}
	waitUntil(t, "the worker to be told", func() bool { return b.model.heard("It is 482913.") })
	waitUntil(t, "the worker to end", func() bool { return b.node(t, id).State == "done" })
	if err := b.task.Store.SetIntentState(id, "paused"); err != nil {
		t.Fatal(err)
	}
	b.e.endUnanswered(t.Context(), b.task)
	b.age(t, id)
	b.e.endUnanswered(t.Context(), b.task)
	if s := b.node(t, id).State; s != "paused" {
		t.Errorf("a check that a person paused went on by itself: %s", s)
	}
}

// A hunt whose goals are met ends although nobody answered.
func TestQuestionDoesNotKeepATurboHuntFromEnding(t *testing.T) {
	b, id, worker, reply := turboAsker(t, "Please solve the CAPTCHA on shop.example.com/signup.")
	b.e.runWorkerStep(t.Context(), b.task, "work#1", worker)
	reply()
	if _, err := b.m.pg.Exec(`UPDATE exploration_nodes SET state='met' WHERE exploration_id=$1 AND kind='goal'`, b.task.ExpID); err != nil {
		t.Fatal(err)
	}
	if ended, err := b.m.CompleteTaskIfGoalsSettled(b.task.ID); err != nil || !ended {
		t.Fatalf("the hunt does not end: %v %v", ended, err)
	}
	b.age(t, id)
	b.e.endUnanswered(t.Context(), b.task)
	if s := b.node(t, id).State; s != "paused" {
		t.Errorf("an ended hunt runs its check again: %s", s)
	}
}

// ARTEX's description of ask_operator stays, with ours below it, in a hunt in Turbo mode.
func TestPersonNoteStandsBelowTheOriginal(t *testing.T) {
	g := newGateServer(t)
	for _, turbo := range []bool{true, false} {
		task := g.newTask(t, db.TaskCreateOptions{Turbo: turbo})
		id := mustTaskID(t, task.ID)
		original := g.s.toolAskOperator().Description()
		tools := withPersonNote(g.m.pg, agent.RunInfo{TaskID: id, IntentID: 7}, []actool.CoreTool{g.s.toolAskOperator()})
		want := original
		if turbo {
			want += personAskNote
		}
		if got := tools[0].Description(); got != want {
			t.Errorf("turbo %v: %s", turbo, got)
		}
	}
}
