package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
)

// toldModel is a worker model that ends at once and keeps what a person told it. fail makes
// it break instead.
type toldModel struct {
	mu   sync.Mutex
	told []string
	fail bool
}

func (m *toldModel) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.mu.Lock()
	defer m.mu.Unlock()
	fail := m.fail
	if n := len(req.Messages); n > 0 && !fail {
		_, told, _ := strings.Cut(req.Messages[n-1].Text(), "[New intent entered via human conversation]")
		m.told = append(m.told, told)
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if fail {
			yield(llm.StreamEvent{}, errors.New("no model answers"))
			return
		}
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (m *toldModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, m.Stream, req)
}

func (m *toldModel) heard(words string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.told, func(s string) bool { return strings.Contains(s, words) })
}

type blockerTest struct {
	*targetScopeFixture
	task  *Task
	model *toldModel
}

func newBlockerTest(t *testing.T) *blockerTest {
	f := newTargetScopeFixture(t)
	b := &blockerTest{f, f.newTask(t), &toldModel{}}
	worker := agent.NewWorker(b.model, "test-model", f.m.dir, nil, 0, 3)
	f.e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return new(agent.Planner), worker })
	if err := f.m.SetTaskStatus(b.task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return b
}

// check adds an intent in a state. With a question it stopped to ask it.
func (b *blockerTest) check(t *testing.T, summary, state, question string) int64 {
	t.Helper()
	id, err := b.task.Store.AddIntent(map[string]any{"summary": summary}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if question != "" {
		ask := userActivityWithAttachments("worker", operatorQuestionLead+question+" (this intent is pausing; reply here to resume it with your answer)", nil)
		ask.NodeID = &id
		b.e.emitActivity(b.task, ask)
	}
	if err := b.task.Store.SetIntentState(id, state); err != nil {
		t.Fatal(err)
	}
	return id
}

// blocked adds a fact of an intent with the outcome blocked.
func (b *blockerTest) blocked(t *testing.T, intent int64, summary, needs string) int64 {
	t.Helper()
	id, err := b.task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs, "evidence": "HTTP 403"}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.task.Store.Link(intent, db.RelYields, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func (b *blockerTest) open(t *testing.T) map[string]blockerDTO {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.SetPathValue("id", b.task.ID)
	rec := httptest.NewRecorder()
	b.s.taskBlockers(rec, req)
	var out struct{ Items []blockerDTO }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
		t.Fatalf("blockers: %d %s", rec.Code, rec.Body)
	}
	items := map[string]blockerDTO{}
	for _, d := range out.Items {
		items[d.ID] = d
	}
	return items
}

func (b *blockerTest) answer(t *testing.T, id int64, body string) (code int, saved bool) {
	t.Helper()
	req := httptest.NewRequest("POST", "/", strings.NewReader(body))
	req.SetPathValue("id", b.task.ID)
	req.SetPathValue("node", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	b.s.answerBlocker(rec, req)
	var out struct{ Saved bool }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Saved
}

func (b *blockerTest) node(t *testing.T, id int64) *db.Node {
	t.Helper()
	n, err := b.task.Store.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v %v", id, n, err)
	}
	return n
}

func (b *blockerTest) hints(t *testing.T) (texts []string) {
	t.Helper()
	nodes, err := b.task.Store.ListByKind(db.KindHint, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		texts = append(texts, n.State+": "+payloadText(n.Payload))
	}
	return texts
}

func TestBlockersAreListedAndAnswered(t *testing.T) {
	b := newBlockerTest(t)
	asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
	b.blocked(t, asks, "the sign-in wants a code", "the code") // the same as the question
	failed := b.check(t, "Read the orders", "blocked", "")
	b.e.emitActivity(b.task, db.Activity{NodeID: &failed, Worker: "work#1", Kind: "result", IsError: true, Summary: "execution error: status 503"})
	done := b.check(t, "Compare two accounts", "done", "")
	second := b.blocked(t, done, "there is only one account", "a second test account")
	captcha := b.blocked(t, done, "a captcha stands before the form", "")
	b.check(t, "paused by a person", "paused", "")

	open := b.open(t)
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	want := map[string]blockerDTO{
		id(asks):    {ID: id(asks), Kind: "question", Text: "Which code came by mail?", IntentID: id(asks), Intent: "Sign in to the shop"},
		id(failed):  {ID: id(failed), Kind: "failed", Text: "execution error: status 503", IntentID: id(failed), Intent: "Read the orders"},
		id(second):  {ID: id(second), Kind: "fact", Text: "there is only one account", Needs: "a second test account", Account: true, IntentID: id(done), Intent: "Compare two accounts"},
		id(captcha): {ID: id(captcha), Kind: "fact", Text: "a captcha stands before the form", IntentID: id(done), Intent: "Compare two accounts"},
	}
	if len(open) != len(want) {
		t.Fatalf("open: %+v", open)
	}
	for key, w := range want {
		got := open[key]
		if got.Since == "" {
			t.Errorf("%s: since when is missing", key)
		}
		if got.Since = ""; !reflect.DeepEqual(got, w) {
			t.Errorf("got  %+v\nwant %+v", got, w)
		}
	}

	if code, _ := b.answer(t, second, `{"answer":"  "}`); code != 400 {
		t.Fatalf("an empty answer: %d", code)
	}
	if code, _ := b.answer(t, done, `{"answer":"x"}`); code != 409 {
		t.Fatalf("an intent that is done: %d", code)
	}
	if code, saved := b.answer(t, second, `{"answer":"Use b@example.com, it is on the tab Credentials."}`); code != 200 || saved {
		t.Fatalf("answer: %d, saved %v", code, saved)
	}
	if code, _ := b.answer(t, captcha, `{"not_needed":true}`); code != 200 {
		t.Fatalf("not needed: %d", code)
	}
	if code, _ := b.answer(t, failed, `{}`); code != 200 || b.node(t, failed).State != "open" {
		t.Fatalf("run it again: %d, %s", code, b.node(t, failed).State)
	}
	if open := b.open(t); len(open) != 1 || open[id(asks)].Kind != "question" {
		t.Fatalf("still open: %+v", open)
	}
	// The planner is told, by a person and without the words of the target.
	hints := strings.Join(b.hints(t), "\n")
	if !strings.Contains(hints, "active: The operator answers blocker #"+id(second)) || !strings.Contains(hints, "Use b@example.com") ||
		!strings.Contains(hints, "closed blocker #"+id(captcha)+" as not needed") || strings.Contains(hints, "captcha stands") {
		t.Fatalf("hints: %s", hints)
	}
	var told []string
	for _, ev := range b.task.drainTriggers() {
		if ev.Kind == "hint" && ev.HintOrigin == "human" {
			told = append(told, ev.Hints...)
		}
	}
	if len(told) != 2 {
		t.Fatalf("the planner was told %q", told)
	}

	// The worker that asked goes on with the answer.
	if code, saved := b.answer(t, asks, `{"answer":"The code is 482913."}`); code != 200 || saved {
		t.Fatalf("answer to a question: %d, saved %v", code, saved)
	}
	waitUntil(t, "the worker to be told", func() bool { return b.model.heard("The code is 482913.") })
	waitUntil(t, "the worker to end", func() bool { return b.node(t, asks).State == "done" })
	if open := b.open(t); len(open) != 0 {
		t.Fatalf("still open: %+v", open)
	}

	// Broadcast keeps them all; the filter adds to the one of a kind.
	list := func(kind string) (ids []string) {
		rec := httptest.NewRecorder()
		b.s.explorationNodes(rec, httptest.NewRequest("GET", "/?task="+b.task.ID+"&size=100&kind="+kind, nil))
		var out struct{ Items []TaskNodeDTO }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
			t.Fatalf("nodes: %d %s", rec.Code, rec.Body)
		}
		for _, n := range out.Items {
			ids = append(ids, n.Type)
		}
		slices.Sort(ids)
		return ids
	}
	if got := list("blocker"); !slices.Equal(got, []string{"fact", "fact", "fact", "hint", "hint", "hint", "intent", "intent"}) {
		t.Fatalf("history: %v", got)
	}
	if got := list("blocker,goal"); !slices.Contains(got, "goal") || !slices.Contains(got, "hint") {
		t.Fatalf("blockers and goals: %v", got)
	}
}

// Closing a question closes what its check recorded about the same block, and running a
// failed check again without words stays in the history and tells its worker nothing.
func TestClosedBlockerStaysClosed(t *testing.T) {
	b := newBlockerTest(t)
	asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
	b.blocked(t, asks, "the sign-in wants a code", "the code")
	if code, _ := b.answer(t, asks, `{"not_needed":true}`); code != 200 {
		t.Fatalf("not needed: %d", code)
	}
	if open := b.open(t); len(open) != 0 {
		t.Fatalf("still open: %+v", open)
	}
	failed := b.check(t, "Read the orders", "blocked", "")
	if code, _ := b.answer(t, failed, `{}`); code != 200 {
		t.Fatalf("run it again: %d", code)
	}
	if id, _, err := b.task.Store.SavedAnswer(failed); id != 0 || err != nil {
		t.Fatalf("an answer for the worker: %d %v", id, err)
	}
	if h := strings.Join(b.hints(t), "\n"); !strings.Contains(h, "set intent #"+strconv.FormatInt(failed, 10)+" to run again") {
		t.Fatalf("hints: %s", h)
	}
}

// An answer to a hunt that stands still does not start it. Its worker gets it with the
// next run, and once.
func TestAnswerWaitsForTheHunt(t *testing.T) {
	for _, status := range []string{"paused", "done"} {
		t.Run(status, func(t *testing.T) {
			b := newBlockerTest(t)
			asks := b.check(t, "Sign in to the shop", "paused", "Which code came by mail?")
			failed := b.check(t, "Read the orders", "blocked", "")
			closed := b.check(t, "Read the invoices", "paused", "May I send mail?")
			b.blocked(t, asks, "the sign-in wants a code", "the code")
			if status == "paused" {
				if err := b.m.ApplyTaskPause(b.task.ID); err != nil {
					t.Fatal(err)
				}
				b.e.Pause(b.task.ID, agent.AbortWorkPausedByUser)
			} else if err := b.m.SetTaskStatus(b.task.ID, status); err != nil {
				t.Fatal(err)
			}
			before := b.task.lifecycleSnapshot()
			for id, body := range map[int64]string{asks: `{"answer":"The code is 482913."}`, failed: `{"answer":"The model is back."}`, closed: `{"not_needed":true,"answer":"No mail."}`} {
				if code, saved := b.answer(t, id, body); code != 200 || !saved {
					t.Fatalf("answer: %d, saved %v", code, saved)
				}
			}
			if after := b.task.lifecycleSnapshot(); !reflect.DeepEqual(after, before) || b.e.Started(b.task.ID) {
				t.Fatalf("the hunt was started: %+v, before %+v", after, before)
			}
			if open := b.open(t); len(open) != 0 {
				t.Fatalf("still open: %+v", open)
			}
			if a, f, c := b.node(t, asks).State, b.node(t, failed).State, b.node(t, closed).State; a != "open" || f != "open" || c != "stopped" {
				t.Fatalf("states %s, %s, %s", a, f, c)
			}

			if err := b.m.SetTaskStatus(b.task.ID, "running"); err != nil {
				t.Fatal(err)
			}
			b.e.Resume(b.task)
			_, worker := b.e.snapshotFor(b.task)
			if status == "paused" { // no model answers at first: the answer is not lost
				b.e.unattended, b.model.fail = true, true
				b.e.runWorkerStep(context.Background(), b.task, "work#1", worker)
				b.model.fail = false
			}
			for range 2 {
				if !b.e.runWorkerStep(context.Background(), b.task, "work#1", worker) {
					t.Fatal("nothing to claim")
				}
			}
			if !b.model.heard("The code is 482913.") || !b.model.heard("The model is back.") || b.model.heard("No mail.") {
				t.Fatalf("the workers were told %q", b.model.told)
			}
			if n := strings.Count(strings.Join(b.hints(t), "\n"), "consumed: "); n != 2 {
				t.Fatalf("hints: %q", b.hints(t))
			}
			if id, _, err := b.task.Store.SavedAnswer(asks); id != 0 || err != nil {
				t.Fatalf("the answer is given again: %d %v", id, err)
			}
		})
	}
}

// The same need stands in the list once, also when two checks asked for it in other words,
// and one answer closes them all. What the target does not offer is no blocker.
func TestOneAnswerForTheSameNeed(t *testing.T) {
	b := newBlockerTest(t)
	first := b.check(t, "Compare two accounts", "done", "")
	second := b.check(t, "Share an order", "done", "")
	old := b.blocked(t, first, "there is only one account", "a second test account")
	b.blocked(t, first, "sign-up is closed on shop.example.com", "public registration opens")
	b.blocked(t, second, "cdn2.example.com: NXDOMAIN", "a DNS record for the host")
	head := b.blocked(t, second, "nobody to share the order with", "The operator provides a second account")
	var failed []int64
	for _, summary := range []string{"Read the orders", "Read the invoices"} {
		id := b.check(t, summary, "blocked", "")
		b.e.emitActivity(b.task, db.Activity{NodeID: &id, Worker: "work#1", Kind: "result", IsError: true, Summary: "llm_quota_exhausted"})
		failed = append(failed, id)
	}

	open := b.open(t)
	if len(open) != 2 || !slices.Equal(open[i64s(head)].Same, []string{i64s(old)}) || !slices.Equal(open[i64s(failed[1])].Same, []string{i64s(failed[0])}) {
		t.Fatalf("open: %+v", open)
	}
	// Someone answers the older one, which an earlier list showed.
	if code, _ := b.answer(t, old, `{"answer":"Use b@example.com."}`); code != 200 {
		t.Fatalf("answer: %d", code)
	}
	if h := b.hints(t); len(h) != 1 || !strings.Contains(h[0], "#"+i64s(old)+", #"+i64s(head)) {
		t.Fatalf("the planner is told once about both: %q", h)
	}
	if code, _ := b.answer(t, failed[1], `{}`); code != 200 {
		t.Fatalf("run them again: %d", code)
	}
	if a, c := b.node(t, failed[0]).State, b.node(t, failed[1]).State; a != "open" || c != "open" || len(b.open(t)) != 0 {
		t.Fatalf("the failed checks are %s and %s, still open: %+v", a, c, b.open(t))
	}
}

// A host that waits for a click stands among the blockers, with what facts say about it.
func TestHostAmongTheBlockers(t *testing.T) {
	h := newHostTest(t)
	hunt, ctx := h.hunt(), t.Context()
	if status, _ := h.call(hunt, "pay.example.org", "the shop loads its order list from there"); status != hostPending {
		t.Fatalf("asked: %s", status)
	}
	task, _ := h.m.Task(i64s(hunt))
	fact := func(summary, needs string) int64 {
		id, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": summary, "outcome": "blocked", "revisit_condition": needs}, 5, "confirmed", "work#1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	same := fact("the order list could not be read", "the operator opens pay.example.org for this hunt")
	open, err := task.Store.Blockers(ctx, operatorQuestionLead)
	if err != nil || len(open) != 1 {
		t.Fatalf("open: %+v %v", open, err)
	}
	if b := open[0]; b.Kind != db.BlockerHost || b.Host != "pay.example.org" || b.Text != "the shop loads its order list from there" || b.Listed || !slices.Equal(b.Same, []int64{same}) {
		t.Fatalf("the host: %+v", b)
	}
	h.decide(open[0].ID, "allowed")
	if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) != 0 {
		t.Fatalf("after the click: %+v %v", open, err)
	}
	// A call that waits for its host runs with the same click, so the entry shows it.
	target := intercept.TargetRequest{Host: "id.example.net", Port: 443, Kind: intercept.TargetDomain, Reason: "no_pin"}
	scope := task.targetScope(0)
	scope.WaitBound = 20 * time.Second
	input := []byte(`{"method":"DELETE","url":"https://id.example.net/orders/7","body":"{\"all\":true}"}`)
	ran := make(chan intercept.TargetResult, 1)
	go func() {
		ran <- h.m.interceptor.RequestTargets(ctx, scope, "raw_http", input, []intercept.TargetRequest{target}, &intercept.Decision{Action: "ask", Message: "It deletes an order."})
	}()
	for range 100 {
		if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	code, out := h.do(t, "GET", "/api/tasks/"+i64s(hunt)+"/blockers", "")
	items, _ := out["items"].([]any)
	if code != 200 || len(items) != 1 || len(open) != 1 {
		t.Fatalf("a call and its host: %d %v %v", code, out, err)
	}
	if b := items[0].(map[string]any); b["host"] != "id.example.net" || b["call"] != `raw_http DELETE https://id.example.net/orders/7 {"body":"{\"all\":true}"}` ||
		!strings.HasPrefix(fmt.Sprint(b["text"]), "It deletes an order.") || b["listed"] != nil {
		t.Errorf("the click would also run what the entry does not say: %v", b)
	}
	h.decide(open[0].ID, "allowed")
	if res := <-ran; res.Code != "" || !res.AskMerged {
		t.Errorf("the call after the click: %+v", res)
	}
	// Of a host that the program lists, the entry says so. Nobody waits for this call any more.
	target.Host, scope.WaitBound = "api-1.example.info", 0
	h.m.interceptor.RequestTargets(ctx, scope, "raw_http", []byte(`{"method":"GET","url":"https://api-1.example.info/"}`), []intercept.TargetRequest{target}, nil)
	_, out = h.do(t, "GET", "/api/tasks/"+i64s(hunt)+"/blockers", "")
	if items, _ = out["items"].([]any); len(items) != 1 {
		t.Fatalf("a listed host: %v", out)
	}
	b := items[0].(map[string]any)
	if b["listed"] != true || b["call"] != "raw_http GET https://api-1.example.info/" {
		t.Errorf("a listed host: %v", b)
	}
	id, _ := strconv.ParseInt(fmt.Sprint(b["id"]), 10, 64)
	h.decide(id, "denied")
	// What is said after the click is new.
	after := fact("pay.example.org answers 403 to every request", "access from the network of the operator")
	if open, err = task.Store.Blockers(ctx, operatorQuestionLead); err != nil || len(open) != 1 || open[0].ID != after {
		t.Fatalf("a fact after the click: %+v %v", open, err)
	}
}
