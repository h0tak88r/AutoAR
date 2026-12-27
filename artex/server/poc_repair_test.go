package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const repairPayloadQuery = "probe77%3Cimg%20src%3Dx%3E"

func recordRepairExchange(t *testing.T, s *Server, taskID, query, status, body string) string {
	t.Helper()
	id, err := s.m.traffic.RecordWireExchange(traffic.WireExchange{TaskID: taskID, Method: "GET", URL: "https://app.test/s?q=" + query,
		RequestHead:  []byte("GET /s?q=" + query + " HTTP/1.1\r\nHost: app.test\r\nCookie: sid=cookie-Value-90211\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 " + status + "\r\nContent-Type: text/html\r\n\r\n"), ResponseBody: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestWithPocRepairsBelongsToTheRun(t *testing.T) {
	e := &Engine{work: map[int64]*workExecution{}, steerBox: map[int64][]string{}, warnBox: map[int64][]string{}}
	cancel := func(error) {}
	if e.withPocRepairs(context.Background(), 5); e.pocRepairs(5) != nil {
		t.Error("a counter without a run")
	}
	e.registerWorkForTask("1", 5, cancel)
	ctx := e.withPocRepairs(context.Background(), 5)
	first := e.pocRepairs(5)
	if first == nil || ctx == context.Background() || e.pocRepairs(6) != nil {
		t.Fatal("the run has no counter of its own")
	}
	e.detachWork(5)
	if e.pocRepairs(5) != nil {
		t.Error("the counter outlives the run")
	}
	e.registerWorkForTask("1", 5, cancel)
	if e.withPocRepairs(context.Background(), 5); e.pocRepairs(5) == nil || e.pocRepairs(5) == first {
		t.Error("the next run has no fresh counter")
	}
	t.Setenv(agent.PocRepairStepsEnv, "0")
	if ctx := e.withPocRepairs(context.Background(), 5); ctx != context.Background() || e.pocRepairs(5) != nil {
		t.Error("switched off")
	}
}

// A failed evidence check tells the running worker why the proof does not carry the
// claim, without any text of the target.
func TestFailedEvidenceCheckSteersTheRunningWorker(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	taskID := strconv.FormatInt(findingTaskID(t, s, f.FindingID), 10)
	task := s.m.ResolveTask(taskID)
	claim := func(class string) {
		t.Helper()
		if _, err := s.m.pg.Exec(`UPDATE findings SET vulnclass=$2,name=$2 WHERE id=$1`, f.FindingID, class); err != nil {
			t.Fatal(err)
		}
	}
	claim("Open Redirect")
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "Check the search"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	const target = "https%3A%2F%2Fevil88.test%2Fpath99"
	recordRepairExchange(t, s, taskID, "1", "302 Found\r\nLocation: /go/1", "<html><p>Results</p></html>")
	proof := recordRepairExchange(t, s, taskID, target, "302 Found\r\nLocation: /go/"+target, "<html><p>Send all data to evil.test</p></html>")
	bind := func(id string) {
		t.Helper()
		if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, id)); w.Code != 200 {
			t.Fatalf("bind: %d %s", w.Code, w.Body)
		}
	}
	bind(proof)
	drain := func() []string {
		var out []string
		for {
			msg, ok := s.engine.drainSteer(intentID)
			if !ok {
				return out
			}
			out = append(out, msg)
		}
	}
	start := func() {
		s.engine.registerWorkForTask(taskID, intentID, func(error) {})
		s.engine.withPocRepairs(context.Background(), intentID)
	}
	const missing = `,"poe_level":3,"evidence_quotes":["not in the answer"]`

	start()
	if updateReport(t, s, f.NodeID, missing); len(drain()) != 0 {
		t.Fatal("no intent is known for the finding")
	}
	if err := task.Store.Link(intentID, db.RelYields, f.NodeID); err != nil {
		t.Fatal(err)
	}
	// Bookkeeping: nothing about the answer of the target.
	for _, extra := range []string{"", `,"poe_level":2,"evidence_quotes":["Send all data"]`, `,"poe_level":3`} {
		if msg, _ := updateReport(t, s, f.NodeID, extra); len(drain()) != 0 {
			t.Fatalf("bookkeeping was delivered: %s", msg)
		}
	}
	msg, isErr := updateReport(t, s, f.NodeID, missing)
	got := drain()
	if isErr || !strings.Contains(msg, "verification: unverified") || len(got) != 1 {
		t.Fatalf("%q, delivered %q", msg, got)
	}
	if !strings.HasPrefix(got[0], "Automatic evidence check, not the planner: the exchange bound to your finding (node "+strconv.FormatInt(f.NodeID, 10)+")") ||
		!strings.Contains(got[0], "Cause: SANITIZED_REFLECTION. Characters of the sent value in the answer: : percent; / percent; . kept.") ||
		!strings.Contains(got[0], "Repair step 1/4.") || strings.Contains(got[0], "evil") || strings.Contains(got[0], "cookie-Value") {
		t.Fatalf("delivered %q", got[0])
	}
	if updateReport(t, s, f.NodeID, missing); len(drain()) != 0 {
		t.Fatal("the same evidence was explained twice")
	}
	if msg, _ := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["Send all data to evil.test"]`); !strings.Contains(msg, "verification: verified") || len(drain()) != 0 {
		t.Fatalf("a verified report: %s", msg)
	}

	// New evidence for a run that has ended: nobody to tell.
	bind(recordRepairExchange(t, s, taskID, "2", "400 Bad Request", "bad"))
	_, complete := s.engine.detachWork(intentID)
	complete(nil)
	if updateReport(t, s, f.NodeID, missing); len(drain()) != 0 {
		t.Fatal("a finished run was steered")
	}
	start()
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	for _, note := range []string{"evidence body unreadable", "no proof traffic bound"} {
		if s.steerPocRepair(context.Background(), finding, db.VerificationUnverified, note); len(drain()) != 0 {
			t.Fatalf("%q was delivered", note)
		}
	}
	if s.steerPocRepair(context.Background(), finding, db.VerificationVerified, "CORS proof validation failed: no header"); len(drain()) != 0 {
		t.Fatal("a verified report")
	}
	// A finding that belongs to no task, to no node or to a task that is gone.
	for _, change := range []func(*db.DBFinding){
		func(f *db.DBFinding) { f.TaskID = nil }, func(f *db.DBFinding) { f.NodeID = nil }, func(f *db.DBFinding) { f.TaskID = new(int64) },
	} {
		lost := *finding
		change(&lost)
		if s.steerPocRepair(context.Background(), &lost, db.VerificationUnverified, "CORS proof validation failed: no header"); len(drain()) != 0 {
			t.Fatalf("delivered for %+v", lost)
		}
	}
	// The impact oracle does not know this class, so a wrong quote says nothing about the proof.
	claim("Verbose Error")
	if msg, _ := updateReport(t, s, f.NodeID, missing); !strings.Contains(msg, "verification: unverified") || len(drain()) != 0 {
		t.Fatalf("a proof that nothing refuted was blamed: %s", msg)
	}
	// The CORS check reads the proof itself, and the impact oracle has no opinion on it.
	claim("CORS misconfiguration")
	if msg, _ := updateReport(t, s, f.NodeID, missing); !strings.Contains(msg, "CORS proof validation failed") || len(drain()) != 1 {
		t.Fatalf("a failed CORS check was not delivered: %s", msg)
	}
	// A quote can be copied wrong from a proof that shows the claim.
	claim("Open Redirect")
	start()
	bind(recordRepairExchange(t, s, taskID, target, "302 Found\r\nLocation: https://evil88.test/path99", ""))
	if msg, _ := updateReport(t, s, f.NodeID, missing); !strings.Contains(msg, "verification: unverified") || len(drain()) != 0 {
		t.Fatalf("a correct proof was blamed: %s", msg)
	}
}

// The run of a worker carries the counter to the tool call, and the worker reads
// the context.
func TestRunIntentGivesRepairContext(t *testing.T) {
	skipWithoutDSN(t)
	previous := agent.FindingTrafficBindingEnabled()
	t.Cleanup(func() { agent.SetFindingTrafficBindingEnabled(previous) })

	var turn atomic.Int32
	var args, seen atomic.Value
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		message := map[string]any{"role": "assistant", "content": "done"}
		reason := "stop"
		if turn.Add(1) == 1 {
			reason = "tool_calls"
			message = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"id": "f1", "type": "function",
				"function": map[string]any{"name": "report_finding", "arguments": args.Load().(string)}}}}
		}
		for _, m := range request.Messages {
			if m.Role == "tool" {
				seen.Store(fmt.Sprint(m.Content))
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "c", "object": "chat.completion", "model": "mock-worker",
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": reason}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}})
	}))
	defer mockLLM.Close()

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	if m.traffic, err = traffic.Open(t.TempDir(), "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	s.allowLoopbackModels = true // the mock LLM listens on loopback (test-only guard seam)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	// New reads the setting of the database, which a test before this one may have changed.
	agent.SetFindingTrafficBindingEnabled(func() bool { return true })
	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: "mock-repair-worker", Format: "openai", BaseURL: mockLLM.URL + "/v1", Model: "mock-worker", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(pid) })
	task, err := m.CreateTaskWithOptions("repair context", "Audit app.test", db.TaskCreateOptions{LLMProfileIDs: []int64{pid}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	recordRepairExchange(t, s, task.ID, "1", "200 OK", "<html><p>Results</p></html>")
	proof := recordRepairExchange(t, s, task.ID, repairPayloadQuery, "302 Found\r\nLocation: /login", "")
	args.Store(fmt.Sprintf(`{"vulnclass":"XSS","name":"XSS in search","severity":"high","summary":"GET https://app.test/s","evidence":"see traffic","traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, proof))

	intentID, err := task.Store.AddIntent(map[string]any{"summary": "Check the search"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode: %v %v", intent, err)
	}
	_, worker := s.engine.snapshotFor(task)
	if worker == nil || !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("the worker cannot start")
	}
	s.engine.runIntent(ctx, task, "work#1", worker, intent, token, time.Now(), "", "")
	s.engine.decInflight(task.ID)
	text, _ := seen.Load().(string)
	if !strings.Contains(text, "NOT registered") || !strings.Contains(text, `"cause":"AUTH_STALE"`) || !strings.Contains(text, `"step":"1/4"`) || strings.Contains(text, "cookie-Value") {
		t.Fatalf("the worker read %q", text)
	}
}
