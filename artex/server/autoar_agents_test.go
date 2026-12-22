package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// blockingModel answers as model once release is closed.
type blockingModel struct {
	model            string
	entered, release chan struct{}
}

func (p blockingModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}

func (p blockingModel) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	body := llmrec.NoteModel(ctx, 200, io.NopCloser(strings.NewReader(`{"model":"`+p.model+`"}`)))
	if p.entered != nil {
		close(p.entered)
		<-p.release
	}
	_, _ = io.Copy(io.Discard, body)
	return llm.Message{}, "stop", llm.Usage{InputTokens: 1, OutputTokens: 1}, nil
}

func TestWorkingAgents(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, autoar: testAutoARMode("")}
	task, id := resumeTestTask(t, m)
	if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "alice", Password: "hunter2-secret"}); err != nil {
		t.Fatal(err)
	}
	insertNode(t, m, id, "intent", "done", "now()")
	intent := insertNode(t, m, id, "intent", "running", "")
	worker := fmt.Sprintf("exp%d-worker-i%d", task.Store.ID(), intent)
	call := func(p llm.Provider, session string) {
		r := llmrec.Wrap(p, m.pg, "configured", "", "", "", func() bool { return false })
		ctx := llmrec.WithTaskID(transcript.WithSessionID(context.Background(), session), task.ID)
		_, _, _, _ = r.Complete(ctx, llm.CompletionRequest{})
	}
	type reply struct{ Agents []workingAgent }
	get := func(role, path string, out any) int {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest("GET", path, nil), "alice", role, time.Now()))
		if out != nil && w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code
	}
	agents := func(role string) []workingAgent {
		t.Helper()
		var out reply
		if code := get(role, "/api/exploration/agents?task="+task.ID, &out); code != 200 {
			t.Fatalf("status %d", code)
		}
		return out.Agents
	}

	// The worker of the running intent, before it asked any model.
	if got := agents("member"); len(got) != 1 || got[0].Role != "worker" || got[0].Key != "intent:"+strconv.FormatInt(intent, 10) ||
		got[0].NodeID != strconv.FormatInt(intent, 10) || got[0].Title != "x" || got[0].Model != "" || got[0].Thinking {
		t.Fatalf("idle worker = %+v", got)
	}

	// Its model answered, it runs a tool, and the planner waits for its model.
	call(blockingModel{model: "answering-model"}, worker)
	if _, err := task.Store.AppendActivity(db.Activity{NodeID: &intent, Worker: "work#1", Kind: "tool_use", Tool: "Bash", Summary: "Bash curl -u alice:hunter2-secret"}); err != nil {
		t.Fatal(err)
	}
	plan := blockingModel{model: "plan-model", entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); call(plan, fmt.Sprintf("exp%d-planner", task.Store.ID())) }()
	<-plan.entered
	got := agents("admin")
	if len(got) != 2 || got[0].Role != "planner" || got[0].Key != "plan" || !got[0].Thinking || got[0].Model != "configured" || got[0].Answered {
		t.Fatalf("planner = %+v", got)
	}
	if w := got[1]; w.Model != "answering-model" || !w.Answered || w.Thinking || w.Tool != "Bash" || !strings.Contains(w.Doing, "hunter2-secret") {
		t.Fatalf("worker = %+v", w)
	}
	if w := agents("member")[1]; strings.Contains(w.Doing, "hunter2") || !strings.Contains(w.Doing, secretMask) {
		t.Fatalf("a member sees the password of a test account: %q", w.Doing)
	}
	close(plan.release)
	<-done
	if got := agents("admin"); len(got) != 2 || got[0].Model != "plan-model" || !got[0].Answered || got[0].Thinking {
		t.Fatalf("planner between two calls = %+v", got)
	}
	// Its round is over.
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "result", Summary: "planned"}); err != nil {
		t.Fatal(err)
	}
	if got := agents("admin"); len(got) != 1 || got[0].Role != "worker" {
		t.Fatalf("after the planner's round = %+v", got)
	}

	// The model of one session, kept in the database.
	var model struct{ Model string }
	if code := get("member", "/api/llm/answered?task="+task.ID+"&session=worker-i"+strconv.FormatInt(intent, 10), &model); code != 200 || model.Model != "answering-model" {
		t.Fatalf("answered model = %d %+v", code, model)
	}
	if code := get("member", "/api/llm/answered?session="+worker, &model); code != 200 || model.Model != "answering-model" {
		t.Fatalf("answered model by session = %d %+v", code, model)
	}
	model.Model = "unset"
	if code := get("member", "/api/llm/answered?session=conv-0", &model); code != 200 || model.Model != "" {
		t.Fatalf("unknown session = %d %+v", code, model)
	}
	if code := get("member", "/api/llm/answered", nil); code != 400 {
		t.Fatalf("no session = %d", code)
	}
	if code := get("member", "/api/exploration/agents?task=0", nil); code != 404 {
		t.Fatalf("unknown task = %d", code)
	}
}
