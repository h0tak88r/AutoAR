package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

type dreamerFixtureProvider struct {
	llm.Provider
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func TestDreamerWorkerStartupContext(t *testing.T) {
	for _, canceledAtStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("canceled_at_start=%t", canceledAtStart), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if canceledAtStart {
				cancel()
			}
			replacement, stopReplacement := context.WithCancel(context.Background())
			s := &Server{ctx: ctx}
			s.startDreamer()
			t.Cleanup(func() {
				stopReplacement()
				wait, done := context.WithTimeout(context.Background(), 3*time.Second)
				defer done()
				if err := s.Wait(wait); err != nil {
					t.Error("worker cleanup", err)
				}
			})
			// Other server fixtures replace their canceled service context. The
			// worker must still stop with the context it was started with.
			s.ctx = replacement
			cancel()
			wait, done := context.WithTimeout(context.Background(), 3*time.Second)
			defer done()
			if err := s.Wait(wait); err != nil {
				t.Fatal("Dreamer did not stop with its startup context", err)
			}
		})
	}
}

// A new task must become reviewable by itself, not only after a revival.
func TestDreamerReviewsFirstRun(t *testing.T) {
	s, _, profile := dreamerFixture(t)
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer upstream.Close()
	defer close(release)
	t.Setenv("OPENAI_BASE_URL", "")
	profile.BaseURL = upstream.URL + "/v1"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTask("first run", "review records", &profile.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() { s.m.pg.DeleteTask(id) })
	if err := s.m.pg.SetDreamerEnabled(t.Context(), id, true); err != nil {
		t.Fatal(err)
	}
	if queued, err := s.admitTask(task, "bootstrap"); err != nil || queued {
		t.Fatal(queued, err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	if claim, err := s.m.pg.ClaimDreamerPass(t.Context(), id); err != nil || claim == nil {
		t.Fatal("no review for a task on its first run", claim, err)
	}
}

func TestDreamerGuardedProviderRequest(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(4096) || body["stream"] == true || body["tools"] != nil {
			t.Errorf("unexpected request limits: %v", body)
		}
		if live := llmrec.LiveCalls(task.ID); len(live) != 1 || live[0].Worker != "dreamer" || live[0].Running != 1 {
			t.Errorf("the pass is not listed as at work: %+v", live)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv(LLMPrivateEndpointsEnv, "")
	profile.BaseURL, profile.Streaming, profile.MaxTokens = upstream.URL+"/v1", false, 99999
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	run := func() {
		claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
		if err != nil || claim == nil {
			t.Fatal(claim, err)
		}
		s.runDreamerPass(ctx, task, *claim, nil)
	}
	run()
	if calls.Load() != 0 {
		t.Fatal("blocked model received an HTTP request")
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	t.Setenv(LLMPrivateEndpointsEnv, upstream.Listener.Addr().String())
	run()
	if calls.Load() != 1 {
		t.Fatalf("expected exactly one allowed completion, got %d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("real provider did not persist display result", batches, err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID) })
	var in, out int
	if err := s.m.pg.QueryRow(`SELECT COALESCE(sum(input_tokens),0),COALESCE(sum(output_tokens),0) FROM llm_usage
		WHERE task_id=$1 AND worker='dreamer' AND status='ok'`, task.ID).Scan(&in, &out); err != nil || in != 11 || out != 13 {
		t.Errorf("the task's usage counts %d+%d tokens of the pass, want 11+13 (%v)", in, out, err)
	}
}

func (p dreamerFixtureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}

func dreamerFixture(t *testing.T) (*Server, *Task, *db.LLMProfile) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() { stopTestServer(t, s, cancel); m.Close() })
	p := &db.LLMProfile{Name: "Dreamer fixture", Format: "openai", BaseURL: "https://models.example/v1", Model: "fixture-model", APIKey: "fixture-key"}
	p.ID, err = m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.pg.DeleteProfile(p.ID) })
	task, err := m.CreateTask("memory fixture", "review records", &p.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return s, task, p
}

func TestDreamerBackgroundPublishesOnlyCurrentResults(t *testing.T) {
	for _, mode := range []string{"success", "provider failure", "disable and reenable", "cancel and resume", "model change", "completed", "engine pause"} {
		t.Run(mode, func(t *testing.T) {
			s, task, profile := dreamerFixture(t)
			id := mustTaskID(t, task.ID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
			if err != nil || claim == nil {
				t.Fatal(claim, err)
			}
			started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			provider := dreamerFixtureProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if len(req.Tools) != 0 || req.MaxTokens != 4096 {
					t.Error("unexpected tools or budget")
				}
				close(started)
				<-release
				usage := llm.Usage{InputTokens: 11, OutputTokens: 13}
				if mode == "provider failure" {
					return llm.Message{}, "", usage, errors.New("fixture failure")
				}
				body := fmt.Sprintf(`{"proposals":[{"kind":"candidate_fact","text":"The record notes three omissions.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}]}`, record)
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", usage, nil
			}}
			go func() {
				defer close(finished)
				s.runDreamerPass(s.engine.execContextFor(ctx, task.ID), task, *claim, provider)
			}()
			select {
			case <-started:
			case <-finished:
				t.Fatal("pass ended without calling fixture provider")
			case <-time.After(5 * time.Second):
				t.Fatal("provider did not start")
			}
			switch mode {
			case "disable and reenable":
				s.m.pg.SetDreamerEnabled(context.Background(), id, false)
				s.m.pg.SetDreamerEnabled(context.Background(), id, true)
			case "cancel and resume":
				cancel()
				s.m.pg.SetPaused(id, true)
				s.m.pg.SetPaused(id, false)
			case "model change":
				profile.Model = "changed-fixture"
				if _, err := s.m.pg.SaveProfile(profile); err != nil {
					t.Fatal(err)
				}
			case "completed":
				if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
					t.Fatal(err)
				}
			case "engine pause":
				s.engine.Pause(task.ID, context.Canceled)
			}
			close(release)
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("pass did not stop")
			}
			batches, _, err := s.m.pg.DreamerBatches(context.Background(), id, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "success" {
				want = 1
			}
			if len(batches) != want {
				t.Fatalf("%s published %d batches", mode, len(batches))
			}
			state, err := s.m.pg.DreamerSettings(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if (mode == "success" && state.Cursor != record) || (mode != "success" && state.Cursor != 0) {
				t.Fatalf("wrong checkpoint: %+v", state)
			}
			if state.InputTokens != 11 || state.OutputTokens != 13 {
				t.Fatalf("failed/canceled usage lost: %+v", state)
			}
		})
	}
}

func TestDreamerSourceProjection(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	if _, err := s.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "fixture.example", Username: "fixture", Password: "fixture-private-value", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	for range 25 {
		if _, err := task.Store.AppendActivity(db.Activity{Kind: "thinking", Summary: "HIDDEN_REASONING", Detail: "HIDDEN_REASONING"}); err != nil {
			t.Fatal(err)
		}
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: "3 records omitted; password=fixture-private-value", Summary: "record summary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "result", Worker: "dreamer", Detail: "SELF_OUTPUT"}); err != nil {
		t.Fatal(err)
	}
	fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": strings.Repeat("record ", 50), "confidence": "observed", "source": "target_response", "provenance": "unverified", "provenance_note": "No independent evidence"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snapshot)
	if strings.Contains(string(raw), "fixture-private-value") || strings.Contains(string(raw), "HIDDEN_REASONING") || strings.Contains(string(raw), "SELF_OUTPUT") {
		t.Fatalf("unsafe projection: %s", raw)
	}
	if len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != record || len(processed) != 1 || processed[0] != record || !strings.Contains(snapshot.Sources[0].Text, "[redacted]") {
		t.Fatalf("source projection incomplete: %+v processed=%v", snapshot, processed)
	}
	found := false
	for _, source := range snapshot.Sources {
		if source.Kind == "fact" && source.ID == fact {
			found = strings.HasSuffix(source.Text, "\nconfidence=observed\nsource=target_response\nprovenance=unverified\nprovenance_note=No independent evidence")
		}
	}
	if !found {
		t.Fatal("truncated fact lost its confidence qualifier")
	}
}

func TestDreamerSettingsRoute(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	check := func(method, body string, status int, want string) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/tasks/"+task.ID+"/dreamer/settings", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s %s: got %d %s, want %d %q", method, body, w.Code, w.Body, status, want)
		}
	}
	check("GET", "", 200, `"enabled":false`)
	check("GET", "", 200, `"revision":"0"`)
	for _, body := range []string{
		`{}`, `{"enabled":true}`, `{"enabled":"true","revision":"0"}`, `{"enabled":true,"revision":"-1"}`,
		`{"enabled":true,"revision":"0","extra":1}`, `{"enabled":true,"revision":"0"} {}`,
	} {
		check("PUT", body, 400, "")
	}
	check("PUT", `{"enabled":true,"revision":"1"}`, 409, "")
	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)

	state, err := s.m.pg.DreamerSettings(t.Context(), mustTaskID(t, task.ID))
	if err != nil || !state.Enabled {
		t.Fatal("enable was not persisted", state, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.dreamer.mu.Lock()
	s.dreamer.taskID, s.dreamer.revision, s.dreamer.cancel = task.ID, state.Revision, cancel
	s.dreamer.mu.Unlock()

	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)
	if ctx.Err() != nil {
		t.Fatal("retry canceled the current pass")
	}
	check("PUT", `{"enabled":false,"revision":"1"}`, 200, `"enabled":false`)
	if ctx.Err() == nil {
		t.Fatal("disable did not cancel the current pass")
	}
	check("PUT", `{"enabled":true,"revision":"0"}`, 409, "")
	check("GET", "", 200, `"enabled":false`)
	check("PUT", `{"enabled":true,"revision":"2"}`, 200, `"enabled":true`)
}

func TestDreamerLateActivityCommitAndModelFence(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var late int64
	if err := tx.QueryRow(`INSERT INTO activity(exploration_id,kind,summary) VALUES($1,'tool_result','late record') RETURNING id`, task.ExpID).Scan(&late); err != nil {
		t.Fatal(err)
	}
	early, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "first committed record"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	_, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != early || late >= early {
		t.Fatal(processed, late, early, err)
	}
	claim.ActivityIDs = processed
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, early, "", nil, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late || len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != late || snapshot.Sources[0].Text != "late record" {
		t.Fatal("late commit was skipped", snapshot, processed, err)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	claim, err = s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	claim.ActivityIDs = processed
	claim.Model, claim.ModelRevision, err = s.m.pg.DreamerModel(ctx, id)
	if err != nil || claim.Model == nil {
		t.Fatal(err)
	}
	profile.Model = "replacement-model"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, late, "", nil, nil); err != nil || ok {
		t.Fatal("changed model published", ok, err)
	}
	_, processed, err = s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late {
		t.Fatal("rejected publication consumed source", processed, err)
	}
}

func TestDreamerBlockedReadsHonorDeadline(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	for _, table := range []string{"tasks", "llm_profiles", "task_credentials"} {
		t.Run(table, func(t *testing.T) {
			tx, err := s.m.pg.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec("LOCK TABLE " + table + " IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				if table == "task_credentials" {
					_, err := s.m.pg.TaskCredentialsContext(ctx, id)
					done <- err
				} else {
					_, _, err := s.m.pg.DreamerModel(ctx, id)
					done <- err
				}
			}()
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatal("blocked read ignored deadline", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("blocked read did not stop")
			}
		})
	}
}

func TestDreamerBackgroundWritesBackCandidates(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	factA, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "first recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	factB, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "second recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	body := fmt.Sprintf(`{"proposals":[
{"kind":"candidate_fact","text":"Recovered: three records omitted.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]},
{"kind":"relation","text":"The first fact supersedes the second.","relation":"supersedes","from_fact_id":%d,"to_fact_id":%d,"evidence":[{"kind":"fact","id":%d,"quote":"first recorded fact"},{"kind":"fact","id":%d,"quote":"second recorded fact"}]},
{"kind":"advice","text":"No record covers the omitted details.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}
]}`, record, factA, factB, factA, factB, record)
	provider := dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{InputTokens: 11, OutputTokens: 13}, nil
	}}
	s.runDreamerPass(ctx, task, *claim, provider)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("candidate batch", batches, err)
	}
	// candidate_fact and relation are recorded as facts; advice opens an intent.
	var factCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'`, task.ExpID).Scan(&factCount); err != nil || factCount != 2 {
		t.Fatalf("fact writebacks: %d %v", factCount, err)
	}
	var relation, from, to, evidence, confidence, source, provenance string
	err = s.m.pg.QueryRow(`SELECT payload->>'relation',payload->>'from_fact_id',payload->>'to_fact_id',payload->>'evidence',payload->>'confidence',payload->>'source',payload->>'provenance'
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer' AND payload->>'relation' IS NOT NULL`, task.ExpID).Scan(&relation, &from, &to, &evidence, &confidence, &source, &provenance)
	if err != nil || relation != "supersedes" || from != fmt.Sprint(factA) || to != fmt.Sprint(factB) ||
		!strings.Contains(evidence, "first recorded fact") || confidence != "inferred" || source != "inference" || provenance != "unverified" {
		t.Fatalf("relation fact: %q %q %q %q %q %q %q %v", relation, from, to, evidence, confidence, source, provenance, err)
	}
	var intent int64
	var state, summary string
	err = s.m.pg.QueryRow(`SELECT id,state,payload->>'summary' FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExpID).Scan(&intent, &state, &summary)
	if err != nil || state != "open" || summary != "No record covers the omitted details." {
		t.Fatalf("advice intent: %d %q %q %v", intent, state, summary, err)
	}
	origin, err := s.m.pg.Exploration(task.ExpID).OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal(origin, err)
	}
	var src int64
	if err := s.m.pg.QueryRow(`SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND rel='derived_from' AND dst_id=$2`, task.ExpID, intent).Scan(&src); err != nil || src != origin {
		t.Fatalf("intent lineage: %d %d %v", src, origin, err)
	}
}

// In a hunt AutoAR runs, the pass proposes attack ideas. They go to the planner
// as hints: as intents they reached the workers before the planner's own work.
func TestBrainstormIdeasGoToThePlanner(t *testing.T) {
	agent.SetHuntingRules(true)
	t.Cleanup(func() { agent.SetHuntingRules(false) })
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	var system, input, body string
	calls := 0
	provider := dreamerFixtureProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		system, input = strings.Join(req.System, ""), req.Messages[0].Text()
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{InputTokens: 11, OutputTokens: 13}, nil
	}}
	pass := func() {
		t.Helper()
		if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "work#1", Summary: "HTTP/1.1 200 OK"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, id); err != nil {
			t.Fatal(err)
		}
		claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
		if err != nil || claim == nil {
			t.Fatal(claim, err)
		}
		s.runDreamerPass(ctx, task, *claim, provider)
	}
	// Nothing to think about yet: no worker has recorded anything.
	pass()
	if calls != 0 {
		t.Fatal("a pass without a new record called the model")
	}
	for _, c := range [][2]string{{"allow", "Test only these assets: " + strings.Repeat("shop.example.test; ", 600)}, {"deny", "Already reported: IDOR in GET /users/{id}"}} {
		if _, err := task.Store.AddConstraint(c[0], c[1], "user"); err != nil {
			t.Fatal(err)
		}
	}
	fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "GET /orders/{id} checks the owner", "detail": "GET /orders/{id}/invoice is in app.js"}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	idea := func(text, quote string) string {
		return fmt.Sprintf(`{"kind":"advice","text":%q,"evidence":[{"kind":"fact","id":%d,"quote":%q}]}`, text, fact, quote)
	}
	body = "```json\n{\"proposals\":[" + idea("Request the invoice of B's order as A.", "/invoice is in app.js") + "," + idea("Made up.", "never recorded") + "]}\n```"
	pass()
	if calls != 1 || !strings.Contains(system, "attack ideas") || !strings.Contains(input, "/invoice is in app.js") ||
		!strings.Contains(input, "Already reported: IDOR in GET /users/{id}") {
		t.Fatalf("calls %d, system %.80q, input %s", calls, system, input)
	}
	hints := func(state string) (texts []string) {
		t.Helper()
		rows, err := s.m.pg.Query(`SELECT payload->>'text' FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND origin='dreamer' AND state=$2 ORDER BY id`, task.ExpID, state)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var x string
			_ = rows.Scan(&x)
			texts = append(texts, x)
		}
		return texts
	}
	if got := hints("active"); len(got) != 1 || got[0] != "Request the invoice of B's order as A." {
		t.Fatalf("hints = %q", got)
	}
	var others int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND origin='dreamer' AND kind<>'hint'`, task.ExpID).Scan(&others); err != nil || others != 0 {
		t.Fatal("the pass wrote intents or facts", others, err)
	}
	// No new record since: no call. With one, the earlier idea is known and retired.
	pass()
	if calls != 1 {
		t.Fatal("a pass without a new record called the model")
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "the invoice checks the owner too"}, 0, "confirmed", "work#2", nil); err != nil {
		t.Fatal(err)
	}
	body = `{"proposals":[` + idea("Try the export of the same order.", "checks the owner") + `]}`
	pass()
	if calls != 2 || !strings.Contains(input, "idea already given") {
		t.Fatalf("calls %d, input %s", calls, input)
	}
	if now, old := hints("active"), hints("consumed"); len(now) != 1 || len(old) != 1 || !strings.Contains(now[0], "export") {
		t.Fatalf("active %q, consumed %q", now, old)
	}
}

func TestAutoARTrimsUnusedToolsOnce(t *testing.T) {
	s, _, _ := dreamerFixture(t)
	bound := func(tool, key string) (yes bool) {
		t.Helper()
		if err := s.m.pg.QueryRow(`SELECT agents ? $1 FROM tools WHERE key=$2`, key, tool).Scan(&yes); err != nil {
			t.Fatal(tool, err)
		}
		return yes
	}
	set := func(q string, a ...any) {
		t.Helper()
		if _, err := s.m.pg.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	const flag = "autoar_unused_tools_v1"
	set(`DELETE FROM settings WHERE key=$1`, flag)
	set(`INSERT INTO tools(key,agents) VALUES('ghidra_status','["worker"]'),('list_facts','["planner","worker"]') ON CONFLICT(key) DO UPDATE SET agents=excluded.agents`)
	set(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','pentest')`)
	mode := testAutoARMode("")
	mode.trimTools(s)
	if bound("ghidra_status", "worker") || !bound("list_facts", "worker") {
		t.Fatal("wrong tools unbound")
	}
	var shells int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM agents WHERE interactive_shell AND key IN ('planner','worker')`).Scan(&shells); err != nil || shells != 0 {
		t.Fatal("the interactive shell is still on", shells, err)
	}
	// What an admin binds afterwards stays.
	set(`UPDATE tools SET agents='["worker"]' WHERE key='ghidra_status'`)
	mode.trimTools(s)
	if !bound("ghidra_status", "worker") {
		t.Fatal("an admin's choice was undone")
	}
	set(`DELETE FROM settings WHERE key=$1`, flag)
	set(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker')`)
}

// The browser is switched on once, and an admin who switches it off or hides it
// keeps that.
func TestAutoARSwitchesTheBrowserOnOnce(t *testing.T) {
	s, _, _ := dreamerFixture(t)
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := s.m.pg.Exec(q, a...); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (on bool, seen int) {
		t.Helper()
		if err := s.m.pg.QueryRow(`SELECT enabled FROM mcp_servers WHERE name='browser'`).Scan(&on); err != nil {
			t.Fatal(err)
		}
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id WHERE v.skill_name='browser' AND v.enabled AND a.key IN ('worker','pentest','retester')`).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		return
	}
	reset := func() {
		exec(`DELETE FROM settings WHERE key='autoar_browser_v1'`)
		exec(`DELETE FROM agent_skill_visibility WHERE skill_name='browser'`)
		exec(`UPDATE mcp_servers SET enabled=false WHERE name='browser'`)
	}
	exec(`INSERT INTO agents(key,name,role) VALUES('retester','retester','assistant') ON CONFLICT (key) DO NOTHING`)
	reset()
	defer reset()
	mode := testAutoARMode("")
	mode.enableBrowser(s)
	if on, seen := state(); !on || seen != 3 {
		t.Fatalf("on=%v, %d agents see the skill", on, seen)
	}
	exec(`UPDATE mcp_servers SET enabled=false WHERE name='browser'`)
	exec(`UPDATE agent_skill_visibility SET enabled=false WHERE skill_name='browser'`)
	mode.enableBrowser(s)
	if on, seen := state(); on || seen != 0 {
		t.Fatalf("an admin's choice was undone: on=%v, %d agents see the skill", on, seen)
	}
}
