package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func newSandboxRetestServer(t *testing.T) (*Server, int64, *stubSandboxClient) {
	t.Helper()
	s, fid := newRetestServer(t)
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	s.sandboxMode, s.sandboxClient = sandbox.ModeRequired, stub
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})
	return s, fid, stub
}

func retestToolReply(name, input string) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
		Type: llm.BlockToolUse, ID: name, Name: name, Input: json.RawMessage(input),
	}}}, "tool_use", llm.Usage{}, nil
}

func launchSandboxRetest(t *testing.T, s *Server, fid int64) db.FindingRetest {
	t.Helper()
	w := retestRequest(s.startFindingRetest, "POST", fid, "{}")
	if w.Code != 202 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var body struct {
		Retest db.FindingRetest `json:"retest"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Retest
}

func TestRetestSandboxSharesWorkspaceAndApprovedScope(t *testing.T) {
	s, fid, stub := newSandboxRetestServer(t)
	task, err := s.m.pg.CreateTaskWithOptions("retest source", "", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	if _, err := s.m.pg.Exec("UPDATE findings SET task_id=$1 WHERE id=$2", task.ID, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec("UPDATE tasks SET target_gate=true WHERE id=$1", task.ID); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []struct{ kind, value string }{{"root_domain", "approved.example"}, {"cidr", "203.0.113.0/24"}} {
		if _, err := s.m.pg.Assets().AddOperatorScope(task.ID, scope.kind, scope.value, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.pg.Assets().AddAgentScope(task.ID, "root_domain", "unapproved.example", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	var ranIDs []string
	stub.execFn = func(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		info, ok := agent.SandboxRunInfoFromContext(ctx)
		if !ok || taskID != info.TaskID || taskID == strconv.FormatInt(task.ID, 10) || req.Workdir != "/workspace" {
			return sandbox.ExecResponse{}, fmt.Errorf("wrong execution identity/workspace: %s %s", taskID, req.Workdir)
		}
		if strings.Join(req.ScopeDomains, ",") != "approved.example" || strings.Join(req.ScopeCIDRs, ",") != "203.0.113.0/24" {
			return sandbox.ExecResponse{}, fmt.Errorf("unexpected egress: %+v", req)
		}
		data, err := os.ReadFile(filepath.Join(info.TaskDir, "probe.txt"))
		if err != nil {
			return sandbox.ExecResponse{}, err
		}
		ranIDs = append(ranIDs, taskID)
		return sandbox.ExecResponse{Stdout: string(data)}, nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		var calls atomic.Int32
		setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			info, ok := agent.SandboxRunInfoFromContext(ctx)
			if !ok || "conv-"+strings.TrimPrefix(info.TaskID, "retest-") != transcript.SessionIDFrom(ctx) {
				return llm.Message{}, "", llm.Usage{}, errors.New("missing or mismatched retest identity")
			}
			gate, ok := intercept.TargetScopeFromContext(ctx)
			if !ok || !gate.Enabled() {
				return llm.Message{}, "", llm.Usage{}, errors.New("target approval gate lost")
			}
			if !strings.Contains(strings.Join(req.System, "\n"), "Bash runs in /workspace") {
				return llm.Message{}, "", llm.Usage{}, errors.New("sandbox path mapping missing from prompt")
			}
			switch calls.Add(1) {
			case 1:
				return retestToolReply("Write", `{"file_path":"probe.txt","content":"retest-workspace-ok"}`)
			case 2:
				return retestToolReply("Bash", `{"command":"cat probe.txt","timeout_ms":1000}`)
			case 3:
				raw, _ := json.Marshal(req.Messages)
				if !strings.Contains(string(raw), "retest-workspace-ok") {
					return llm.Message{}, "", llm.Usage{}, errors.New("Bash did not return written evidence")
				}
				return retestToolReply("record_finding_retest_result", `{"verdict":"inconclusive","summary":"isolated fixture","evidence":"Write and Bash shared the retest workspace."}`)
			}
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}})
		r := launchSandboxRetest(t, s, fid)
		waitRetestIdle(t, s)
		rows, err := s.m.pg.ListFindingRetests(fid)
		if err != nil || len(rows) != attempt+1 || rows[0].Status != "completed" || rows[0].Verdict != "inconclusive" {
			t.Fatalf("history=%+v err=%v", rows, err)
		}
		id := "retest-" + strconv.FormatInt(*r.ConversationID, 10)
		if len(ranIDs) != attempt+1 || ranIDs[attempt] != id {
			t.Fatalf("execution IDs: %v", ranIDs)
		}
		stub.mu.Lock()
		deleted := append([]string(nil), stub.deletes...)
		stub.mu.Unlock()
		if len(deleted) != attempt+1 || deleted[attempt] != id {
			t.Fatalf("cleanup IDs: %v", deleted)
		}
		if data, err := os.ReadFile(filepath.Join(s.m.dir, "tasks", id, "probe.txt")); err != nil || string(data) != "retest-workspace-ok" {
			t.Fatalf("evidence removed: %q %v", data, err)
		}
	}
	if ranIDs[0] == ranIDs[1] {
		t.Fatal("separate retests reused a workspace")
	}
}

func TestRetestSandboxNoSourceTaskDeniesEgress(t *testing.T) {
	s, fid, _ := newSandboxRetestServer(t)
	r, _, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "https://notes-do-not-authorize.example")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cleanup, err := s.retestSandboxContext(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok || len(info.ScopeDomains) != 0 || len(info.ScopeCIDRs) != 0 {
		t.Fatalf("unscoped finding gained egress: %+v", info)
	}
	policy := agent.SandboxEgressPolicy(ctx)
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	if _, err := policy.ResolveAndCheck(t.Context(), "notes-do-not-authorize.example"); err == nil {
		t.Fatal("notes granted egress")
	}
}

func TestRetestSandboxPreparationFailsClosed(t *testing.T) {
	for _, mode := range []string{"runner_down", "docker_down", "scope_read_error"} {
		t.Run(mode, func(t *testing.T) {
			s, fid, stub := newSandboxRetestServer(t)
			switch mode {
			case "runner_down":
				stub.healthEr = errors.New("runner unavailable")
			case "docker_down":
				stub.health.Docker = false
			case "scope_read_error":
				task, err := s.m.pg.CreateTaskWithOptions("broken source scope", "", db.TaskCreateOptions{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
				if _, err := s.m.pg.Exec("UPDATE findings SET task_id=$1 WHERE id=$2", task.ID, fid); err != nil {
					t.Fatal(err)
				}
				if _, err := s.m.pg.Exec("ALTER TABLE task_scope RENAME TO task_scope_retest_unavailable"); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := s.m.pg.Exec("ALTER TABLE task_scope_retest_unavailable RENAME TO task_scope"); err != nil {
						t.Error(err)
					}
				})
			}
			var calls atomic.Int32
			setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				calls.Add(1)
				return llm.Message{}, "", llm.Usage{}, errors.New("unexpected provider call")
			}})
			launchSandboxRetest(t, s, fid)
			waitRetestIdle(t, s)
			rows, err := s.m.pg.ListFindingRetests(fid)
			if err != nil || len(rows) != 1 || rows[0].Status != "failed" || rows[0].Error == "" || calls.Load() != 0 {
				t.Fatalf("history=%+v calls=%d err=%v", rows, calls.Load(), err)
			}
			if len(stub.execs) != 0 {
				t.Fatal("ran a command after preparation failed")
			}
		})
	}
}

type retestCleanupClient struct {
	*stubSandboxClient
	entered chan struct{}
	release chan struct{}
}

func (c *retestCleanupClient) Delete(ctx context.Context, id string) (sandbox.DeleteResponse, error) {
	close(c.entered)
	select {
	case <-c.release:
	case <-ctx.Done():
		return sandbox.DeleteResponse{}, ctx.Err()
	}
	return c.stubSandboxClient.Delete(ctx, id)
}

func TestRetestSandboxCancellationDrainsCleanup(t *testing.T) {
	s, fid, stub := newSandboxRetestServer(t)
	commandStarted := make(chan struct{})
	stub.execFn = func(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		close(commandStarted)
		<-ctx.Done()
		return sandbox.ExecResponse{}, ctx.Err()
	}
	cleanup := &retestCleanupClient{stubSandboxClient: stub, entered: make(chan struct{}), release: make(chan struct{})}
	s.sandboxClient = cleanup
	// Release even when an assertion fails, before fixture cleanup waits for idle.
	t.Cleanup(func() {
		select {
		case <-cleanup.release:
		default:
			close(cleanup.release)
		}
	})
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return retestToolReply("Bash", `{"command":"sleep 60","timeout_ms":60000}`)
	}})
	r := launchSandboxRetest(t, s, fid)
	select {
	case <-commandStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("sandbox command not reached")
	}
	w := retestRequest(s.pgStopConversation, "POST", *r.ConversationID, "{}")
	if w.Code != 200 {
		t.Fatalf("stop: %d %s", w.Code, w.Body)
	}
	select {
	case <-cleanup.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("cleanup not reached")
	}
	waitCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := s.Wait(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown did not wait for sandbox cleanup: %v", err)
	}
	close(cleanup.release)
	drain, cancelDrain := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelDrain()
	if err := s.Wait(drain); err != nil {
		t.Fatal(err)
	}
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "stopped" || rows[0].Verdict != "" {
		t.Fatalf("history=%+v err=%v", rows, err)
	}
	if len(stub.deletes) != 1 || stub.deletes[0] != "retest-"+strconv.FormatInt(*r.ConversationID, 10) {
		t.Fatalf("cleanup did not survive cancellation: %v", stub.deletes)
	}
}

func TestRetestSandboxModelFailureAndSealedFollowup(t *testing.T) {
	s, fid, stub := newSandboxRetestServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, errors.New("fixture model failure")
	}})
	r := launchSandboxRetest(t, s, fid)
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "failed" || len(stub.deletes) != 1 {
		t.Fatalf("history=%+v cleanup=%v err=%v", rows, stub.deletes, err)
	}
	var calls atomic.Int32
	var sandboxSeen atomic.Bool
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls.Add(1)
		if _, ok := agent.SandboxRunInfoFromContext(ctx); ok {
			sandboxSeen.Store(true)
			return llm.Message{}, "", llm.Usage{}, errors.New("sealed followup gained execution context")
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("explanation")}}, "end_turn", llm.Usage{}, nil
	}})
	c, err := s.m.pg.GetConversation(*r.ConversationID)
	if err != nil {
		t.Fatal(err)
	}
	s.runConversationSync(c, "explain", s.convBusyKey(c.ID), nil)
	if calls.Load() != 1 || sandboxSeen.Load() || len(stub.deletes) != 1 {
		t.Fatalf("followup calls=%d cleanup=%v", calls.Load(), stub.deletes)
	}
}

func TestRetestSandboxDoesNotInheritPathGrants(t *testing.T) {
	s, fid, _ := newSandboxRetestServer(t)
	s.m.interceptor = intercept.New(s.m.pg)
	task, err := s.m.pg.CreateTaskWithOptions("retest path source", "", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	if _, err := s.m.pg.Exec("UPDATE findings SET task_id=$1 WHERE id=$2", task.ID, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Assets().AddOperatorPathScopeContext(t.Context(), task.ID, "/srv/retest-source", "read", "operator grant"); err != nil {
		t.Fatal(err)
	}
	r, _, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cleanup, err := s.retestSandboxContext(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		t.Fatal("missing retest sandbox info")
	}
	if info.PinPathGrants != nil {
		t.Fatal("retest inherited source path grants")
	}
	if info.ReviewPathAccess == nil || info.PathAccessReviewCurrent == nil {
		t.Fatalf("retest missing path access reviewer wiring: %+v", info)
	}
}
